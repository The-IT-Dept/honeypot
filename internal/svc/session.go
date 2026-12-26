package svc

import (
	"cmp"
	"context"
	"fmt"
	"hash/fnv"
	"hash/maphash"
	"maps"
	"net/netip"
	"runtime/debug"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/taken"
)

// Session is one conversation. Its methods are safe for concurrent use.
type Session struct {
	ID      string
	Service string
	Start   time.Time
	Src     netip.AddrPort
	DstPort uint16
	bus     *event.Bus
	place   Place
	up      *Session     // of which this one is a part on another machine
	opener  *Session     // from which it was opened, for one that a program on a machine of ours began
	tunnel  bool         // it goes through opener, for a program that is not opener's
	shell   atomic.Bool  // it runs commands, which say themselves what they do
	packet  bool         // one datagram, which nobody waits for
	forged  bool         // for all we know: a datagram whose source never proved that the address is its own
	stands  int          // for a datagram: how many it is recorded for. Less than 0: it is not
	useful  atomic.Bool  // it has done more than connect
	inside  atomic.Bool  // it has logged in
	moved   atomic.Int64 // when it was last sent part of a file, in Unix nanoseconds
	mu      sync.Mutex
	persona string
	program string // see Behind
	tags    map[string]struct{}
	sieve   sieve
	shown   shown
	taken   *taken.Ledger // nil: nobody keeps account of the files that go
	atEnd   map[any]func()
}

// NewSession is for services that carry sessions inside one connection, and for tests.
func NewSession(bus *event.Bus, service string, src netip.AddrPort, dst uint16) *Session {
	return &Session{ID: event.NewID(), Service: service, Start: time.Now(), Src: src, DstPort: dst, bus: bus,
		tags: map[string]struct{}{}}
}

// Place is where on the pretend network a conversation goes on: on which machine, for those that are not the one that
// visitors reach first, and from which address the other end came.
type Place struct {
	Machine string
	From    netip.Addr
	Long    bool // it may last as long as a visitor stays, as a login does
}

// On is the part of a session that goes on at another place, such as a job that the scheduler sends to another machine:
// what is recorded there has the same session, and says where it was.
func (s *Session) On(p Place) *Session {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := NewSession(s.bus, s.Service, s.Src, s.DstPort)
	n.ID, n.Start, n.place, n.persona, n.up = s.ID, s.Start, p, s.persona, s
	n.inside.Store(s.inside.Load())
	n.opener, n.tunnel = s.opener, s.tunnel
	n.shell.Store(s.shell.Load())
	n.shown.doing = s.running()
	return n
}

// Within reports whether the client is a program on one of the pretend machines, and not one at the visitor's end.
func (s *Session) Within() bool { return s.opener != nil && !s.tunnel }

// Machine is the one that the session is on, or "" for the one that visitors reach first.
func (s *Session) Machine() string { return s.place.Machine }

type placeKey struct{}

// At has the next JoinLocal happen at another place. Without it, that is where the session it comes from is.
func At(ctx context.Context, p Place) context.Context { return context.WithValue(ctx, placeKey{}, p) }

// From is the address that the machine at this end sees the visitor come from.
func (s *Session) From() netip.Addr {
	if s.place.From.IsValid() {
		return s.place.From
	}
	return s.Src.Addr()
}

// FromPort is the port that the machine at this end sees him come from. Each connection between machines has one of its
// own.
func (s *Session) FromPort() uint16 {
	if s.place.From.IsValid() {
		h := fnv.New32a()
		_, _ = h.Write([]byte(s.ID))
		return uint16(32768 + h.Sum32()%28232) //nolint:gosec // what Linux takes them from, below 61000
	}
	return s.Src.Port()
}

// SetPersona names who the service is posing as ("linux", "windows"); it goes on later events.
func (s *Session) SetPersona(p string) { s.mu.Lock(); s.persona = p; s.mu.Unlock() }

// Behind says which service answers from here on, for a server that has many behind it.
func (s *Session) Behind(service string) { s.mu.Lock(); s.program = service; s.mu.Unlock() }

// Program is the service that runs what the session starts: the one that it came to, or the one behind that.
func (s *Session) Program() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return cmp.Or(s.program, s.Service)
}

// AtEnd has f run just before the session's last event, once for each key however often it is asked. It is for what a
// visitor began and did not finish.
func (s *Session) AtEnd(key any, f func()) {
	if s.up != nil {
		s.up.AtEnd(key, f)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.atEnd == nil {
		s.atEnd = map[any]func(){}
	}
	s.atEnd[key] = f
}

// Over runs what AtEnd was given for key now, for a thing that is over before the session is, and forgets it.
func (s *Session) Over(key any) {
	if s.up != nil {
		s.up.Over(key)
		return
	}
	s.mu.Lock()
	f := s.atEnd[key]
	delete(s.atEnd, key)
	s.mu.Unlock()
	if f != nil {
		f()
	}
}

// End runs what AtEnd was given. Whoever made the session calls it when the visitor is gone: for a connection, the runner.
func (s *Session) End() {
	s.mu.Lock()
	l := s.atEnd
	s.atEnd = nil
	s.mu.Unlock()
	for _, f := range l {
		f()
	}
}

// Inside reports whether the visitor has logged in.
func (s *Session) Inside() bool { return s.inside.Load() }

// Ours reports whether the client is a program that a visitor runs on a machine of ours, and not their own.
func (s *Session) Ours() bool { return s.behind() != "" }

// Tag marks the whole session ("bruteforce", "miner"). Tags appear on its close event, and for a datagram on
// what it logs after.
func (s *Session) Tag(t string) {
	if s.up != nil {
		s.up.Tag(t)
	}
	s.mu.Lock()
	if len(s.tags) < 32 {
		s.tags[t] = struct{}{}
	}
	s.mu.Unlock()
}

// Begin notes something that is about to run and whose event comes when it is over. Call end after that.
func (s *Session) Begin(e event.Event) (end func()) {
	e.Machine = s.place.Machine
	e.Session, e.Service, e.SrcIP, e.SrcPort, e.DstPort = s.ID, s.Service, s.Src.Addr(), s.Src.Port(), s.DstPort
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	if e.Kind == event.Command {
		s.shell.Store(true)
		s.Doing(e.Command)
		s.Types(e.Command)
	}
	return s.bus.Begin(e)
}

// maxWait is the longest that one event of a flood keeps its sender waiting.
const maxWait = 200 * time.Millisecond

// Log records an event, filling in the session's fields. One that floods is made to wait: do not hold a lock that
// other sources need.
func (s *Session) Log(e event.Event) {
	if s.stands < 0 && e.Kind != event.FileUpload { // which takes a sender who goes on for longer than one datagram
		return
	}
	if e.Kind == event.Command { // most protocols have no use for Begin
		s.Doing(e.Command)
	}
	s.mu.Lock()
	if e.Persona == "" {
		e.Persona = s.persona
	}
	if e.Kind != event.ConnOpen && e.Kind != event.ConnClose {
		s.useful.Store(true)
		if in, _ := e.Data["accepted"].(bool); in && e.Kind == event.Login {
			s.inside.Store(true)
		}
	}
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	if s.packet && len(s.tags) > 0 { // a datagram has no close event to put them on
		e.Tags = slices.Sorted(maps.Keys(s.tags))
	}
	if s.up != nil && s.useful.Load() {
		s.up.useful.Store(true)
	}
	e.Machine = cmp.Or(e.Machine, s.place.Machine)
	whole := s // with all its parts, of which a visitor can make as many as he likes
	for whole.up != nil {
		whole = whole.up
	}
	if whole != s {
		whole.mu.Lock()
	}
	out := whole.sieve.pass(e)
	if whole != s {
		whole.mu.Unlock()
	}
	if e.Kind == event.ConnClose {
		out = append(s.sieve.rest(), e)
		if n := s.sieve.suppressed; n > 0 {
			s.tags["flood"] = struct{}{}
			data := map[string]any{"suppressed": n}
			maps.Copy(data, e.Data)
			out[len(out)-1].Data = data
		}
		last := &out[len(out)-1]
		last.Tags = slices.Sorted(maps.Keys(s.tags))
	}
	s.mu.Unlock()
	var wait time.Duration
	within := s.within()
	for _, e := range out {
		if e.Kind != event.Command {
			e.Within = within
		}
		e.Session, e.Service = s.ID, s.Service
		e.SrcIP, e.SrcPort, e.DstPort = s.Src.Addr(), s.Src.Port(), s.DstPort
		if s.packet {
			e.Proto, e.Unverified = "udp", s.forged
			if s.stands > 1 {
				stand(&e, s.stands)
			}
		}
		wait = max(wait, s.bus.Emit(e))
	}
	if wait > 0 && !s.packet {
		s.bus.Held(s.Src.Addr())
		time.Sleep(min(wait, maxWait))
	}
}

// within is what the visitor was running on a machine of ours when this session did something, if it is one of those.
func (s *Session) within() string {
	if s.shell.Load() {
		return cmp.Or(s.running(), "a command")
	}
	return s.behind()
}

// behind is what the visitor was running where this session was opened. Through a tunnel comes what a program at the other
// end of that does, which is his own unless he has begun the tunnel here too.
func (s *Session) behind() string {
	switch {
	case s.opener == nil:
		return ""
	case s.tunnel:
		return s.opener.behind()
	}
	return cmp.Or(s.opener.within(), s.opener.running(), "a command")
}

// Go runs f in a goroutine whose panic is recorded and does not stop the honeypot. Services must use it, or recover
// themselves, for every goroutine they start: a panic in a bare goroutine ends the process.
func (s *Session) Go(f func()) {
	go func() {
		defer func() {
			if p := recover(); p != nil {
				s.Log(event.Event{Kind: event.Internal, Data: map[string]any{"panic": fmt.Sprint(p), "stack": string(debug.Stack())}})
			}
		}()
		f()
	}()
}

// sieve keeps one session from filling the log without losing what it did. All of a short session passes. After that an
// event that only repeats an earlier one is counted instead, and of new ones at last only a sample passes. What was
// held back last still comes out at the end, for that is where the interesting part of a flood is.
type sieve struct {
	n, weighty int // events that have passed
	suppressed int
	seen       map[uint64]int // times each has come
	held       map[uint64]*held
	last       []event.Event // the latest new ones that did not pass, oldest first
	skipped    int           // of those, since one passed
}

// held stands for repeats that were not recorded.
type held struct {
	e event.Event
	n int
}

const (
	freeEvents    = 200  // that a session has before anything is held back
	freeRepeats   = 3    // times the same thing is recorded even then
	maxEvents     = 5000 // that differ from each other; after these one in sampleEach
	maxWeighty    = 2000 // files, logins and so on, which do not count towards that
	sampleEach    = 100
	maxSeen       = 2048 // different events that are remembered
	maxHeldKinds  = 64   // of which so many are counted
	maxLastEvents = 20
)

var sieveSeed = maphash.MakeSeed()

// key is what makes an event the same as another. What a service put in Data is not in it.
func key(e *event.Event) uint64 {
	return maphash.Comparable(sieveSeed, [13]string{string(e.Kind), e.Machine, e.User, e.Password, e.Key, e.Command, e.Method, e.Host, e.Path, e.URL, e.File, e.SHA256,
		fmt.Sprint(e.Size)})
}

// pass returns what to record of e: e itself, or nothing.
func (s *sieve) pass(e event.Event) []event.Event {
	k := key(&e)
	if s.seen == nil {
		s.seen = map[uint64]int{}
	}
	if len(s.seen) >= maxSeen {
		clear(s.seen)
	}
	s.seen[k]++
	if s.n+s.weighty >= freeEvents && s.seen[k] > freeRepeats {
		s.suppressed++
		h := s.held[k]
		if h == nil && len(s.held) < maxHeldKinds {
			if s.held == nil {
				s.held = map[uint64]*held{}
			}
			h = &held{e: brief(e)}
			s.held[k] = h
		}
		if h != nil {
			h.n++
		}
		return nil
	}
	if e.Kind.Weighty() && s.weighty < maxWeighty {
		s.weighty++
		return []event.Event{e}
	}
	if s.n < maxEvents {
		s.n++
		return []event.Event{e}
	}
	if s.skipped++; s.skipped >= sampleEach {
		stand(&e, s.skipped)
		s.skipped = 0
		return []event.Event{e}
	}
	s.suppressed++
	if s.last = append(s.last, brief(e)); len(s.last) > maxLastEvents {
		s.last = slices.Delete(s.last, 0, 1)
	}
	return nil
}

// rest is what is to be recorded at the end of the session.
func (s *sieve) rest() []event.Event {
	var out []event.Event
	for _, h := range s.held {
		stand(&h.e, h.n)
		out = append(out, h.e)
	}
	out = append(out, s.last...)
	slices.SortStableFunc(out, func(a, b event.Event) int { return a.Time.Compare(b.Time) })
	s.held, s.last = nil, nil
	return out
}

// brief is an event that may be kept for a while: without Data and with nothing long in it.
func brief(e event.Event) event.Event {
	for _, p := range []*string{&e.User, &e.Password, &e.Command, &e.Host, &e.Path, &e.URL, &e.UserAgent, &e.File, &e.Client} {
		*p = event.Cut(*p, 1<<10)
	}
	e.Data = nil
	return e
}

// Stands is how many datagrams like this one its record is for: 1, or more, or 0 if it is not to have one.
func (s *Session) Stands() int {
	if s.stands == 0 {
		return 1
	}
	return max(s.stands, 0)
}

// Unproven reports whether the session is a datagram whose source has not shown that the address is its own, by a TCP
// connection of the last minutes.
func (s *Session) Unproven() bool { return s.forged }

// stand marks an event as one of n, unless its service has counted for itself.
func stand(e *event.Event, n int) {
	if _, ok := e.Data["sampled"]; ok {
		return
	}
	d := map[string]any{"sampled": n}
	maps.Copy(d, e.Data)
	e.Data = d
}
