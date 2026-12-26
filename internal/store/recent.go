package store

import (
	"context"
	"fmt"
	"maps"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/source"
)

// How much Recent holds. Sessions come in ranks, so that a flood of one sort does not push out a better one, and in each
// rank the source that has most of them there makes room first.
const (
	ringEvents    = 500
	ringBytes     = 8 << 20
	sessionEvents = 400      // of one session, half from its beginning and half its latest
	sessionBytes  = 48 << 20 // of all sessions
	subscribers   = 16
)

// What a session has come to, as Session.Rank.
const (
	Connected = iota // no more than a connection, or a datagram that anybody may have sent
	Asked            // tried to get in, or asked for something
	Acted            // did something: a command of some protocol, a query, a job
	Settled          // had a shell or talked to a model, or left or fetched something
	ranks
)

var rankLimit = [ranks]int{150, 350, 450, 450}

// rank says how much a session with this event is worth keeping.
func rank(e *event.Event) int {
	k := e.Kind
	switch {
	case e.Unverified && k != event.FileUpload:
		return Connected
	case k == event.Command:
		if _, ok := e.Data["cwd"]; ok { // only a shell is in some directory
			return Settled
		}
		return Acted
	case k == event.Prompt, k.Weighty() && k != event.Login && k != event.Internal && k != event.CertIssued && k != event.Forward && k != event.BaitTaken:
		return Settled
	}
	switch k {
	case event.ConnOpen, event.ConnClose, event.DNSQuery, "tls.hello", "tls.failed", "ssh.kex":
		return Connected
	case event.Login, event.HTTPRequest, "http.attack", event.Payload, event.Internal, event.CertIssued, event.BaitTaken, "ssh.env", "ssh.fault":
		return Asked
	}
	return Acted
}

// Session is what happened between one client and one service.
type Session struct {
	ID      string    `json:"id"`
	Service string    `json:"service"`
	Persona string    `json:"persona,omitempty"`
	Source  string    `json:"source"`
	Port    uint16    `json:"port"` // ours
	Start   time.Time `json:"start"`
	Last    time.Time `json:"last"`
	Open    bool      `json:"open"`
	// Interactive means that they sat at a terminal. Unverified means that Source may be forged.
	Interactive bool     `json:"interactive,omitempty"`
	Unverified  bool     `json:"unverified,omitempty"`
	Client      string   `json:"client,omitempty"`
	User        string   `json:"user,omitempty"` // of the last login
	Password    string   `json:"password,omitempty"`
	Logins      int      `json:"logins,omitempty"`
	Commands    int      `json:"commands,omitempty"`
	Files       int      `json:"files,omitempty"`
	Events      int      `json:"events"`
	Suppressed  int      `json:"suppressed,omitempty"` // events of a flood that were only counted
	Tags        []string `json:"tags,omitempty"`
	Line        string   `json:"line,omitempty"` // the last thing worth a mention
	// Machine is the one that the session is on, if that is not the first; On are others that parts of it ran on; and From
	// is the session that it was opened from.
	Machine string   `json:"machine,omitempty"`
	On      []string `json:"also_on,omitempty"`
	From    string   `json:"from_session,omitempty"`
	Rank    int      `json:"-"`

	from  netip.Prefix
	list  []event.Event
	bytes int
}

// begin makes the summary of a session from any event of it.
func begin(e *event.Event) *Session {
	s := &Session{ID: e.Session, Machine: event.Cut(e.Machine, 100), Service: e.Service, Port: e.DstPort, Start: e.Time.Round(0), Unverified: e.Unverified}
	if e.SrcIP.IsValid() {
		s.Source, s.from = e.SrcIP.String(), source.Wide(e.SrcIP)
	}
	return s
}

// take adds an event to the summary.
func (s *Session) take(e *event.Event) {
	at := e.Time.Round(0)   // as it will be when it is read back
	if at.Before(s.Start) { // a command is recorded when it ends, with the time at which it began
		s.Start = at
	}
	if at.After(s.Last) {
		s.Last = at
	}
	s.Events++
	s.at(e)
	s.Persona = or(e.Persona, s.Persona)
	s.Client = or(event.Cut(e.Client, 200), s.Client)
	switch e.Kind {
	case event.ConnOpen:
		s.Open = true
	case event.ConnClose:
		s.Open = false
	case event.Login:
		s.Logins++
		if e.Data["tool"] == nil || s.User == "" { // a program of the visitor's may log in to something else
			s.User, s.Password = event.Cut(e.User, 200), event.Cut(or(e.Password, e.Key), 200)
		}
	case event.Command, event.Prompt:
		s.Commands++
		s.Interactive = s.Interactive || e.Data["tty"] == true
	case event.FileUpload, event.Download:
		s.Files++
	}
	if n, ok := e.Data["suppressed"].(int); ok {
		s.Suppressed = n
	} else if n, ok := e.Data["suppressed"].(float64); ok { // read back from the log
		s.Suppressed = int(n)
	}
	for _, t := range e.Tags {
		if t = event.Cut(t, 100); len(s.Tags) < 40 && !slices.Contains(s.Tags, t) {
			s.Tags = append(s.Tags, t)
		}
	}
	k := rank(e)
	s.Rank = max(s.Rank, k)
	if bye := e.Command == "exit" || e.Command == "logout"; k > 0 && k == s.Rank && (!bye || s.Line == "") {
		s.Line = event.Cut(Line(*e), 200)
	}
}

// Recent is an event.Sink that holds the latest events and sessions, and passes events on to those who watch.
type Recent struct {
	mu    sync.Mutex
	ring  []event.Event
	size  int
	m     map[string]*Session
	count [ranks]int
	held  [ranks]map[netip.Prefix]map[*Session]struct{} // by rank and source
	bytes int                                           // of the events of all sessions
	subs  map[chan event.Event]*uint64

	waits bool          // for Fill
	late  []event.Event // what came in the meantime
}

// NewRecent returns an empty Recent.
func NewRecent() *Recent {
	r := &Recent{m: map[string]*Session{}, subs: map[chan event.Event]*uint64{}}
	for i := range r.held {
		r.held[i] = map[netip.Prefix]map[*Session]struct{}{}
	}
	return r
}

// slim cuts an event down to what a page can show, and returns about how much memory it takes. The log has all of it.
func slim(e event.Event) (event.Event, int) {
	const most = 2 << 10
	n := 600
	for _, p := range []*string{&e.User, &e.Password, &e.Key, &e.Client, &e.Command, &e.Method, &e.Host, &e.Path, &e.URL, &e.UserAgent, &e.File} {
		*p = event.Cut(*p, most)
		n += len(*p)
	}
	if len(e.Data) > 0 {
		d := make(map[string]any, len(e.Data))
		left := 4 << 10
		for _, k := range slices.Sorted(maps.Keys(e.Data)) {
			v := e.Data[k]
			switch v.(type) {
			case bool, int, int64, uint16, uint32, uint64, float64, nil:
			default:
				s, ok := v.(string)
				if !ok {
					s = fmt.Sprint(v)
				}
				s = strings.Clone(event.Cut(s, max(min(most, left), 16)))
				left -= len(s)
				v = s
			}
			d[k] = v
			if left -= len(k) + 32; left <= 0 {
				break
			}
		}
		n += 4<<10 - left
		e.Data = d
	}
	return e, n
}

// Write implements event.Sink.
func (r *Recent) Write(e event.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.waits {
		if e, _ = slim(e); len(r.late) < ringEvents {
			r.late = append(r.late, e)
		}
		return
	}
	r.write(e)
}

func (r *Recent) write(e event.Event) {
	e, n := slim(e)
	r.ring = append(r.ring, e)
	r.size += n
	for len(r.ring) > ringEvents || r.size > ringBytes {
		_, k := slim(r.ring[0])
		r.size -= k
		r.ring[0] = event.Event{}
		r.ring = r.ring[1:]
	}
	if e.Session != "" {
		r.session(e, n)
	}
	for c, missed := range r.subs {
		select {
		case c <- e:
		default:
			*missed++
		}
	}
}

func (r *Recent) session(e event.Event, n int) {
	s := r.m[e.Session]
	if s == nil {
		if e.Kind == event.ConnClose {
			return // its session was let go already
		}
		s = begin(&e)
		r.m[s.ID] = s
		r.place(s, 1)
	}
	if k := rank(&e); k > s.Rank {
		r.place(s, -1)
		s.Rank = k
		r.place(s, 1)
	}
	s.take(&e)
	if len(s.list) >= sessionEvents { // the beginning and the end tell more than the middle
		_, k := slim(s.list[sessionEvents/2])
		s.list = slices.Delete(s.list, sessionEvents/2, sessionEvents/2+1)
		s.bytes -= k
		r.bytes -= k
	}
	s.list = append(s.list, e)
	s.bytes += n
	r.bytes += n
	for i := range r.count {
		if r.count[i] > rankLimit[i] {
			r.drop(i, s)
		}
	}
	for i := 0; r.bytes > sessionBytes && i < len(r.count); {
		if !r.drop(i, s) {
			i++
		}
	}
}

func or(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// place counts a session in or out of its rank.
func (r *Recent) place(s *Session, n int) {
	r.count[s.Rank] += n
	of := r.held[s.Rank]
	l := of[s.from]
	switch {
	case n > 0 && l == nil:
		of[s.from] = map[*Session]struct{}{s: {}}
	case n > 0:
		l[s] = struct{}{}
	default:
		if delete(l, s); len(l) == 0 {
			delete(of, s.from)
		}
	}
}

// drop lets a session of a rank go, but not the one given: of the source that has most of them there, the one that has
// been quiet for longest. So whoever comes in numbers pushes out their own.
func (r *Recent) drop(rank int, but *Session) bool {
	var old *Session
	most := 0
	for _, l := range r.held[rank] {
		if len(l) < most {
			continue
		}
		for s := range l {
			if s != but && (len(l) > most || s.Last.Before(old.Last)) {
				old, most = s, len(l)
			}
		}
	}
	if old == nil {
		return false
	}
	delete(r.m, old.ID)
	r.place(old, -1)
	r.bytes -= old.bytes
	return true
}

// Events returns the latest n events, oldest first.
func (r *Recent) Events(n int) []event.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.ring[max(0, len(r.ring)-n):])
}

// Sessions returns the sessions that match, latest first, without their events.
func (r *Recent) Sessions(match func(*Session) bool) []Session {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []Session
	for _, s := range r.m {
		if match == nil || match(s) {
			out = append(out, s.copied())
		}
	}
	slices.SortFunc(out, func(a, b Session) int { return b.Last.Compare(a.Last) })
	return out
}

// Session returns one session and its events. If there were more events than are held, those of the middle are missing.
func (r *Recent) Session(id string) (Session, []event.Event, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.m[id]
	if s == nil {
		return Session{}, nil, false
	}
	l := slices.Clone(s.list)
	InOrder(l)
	return s.copied(), l, true
}

// InOrder sorts the events of a session by when they happened. A command is recorded when it ends, after what it did.
func InOrder(l []event.Event) {
	slices.SortStableFunc(l, func(a, b event.Event) int { return a.Time.Compare(b.Time) })
}

// Watch sends each new event to c until stop is called. One that finds c full is missed; missed counts them. ok is
// false when there are too many watching already.
func (r *Recent) Watch(c chan event.Event) (missed func() uint64, stop func(), ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.subs) >= subscribers {
		return nil, nil, false
	}
	n := new(uint64)
	r.subs[c] = n
	return func() uint64 { r.mu.Lock(); defer r.mu.Unlock(); return *n },
		func() { r.mu.Lock(); delete(r.subs, c); r.mu.Unlock() }, true
}

// Wait has what is written from now on come after what Fill, which must follow, finds.
func (r *Recent) Wait() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.waits = true
}

// Fill takes up the end of the log after a restart, as far as it is from before then, so the dashboard does not begin
// empty.
func (r *Recent) Fill(ctx context.Context, dir string, before time.Time) error {
	defer func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		for _, e := range r.late {
			r.write(e)
		}
		r.waits, r.late = false, nil
	}()
	files, err := some(dir, false)
	if err != nil {
		return err
	}
	write := func(e event.Event) {
		if e.Time.Before(before) {
			r.mu.Lock()
			defer r.mu.Unlock()
			r.write(e)
		}
	}
	var noise []event.Event // the end of it, for those who are only connected
	if l, _ := some(dir, true); len(l) > 0 && !l[len(l)-1].Gz {
		_, _ = scanFile(ctx, filepath.Join(dir, l[len(l)-1].Name()), false, 4<<20, nil, func(e event.Event) error { noise = append(noise, e); return nil })
	}
	upTo := func(t time.Time) {
		for len(noise) > 0 && !noise[0].Time.After(t) {
			write(noise[0])
			noise = noise[1:]
		}
	}
	keep := func(e event.Event) error { upTo(e.Time); write(e); return nil }
	for _, f := range files[max(0, len(files)-2):] {
		if _, err = scanFile(ctx, filepath.Join(dir, f.Name()), f.Gz, 16<<20, nil, keep); err != nil {
			break
		}
	}
	upTo(before)
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range r.m { // whoever was connected is not any more
		s.Open = false
	}
	return err
}
