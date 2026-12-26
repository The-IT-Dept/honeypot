package store

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"hash/maphash"
	"log/slog"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/source"
)

// Index is an event.Sink that keeps a line on disk for each session: its summary, and every text in it that somebody
// may look for. It answers the dashboard's questions about all of the past, where Recent has only the latest, and in a
// moment, where the log takes minutes: there is far less of it, and it is read from its end.
//
// Sessions that did something have files of their own, so that no flood of scans pushes them out. A long session, and
// one that goes on, has several lines, each with the texts since the one before and the summary so far.
type Index struct {
	o      IndexOptions
	mu     sync.Mutex
	drafts map[string]*draft
	held   int  // bytes of text in them
	scans  tape // those that did nothing
	acted  tape
	shares shares
	closed bool
	stop   chan struct{}
	wg     sync.WaitGroup
	one    sync.Mutex // a search reads whole files, so there is one at a time
}

// IndexOptions configure an Index.
type IndexOptions struct {
	Dir  string
	Max  int64         // bytes of all files; 0 means 512 MiB
	Age  time.Duration // files whose last session is older go; 0 means never
	Full func() bool   // if set and true, nothing is written: the disk is full
	Log  *slog.Logger
}

// draft is a session whose line is still to be written.
type draft struct {
	s     Session
	part  int
	text  []byte
	seen  map[uint64]bool // texts it has had
	ended time.Time       // when it closed; events that were queued may still come
	heard time.Time
	wrote time.Time
	fresh bool // there is something that no line has
}

// record is a line of the index. The fields before the texts are found without parsing it, so their order matters.
type record struct {
	Part int `json:"part"`
	Rank int `json:"rank"`
	Session
	Text string `json:"text,omitempty"` // in lower case, one to a line
}

const (
	draftText  = 64 << 10 // in one line
	draftsText = 16 << 20 // in all drafts
	maxDrafts  = 20_000
	maxWord    = 8 << 10
	maxValue   = 1 << 10 // of the texts a service noted
	lateEvents = 2 * time.Second
	quiet      = time.Hour   // after which a session that never closed is taken to have ended
	lineEach   = time.Minute // for one that goes on
)

// OpenIndex opens the directory, making it if need be.
func OpenIndex(o IndexOptions) (*Index, error) {
	if o.Max <= 0 {
		o.Max = 512 << 20
	}
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
	if err := os.MkdirAll(o.Dir, 0o700); err != nil {
		return nil, err
	}
	when := func(line []byte) time.Time { r, _ := parse(line); return r.Last }
	x := &Index{o: o, drafts: map[string]*draft{}, stop: make(chan struct{}),
		scans: tape{dir: o.Dir, name: "scans", max: o.Max / 4, age: o.Age, when: when}, acted: tape{dir: o.Dir, name: "sessions", max: o.Max / 4 * 3, age: o.Age, when: when}}
	if err := errors.Join(x.scans.load(), x.acted.load()); err != nil {
		return nil, err
	}
	x.wg.Go(x.tick)
	return x, nil
}

func parse(line []byte) (r record, ok bool) {
	err := json.Unmarshal(line, &r)
	r.Session.Rank = r.Rank
	return r, err == nil && r.ID != ""
}

// Write implements event.Sink.
func (x *Index) Write(e event.Event) {
	if e.Session == "" {
		return
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.closed {
		return
	}
	now := time.Now()
	d := x.drafts[e.Session]
	if d == nil {
		if e.Kind == event.ConnClose {
			return // it was given up
		}
		if len(x.drafts) >= maxDrafts || x.held >= draftsText {
			x.settle(now, true)
		}
		d = &draft{s: *begin(&e), seen: map[uint64]bool{}, wrote: now}
		x.drafts[e.Session] = d
	}
	d.heard, d.fresh = now, true
	d.s.take(&e)
	if e.Kind == event.ConnClose || e.Proto != "" { // a datagram is all there is
		d.ended = now
	}
	words(&e, false, func(s string) bool {
		most := maxWord
		if s != e.Command {
			most = maxValue
		}
		s = event.Cut(s, most)
		h := maphash.String(sieve, s)
		if d.seen[h] {
			return true
		}
		if len(d.seen) >= 1000 {
			clear(d.seen)
		}
		d.seen[h] = true
		if s = strings.ToLower(s); len(d.text)+len(s) > draftText {
			x.put(d, now)
		}
		n := len(d.text)
		if n > 0 {
			d.text = append(d.text, '\n')
		}
		d.text = append(d.text, s...)
		x.held += len(d.text) - n
		return true
	})
}

var sieve = maphash.MakeSeed()

// put writes a line for a draft. The caller holds the lock.
func (x *Index) put(d *draft, now time.Time) {
	d.part++
	b := encode(record{Part: d.part, Rank: d.s.Rank, Session: d.s, Text: string(d.text)})
	x.held -= len(d.text)
	d.text, d.fresh, d.wrote = nil, false, now
	most := x.o.Max / 64
	if d.s.Rank >= Acted {
		most *= 2
	}
	if a, err := netip.ParseAddr(d.s.Source); err == nil {
		if x.shares.had(a) > most { // one source does not get to fill it
			return
		}
		x.shares.charge(a, int64(len(b)))
	}
	if x.o.Full != nil && x.o.Full() {
		return
	}
	t := &x.scans
	if d.s.Rank >= Acted {
		t = &x.acted
	}
	if err := t.write(b, d.s.Last); err != nil {
		x.o.Log.Error("writing the index of sessions", "error", err)
	}
}

func encode(r record) []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if enc.Encode(r) != nil {
		return nil
	}
	return EscapeJSON(b.Bytes())
}

// settle writes what is due: sessions that have ended, and now and then those that go on. With all set, everything.
// The caller holds the lock.
func (x *Index) settle(now time.Time, all bool) {
	for id, d := range x.drafts {
		over := !d.ended.IsZero() && now.Sub(d.ended) >= lateEvents || now.Sub(d.heard) > quiet
		if d.fresh && (all || over || now.Sub(d.wrote) > lineEach) {
			x.put(d, now)
		}
		if over || all && len(x.drafts) > maxDrafts/2 {
			x.held -= len(d.text)
			delete(x.drafts, id)
		}
	}
}

func (x *Index) tick() {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	hour := time.Now()
	for {
		select {
		case <-x.stop:
			return
		case <-t.C:
		}
		x.mu.Lock()
		now := time.Now()
		x.settle(now, false)
		if err := errors.Join(x.scans.flush(), x.acted.flush()); err != nil {
			x.o.Log.Error("writing the index of sessions", "error", err)
		}
		if now.Sub(hour) > time.Hour {
			hour = now
			x.scans.prune()
			x.acted.prune()
		}
		x.mu.Unlock()
	}
}

// Close writes everything out and stops.
func (x *Index) Close() error {
	x.mu.Lock()
	if x.closed {
		x.mu.Unlock()
		return nil
	}
	for _, d := range x.drafts {
		d.s.Open = false
	}
	x.settle(time.Now(), true)
	x.closed = true
	close(x.stop)
	err := errors.Join(x.scans.close(), x.acted.close())
	x.mu.Unlock()
	x.wg.Wait()
	return err
}

// Query asks for sessions. What is empty in it matches everything.
type Query struct {
	Text        string // anything a session holds, or an address or network
	Service     string
	Machine     string // as Filter has it
	From        string // the session that they were opened from
	Interactive bool
	Rank        int       // or better
	Before      time.Time // last heard of before then,
	Past        string    // or just then, if their ID is after this one: a page goes on from the last session of another
	Limit       int       // 0 means 300

	id string // the one session wanted
}

// Search returns the sessions that match, latest first, and whether there are more.
func (x *Index) Search(q Query) (out []Session, more bool) {
	x.one.Lock()
	defer x.one.Unlock()
	s := newSearch(q)
	open := map[string]bool{} // of the lines on disk, some were written before their session ended
	x.mu.Lock()
	for _, d := range x.drafts {
		open[d.s.ID] = d.s.Open
		if len(d.text) > 0 || d.fresh {
			s.look(record{Part: d.part + 1, Rank: d.s.Rank, Session: d.s.copied(), Text: string(d.text)}, true)
		}
	}
	todo := [][]reel{x.acted.reels()} // the better ones first
	if q.Rank < Acted {
		todo = append(todo, x.scans.reels())
	}
	x.mu.Unlock()
	var buf []byte
	for _, l := range todo {
		if s.done() && q.id != "" {
			break
		}
		s.found = 0 // each is searched until it alone would fill the page: the other may have none that are as recent
		for _, r := range l {
			if s.done() {
				break
			}
			if !q.Before.IsZero() && r.first.After(q.Before.Add(quiet)) {
				continue
			}
			buf = r.read(buf)
			s.scan(buf)
		}
	}
	for id, r := range s.hits {
		if l, ok := s.latest[id]; ok && l.Part > r.Part {
			r.Session = l.Session
		}
		r.Open = open[id]
		out = append(out, r.Session)
	}
	slices.SortFunc(out, func(a, b Session) int { return cmp.Or(b.Last.Compare(a.Last), cmp.Compare(a.ID, b.ID)) })
	if len(out) > s.q.Limit {
		return out[:s.q.Limit], true
	}
	return out, false
}

func (s *Session) copied() Session {
	c := *s
	c.Tags, c.On, c.list = slices.Clone(s.Tags), slices.Clone(s.On), nil
	return c
}

// Find returns the summary of one session.
func (x *Index) Find(id string) (Session, bool) {
	if l, _ := x.Search(Query{id: id}); len(l) > 0 {
		return l[0], true
	}
	return Session{}, false
}

// search is one search under way.
type search struct {
	q       Query
	low     string // the text, in lower case
	raw     []byte // as it stands in a line
	net     netip.Prefix
	service []byte
	id      []byte
	from    []byte
	found   int
	hits    map[string]record
	latest  map[string]record // the last line of sessions that have more than one, whether it matches or not
}

func newSearch(q Query) *search {
	if q.Limit <= 0 {
		q.Limit = 300
	}
	s := &search{q: q, low: strings.ToLower(strings.TrimSpace(q.Text)), hits: map[string]record{}, latest: map[string]record{}}
	if s.low != "" {
		s.raw = inside(s.low)
		if p, err := source.Parse(s.low); err == nil {
			s.net = p
		}
	}
	if q.id != "" {
		s.id = append(append([]byte(`"id":"`), inside(q.id)...), '"')
	}
	if q.From != "" {
		s.from = append(append([]byte(`"from_session":"`), inside(q.From)...), '"')
	}
	if q.Service != "" {
		s.service = append(append([]byte(`"service":"`), inside(q.Service)...), '"')
	}
	return s
}

// inside is a text as it stands within a line of JSON of ours.
func inside(text string) []byte {
	b := encode(record{Text: text})
	_, b, _ = bytes.Cut(b, []byte(`"text":"`))
	return bytes.TrimSuffix(b, []byte("\"}\n"))
}

func (s *search) done() bool { return s.found > s.q.Limit || s.q.id != "" && s.found > 0 }

// scan goes through the lines of a file, last first.
func (s *search) scan(b []byte) {
	upwards(b, func(line []byte) bool {
		may := s.may(line)
		if may || !bytes.HasPrefix(line, []byte(`{"part":1,`)) { // of a session with several, the last summary is wanted, whatever the rest says
			if r, ok := parse(line); ok {
				s.look(r, may)
			}
		}
		return !s.done()
	})
}

// may reports whether a line can match, at a glance: most cannot, and need not be parsed.
func (s *search) may(line []byte) bool {
	switch {
	case s.id != nil && !bytes.Contains(line, s.id):
		return false
	case s.service != nil && !bytes.Contains(line, s.service), s.q.Interactive && !bytes.Contains(line, []byte(`"interactive":true`)):
		return false
	case s.q.From != "" && !bytes.Contains(line, s.from), s.q.Machine == Others && !bytes.Contains(line, []byte(`"machine":"`)) && !bytes.Contains(line, []byte(`"also_on":`)):
		return false
	case s.net.IsValid():
		_, rest, _ := bytes.Cut(line, []byte(`"source":"`)) // in what a visitor wrote, a quote has a backslash before it
		addr, _, _ := bytes.Cut(rest, []byte(`"`))
		if a, err := netip.ParseAddr(string(addr)); err == nil && s.net.Contains(a) {
			return true
		}
	}
	return bytes.Contains(line, s.raw) // no text in it is in capitals, but some of the summary's, which the texts repeat
}

// look adds a session to the hits if it matches.
func (s *search) look(r record, may bool) {
	if r.Part > 1 && len(s.latest) < 50_000 {
		if l, ok := s.latest[r.ID]; !ok || r.Part > l.Part {
			s.latest[r.ID] = record{Part: r.Part, Session: r.Session}
		}
	}
	if !may || s.q.id != "" && r.ID != s.q.id || r.Rank < s.q.Rank || s.q.Interactive && !r.Interactive || s.q.Service != "" && r.Service != s.q.Service || s.q.From != "" && r.From != s.q.From || !r.on(s.q.Machine) || !s.q.Before.IsZero() && !r.Last.Before(s.q.Before) && (s.q.Past == "" || !r.Last.Equal(s.q.Before) || r.ID <= s.q.Past) || !s.holds(&r) {
		return
	}
	r.Text = ""
	if h, ok := s.hits[r.ID]; ok {
		if r.Part > h.Part {
			s.hits[r.ID] = r
		}
		return
	}
	s.hits[r.ID] = r
	s.found++
}

func (s *search) holds(r *record) bool {
	if s.low == "" {
		return true
	}
	if a, err := netip.ParseAddr(r.Source); err == nil && s.net.IsValid() && s.net.Contains(a) {
		return true
	}
	for _, f := range [...]string{r.ID, r.Source, r.Service, r.Persona} {
		if strings.Contains(strings.ToLower(f), s.low) {
			return true
		}
	}
	return strings.Contains(r.Text, s.low)
}
