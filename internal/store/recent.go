package store

import (
	"context"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
)

// How much Recent holds. Sessions come in three ranks, so that a flood of one sort does not push out a better one.
const (
	ringEvents    = 500
	ringBytes     = 8 << 20
	sessionEvents = 400      // of one session, half from its beginning and half its latest
	sessionBytes  = 48 << 20 // of all sessions
	subscribers   = 16
)

var rankLimit = [...]int{150, 400, 800}

// rank says how much a session with this event is worth keeping: 2 for doing something, 1 for trying to get in or
// asking for something, 0 for no more than a connection.
func rank(k event.Kind) int {
	switch k {
	case event.ConnOpen, event.ConnClose, event.DNSQuery, "tls.hello", "tls.failed", "ssh.kex":
		return 0
	case event.Login, event.HTTPRequest, event.Payload, event.Internal, event.CertIssued, "ssh.env":
		return 1
	}
	return 2
}

// Session is what happened between one client and one service.
type Session struct {
	ID       string    `json:"id"`
	Service  string    `json:"service"`
	Persona  string    `json:"persona,omitempty"`
	Source   string    `json:"source"`
	Port     uint16    `json:"port"` // ours
	Start    time.Time `json:"start"`
	Last     time.Time `json:"last"`
	Open     bool      `json:"open"`
	Client   string    `json:"client,omitempty"`
	User     string    `json:"user,omitempty"` // of the last login
	Password string    `json:"password,omitempty"`
	Logins   int       `json:"logins,omitempty"`
	Commands int       `json:"commands,omitempty"`
	Files    int       `json:"files,omitempty"`
	Events   int       `json:"events"`
	Tags     []string  `json:"tags,omitempty"`
	Line     string    `json:"line,omitempty"` // the last thing worth a mention
	Rank     int       `json:"-"`

	list  []event.Event
	bytes int
}

// Recent is an event.Sink that holds the latest events and sessions, and passes events on to those who watch.
type Recent struct {
	mu    sync.Mutex
	ring  []event.Event
	size  int
	m     map[string]*Session
	count [len(rankLimit)]int
	bytes int // of the events of all sessions
	subs  map[chan event.Event]*uint64
}

// NewRecent returns an empty Recent.
func NewRecent() *Recent {
	return &Recent{m: map[string]*Session{}, subs: map[chan event.Event]*uint64{}}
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
		s = &Session{ID: e.Session, Service: e.Service, Port: e.DstPort, Start: e.Time}
		if e.SrcIP.IsValid() {
			s.Source = e.SrcIP.String()
		}
		r.m[s.ID] = s
		r.count[0]++
	}
	s.Last = e.Time
	s.Events++
	s.Persona = or(e.Persona, s.Persona)
	s.Client = or(e.Client, s.Client)
	switch e.Kind {
	case event.ConnOpen:
		s.Open = true
	case event.ConnClose:
		s.Open = false
	case event.Login:
		s.Logins++
		s.User, s.Password = e.User, or(e.Password, e.Key)
	case event.Command, event.Prompt:
		s.Commands++
	case event.FileUpload, event.Download:
		s.Files++
	}
	for _, t := range e.Tags {
		if len(s.Tags) < 40 && !slices.Contains(s.Tags, t) {
			s.Tags = append(s.Tags, t)
		}
	}
	k := rank(e.Kind)
	if k > s.Rank {
		r.count[s.Rank]--
		r.count[k]++
		s.Rank = k
	}
	if bye := e.Command == "exit" || e.Command == "logout"; k > 0 && k == s.Rank && (!bye || s.Line == "") {
		s.Line = event.Cut(Line(e), 200)
	}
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

// drop lets the session of a rank go that has been quiet for longest, but not the one given.
func (r *Recent) drop(rank int, but *Session) bool {
	var old *Session
	for _, s := range r.m {
		if s.Rank == rank && s != but && (old == nil || s.Last.Before(old.Last)) {
			old = s
		}
	}
	if old == nil {
		return false
	}
	delete(r.m, old.ID)
	r.count[rank]--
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
			c := *s
			c.Tags, c.list = slices.Clone(s.Tags), nil
			out = append(out, c)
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
	c := *s
	c.Tags, c.list = slices.Clone(s.Tags), nil
	return c, slices.Clone(s.list), true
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

// Fill takes up the end of the log after a restart, so the dashboard does not begin empty.
func (r *Recent) Fill(ctx context.Context, dir string) error {
	files, err := Files(dir)
	if err != nil {
		return err
	}
	keep := func(e event.Event) error { r.Write(e); return nil }
	for _, f := range files[max(0, len(files)-2):] {
		if _, err := scanFile(ctx, filepath.Join(dir, f.Name()), f.Gz, 16<<20, keep); err != nil {
			return err
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range r.m { // whoever was connected is not any more
		s.Open = false
	}
	return nil
}
