package wire

import (
	"encoding/base64"
	"encoding/json"
	"maps"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
)

const (
	maxSources = 256
	perSource  = 16 << 20 // room for a payload in hexadecimal and what is done with it
)

var stored atomic.Int64

// allSources is for every service's state together.
var allSources = sync.OnceValue(func() int64 { return budget.Share(budget.States) })

// Quota is what one source has stored in one service. Add is safe for concurrent use.
type Quota struct {
	mu    sync.Mutex
	n     int64
	gone  bool
	wrote bool // ever
	dirty bool // since it was last saved
}

// Add takes d more bytes, or gives back -d. It reports false, and takes nothing, when there is no room. A change that
// takes no room is told with Add(0), or it is not kept over a restart. A nil one has no room at all, for state that lives
// as long as a request.
func (q *Quota) Add(d int) bool {
	if q == nil {
		return d <= 0
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	n := int64(d)
	if q.gone {
		return n <= 0
	}
	if n > 0 && (q.n+n > perSource || stored.Load()+n > allSources()) {
		return false
	}
	n = max(n, -q.n)
	q.n += n
	q.wrote, q.dirty = true, true
	stored.Add(n)
	return true
}

// Used is how much is stored.
func (q *Quota) Used() int {
	if q == nil {
		return 0
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	return int(q.n)
}

func (q *Quota) drop() {
	q.mu.Lock()
	defer q.mu.Unlock()
	stored.Add(-q.n)
	q.n, q.gone = 0, true
}

// clean reports whether there is something to save, and forgets it.
func (q *Quota) clean() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	d := q.dirty
	q.dirty = false
	return d
}

func (q *Quota) idle() bool { q.mu.Lock(); defer q.mu.Unlock(); return !q.wrote }

// Kept is state that outlives the process. Load reads what Save wrote into a fresh T, taking room for it as for a
// visitor's own writes: it is what an attacker stored, and may be damaged.
type Kept interface {
	Save() []byte
	Load(b []byte)
}

// Raw is text or bytes from a client, for state that is saved as JSON: they are seldom all UTF-8.
type Raw string

// MarshalText implements encoding.TextMarshaler. For the keys of a map, see Map.
func (r Raw) MarshalText() ([]byte, error) {
	return base64.StdEncoding.AppendEncode(nil, []byte(r)), nil
}

// UnmarshalText implements encoding.TextUnmarshaler.
func (r *Raw) UnmarshalText(b []byte) error {
	d, err := base64.StdEncoding.AppendDecode(nil, b)
	*r = Raw(d)
	return err
}

// Map is a map by such text. encoding/json writes a key that is a string as it stands, whatever its methods say.
type Map[V any] map[Raw]V

// MarshalJSON implements json.Marshaler.
func (m Map[V]) MarshalJSON() ([]byte, error) {
	o := make(map[string]V, len(m))
	for k, v := range m {
		o[base64.StdEncoding.EncodeToString([]byte(k))] = v
	}
	return json.Marshal(o)
}

// UnmarshalJSON implements json.Unmarshaler.
func (m *Map[V]) UnmarshalJSON(b []byte) error {
	var o map[string]V
	if err := json.Unmarshal(b, &o); err != nil {
		return err
	}
	*m = make(Map[V], len(o))
	for k, v := range o {
		d, err := base64.StdEncoding.DecodeString(k)
		if err != nil {
			return err
		}
		(*m)[Raw(d)] = v
	}
	return nil
}

// Sources keeps a T for each source address, so that what an attacker did is still there when they come back. When
// there are too many, one that only looked round makes room, or else the least recently seen; if a T is Kept, and there
// is a Memory, that one is back when its owner is.
type Sources[T any] struct {
	New    func(q *Quota) T
	mu     sync.Mutex
	m      map[string]*source[T]
	memory svc.Memory
	kind   string
}

type source[T any] struct {
	v    T
	q    Quota
	used time.Time
}

// opened are the Sources of each honeypot, of which there is one in a process, except in tests.
var opened = struct {
	sync.Mutex
	m map[place]any
}{m: map[place]any{}}

type place struct {
	m    *identity.Machine
	kind string
}

// SourcesOf returns the state that goes by a name. Listeners that ask for the same name share it: a mailbox is the same
// by whatever protocol it is read. Only the first one's make is used.
func SourcesOf[T any](d svc.Deps, kind string, make func(q *Quota) T) *Sources[T] {
	opened.Lock()
	defer opened.Unlock()
	if s, ok := opened.m[place{d.Machine, kind}].(*Sources[T]); ok {
		return s
	}
	s := &Sources[T]{New: make, memory: d.Memory, kind: kind}
	opened.m[place{d.Machine, kind}] = s
	if s.memory != nil {
		s.memory.OnSave(s.saveAll)
	}
	return s
}

func (s *Sources[T]) saveAll() {
	s.mu.Lock()
	all := maps.Clone(s.m)
	s.mu.Unlock()
	for k, e := range all {
		s.save(k, e)
	}
}

func (s *Sources[T]) save(key string, e *source[T]) {
	if k, ok := any(e.v).(Kept); ok && s.memory != nil && e.q.clean() {
		s.memory.Save(s.kind, key, k.Save())
	}
}

// For returns the state of the source at a.
func (s *Sources[T]) For(a netip.Addr) T {
	key := shell.HomeKey(a)
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.m[key]; e != nil {
		e.used = time.Now()
		return e.v
	}
	if s.m == nil {
		s.m = map[string]*source[T]{}
	}
	for len(s.m) >= maxSources || stored.Load() > allSources()/4*3 && len(s.m) > 0 {
		s.evict()
	}
	e := &source[T]{used: time.Now()}
	e.v = s.New(&e.q)
	e.q.wrote, e.q.dirty = false, false // what a service starts with is not the visitor's
	if k, ok := any(e.v).(Kept); ok && s.memory != nil {
		if b := s.memory.Load(s.kind, key); len(b) > 0 {
			k.Load(b)
			e.q.clean()
		}
	}
	s.m[key] = e
	return e.v
}

// evict takes one source out of memory. The caller holds mu.
func (s *Sources[T]) evict() {
	var old string
	var quiet bool
	for k, e := range s.m {
		if i := e.q.idle(); old == "" || i && !quiet || i == quiet && e.used.Before(s.m[old].used) {
			old, quiet = k, i
		}
	}
	s.save(old, s.m[old])
	s.m[old].q.drop()
	delete(s.m, old)
}
