package redis

import (
	"cmp"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/data/sqldb"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/story"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

// value is a key's content. It is replaced and never changed, but for its ttl.
type value struct {
	kind string // "string", "list", "set", "hash", "zset", "stream"
	s    string // of a stream, the last ID
	// The members of a list or a set. A hash has names and values in turn, and a sorted set members and scores, in
	// order. A stream has for each entry its ID, the number of strings in it, and those.
	l    []string
	ttl  time.Time // zero: none
	ours bool      // written by a program of the machine, and by nobody since
}

func (v *value) size() int {
	n := 96 + len(v.s)
	for _, s := range v.l {
		n += len(s) + 24
	}
	return n
}

const (
	maxKeys    = 2000   // in one database, for one source
	maxMembers = 40_000 // strings in one key
	maxScripts = 256
)

// store is one source's Redis: what it has changed is still there when it comes back.
type store struct {
	mu        sync.Mutex
	q         *wire.Quota
	db        [16]map[string]*value
	config    map[string]string
	users     map[string]*user
	scripts   map[string]string // by their SHA-1
	master    string            // host and port of a pretend master, or ""
	modules   []string
	dirty     int
	saved     time.Time
	ticked    time.Time // when the machine wrote its own keys
	calls     int
	conns     int // so far
	in, out   int // bytes
	reads     int
	writes    int
	hits      int
	misses    int
	refused   int
	clients   []*conn
	denied    []denial
	listeners []*conn // those of them that a MONITOR or a subscription sends to
}

func newStore(m *identity.Machine, q *wire.Quota, need bool) *store {
	s := &store{q: q, saved: time.Now().Add(-time.Duration(200+m.Seed.Int("redis/saved", 3000)) * time.Second), users: map[string]*user{}, scripts: map[string]string{}, config: map[string]string{}}
	for i := range s.db {
		s.db[i] = map[string]*value{}
	}
	for _, c := range settings {
		s.config[c[0]] = c[1]
	}
	s.users["default"] = &user{Name: "default", On: true, NoPass: !need, Keys: []wire.Raw{"*"}, Topics: []wire.Raw{"*"}, Commands: "+@all"}
	now := time.Now()
	st := m.Story
	str := func(k, v string, ttl time.Duration) {
		x := &value{kind: "string", s: v}
		if ttl > 0 {
			x.ttl = now.Add(ttl)
		}
		s.db[0][k] = x
	}
	model := world.Served(m)
	// Who has used the gateway of late: these come and go with the clock.
	sqldb.Each(m, "redis/session", now.Add(-10*time.Hour), 40*time.Minute, 30, now, func(_ int, at time.Time, r sqldb.Dice) {
		_, login := r.Person()
		if r.IntN(3) == 0 {
			login = st.People[r.IntN(len(st.People))].Login
		}
		id := r.Letters(32, sqldb.HexDigits)
		if left := at.Add(12 * time.Hour).Sub(now); left > 0 {
			str("session:"+id, fmt.Sprintf(`{"user_id":%d,"email":"%s@%s","scope":"inference","iat":%d}`, 1+r.IntN(180), login, st.Domain, at.Unix()), left)
		}
		if r.IntN(2) == 0 {
			str("ratelimit:gw-"+id[:6]+":rpm", strconv.Itoa(1+r.IntN(58)), time.Duration(5+r.IntN(55))*time.Second)
		}
	})
	r := sqldb.Dice{Rand: m.Seed.Rand("redis/keys")}
	app := world.AppDB(m)
	cfg := st.Word("inference") + ":" + st.Word("config") + ":"
	str(cfg+"upstream", "http://"+m.PrivateIP.String()+":8000/v1", 0)
	str(cfg+"model", model, 0)
	str(cfg+"db_url", "postgresql://"+app+":"+world.Bait(m).DBPassword+"@127.0.0.1:5432/"+app, 0)
	s.db[0][usageKey(m, now)] = &value{kind: "string", s: "0", ours: true}
	s.db[0][utilKey(m)] = &value{kind: "hash", ours: true}
	s.db[0][st.Word("training")+":nodes"] = &value{kind: "set", l: []string{m.Hostname}}
	jobs := &value{kind: "list"}
	for i := range 3 + r.IntN(5) {
		jobs.l = append(jobs.l, fmt.Sprintf(`{"id":"batch-%06x","model":"%s","priority":%d,"requests":%d}`, r.IntN(1<<24), model, i%3, 100+r.IntN(5000)))
	}
	s.db[0][st.Name(story.Queue, "scheduler")] = jobs
	return s
}

// usageKey counts the day's tokens, and utilKey has how busy the cards are.
func usageKey(m *identity.Machine, now time.Time) string {
	return m.Story.Word("metrics") + ":" + m.Story.Word("usage") + ":" + now.UTC().Format("2006-01-02")
}

func utilKey(m *identity.Machine) string {
	return m.Story.Word("training") + ":" + m.Hostname + ":util"
}

// tick lets the programs of the machine write what they write every ten seconds, as long as nobody else has written
// there: the tokens that the model server counts, and what nvidia-smi says of the cards.
func (s *store) tick(d svc.Deps, src netip.Addr, now time.Time) {
	now = now.Truncate(10 * time.Second)
	if !now.After(s.ticked) {
		return
	}
	s.ticked = now
	d = d.Seen(src)
	m, j := d.Machine, box.JobOf(d, src, now)
	if u := s.db[0][utilKey(m)]; u != nil && u.ours {
		h := &value{kind: "hash", ours: true}
		for _, x := range j.GPUs(m, now) {
			h.l = append(h.l, fmt.Sprintf("gpu%d", x.Index), strconv.Itoa(x.UtilPct))
		}
		s.db[0][utilKey(m)] = h // not put: the source has written nothing
	}
	day, key := now.UTC().Truncate(24*time.Hour), usageKey(m, now)
	old := s.db[0][key]
	if yesterday := s.db[0][usageKey(m, day.Add(-time.Hour))]; old == nil && yesterday != nil && yesterday.ours {
		old = &value{kind: "string", s: "0", ours: true}
	}
	if old == nil || !old.ours || j.Phase != box.Up {
		return
	}
	since := day
	if j.Ready.After(day) {
		since = j.Ready
	}
	was, _ := strconv.ParseInt(old.s, 10, 64)
	n := telemetry.Counter(m, "vllm/gen", 2900, now) - telemetry.Counter(m, "vllm/gen", 2900, since)
	s.db[0][key] = &value{kind: "string", s: strconv.FormatInt(max(was, n), 10), ours: true}
}

// kept is a store as it is saved.
type kept struct {
	DB      []wire.Map[keptValue]
	Config  wire.Map[wire.Raw]
	Users   []*user
	Scripts []wire.Raw
	Master  wire.Raw
	Modules []wire.Raw
	Dirty   int
	Saved   time.Time
}

type keptValue struct {
	Kind string
	S    wire.Raw   `json:",omitempty"`
	L    []wire.Raw `json:",omitempty"`
	TTL  int64      `json:",omitempty"`
	Ours bool       `json:",omitempty"`
}

func raws(l []string) []wire.Raw {
	out := make([]wire.Raw, len(l))
	for i, s := range l {
		out[i] = wire.Raw(s)
	}
	return out
}

func plain(l []wire.Raw) []string {
	out := make([]string, len(l))
	for i, s := range l {
		out[i] = string(s)
	}
	return out
}

// Save implements wire.Kept.
func (s *store) Save() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := kept{Config: wire.Map[wire.Raw]{}, Master: wire.Raw(s.master), Modules: raws(s.modules), Dirty: s.dirty, Saved: s.saved}
	for i := range s.db {
		m := wire.Map[keptValue]{}
		for _, n := range s.keys(i) {
			v := s.db[i][n]
			x := keptValue{Kind: v.kind, S: wire.Raw(v.s), L: raws(v.l), Ours: v.ours}
			if !v.ttl.IsZero() {
				x.TTL = v.ttl.UnixMilli()
			}
			m[wire.Raw(n)] = x
		}
		k.DB = append(k.DB, m)
	}
	for n, v := range s.config {
		k.Config[wire.Raw(n)] = wire.Raw(v)
	}
	for _, u := range s.users {
		k.Users = append(k.Users, u)
	}
	for _, x := range s.scripts {
		k.Scripts = append(k.Scripts, wire.Raw(x))
	}
	b, err := json.Marshal(k)
	if err != nil {
		return nil
	}
	return b
}

// Load implements wire.Kept.
func (s *store) Load(b []byte) {
	var k kept
	if json.Unmarshal(b, &k) != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.db {
		s.db[i] = map[string]*value{}
		if i >= len(k.DB) {
			continue
		}
		for n, x := range k.DB[i] {
			v := &value{kind: x.Kind, s: string(x.S), l: plain(x.L), ours: x.Ours}
			if x.TTL != 0 {
				v.ttl = time.UnixMilli(x.TTL)
			}
			if v.sound() {
				s.put(i, string(n), v)
			}
		}
	}
	for n, v := range k.Config {
		if _, ok := s.config[string(n)]; ok && len(v) <= maxSetting {
			s.config[string(n)] = string(v)
		}
	}
	for _, u := range k.Users {
		if u != nil && len(s.users) < maxUsers && len(u.Name)+len(u.Commands) < 4096 && len(u.Keys)+len(u.Pass) < 128 {
			s.users[string(u.Name)] = u
		}
	}
	for _, x := range k.Scripts {
		s.remember(string(x))
	}
	s.master, s.modules = string(k.Master), plain(k.Modules[:min(len(k.Modules), 16)])
	s.dirty, s.saved = k.Dirty, k.Saved
}

// sound reports whether the content fits the kind.
func (v *value) sound() bool {
	if len(v.l) > maxMembers {
		return false
	}
	switch v.kind {
	case "string":
		return true
	case "list", "set":
		return len(v.l) > 0
	case "hash":
		return len(v.l) > 0 && len(v.l)%2 == 0
	case "zset":
		for i := 1; i < len(v.l); i += 2 {
			if _, ok := float(v.l[i]); !ok {
				return false
			}
		}
		return len(v.l) > 0 && len(v.l)%2 == 0
	case "stream":
		if _, ok := parseID(v.s, 0); !ok {
			return false
		}
		for i := 0; i < len(v.l); {
			if i+1 >= len(v.l) {
				return false
			}
			n, err := strconv.Atoi(v.l[i+1])
			if _, ok := parseID(v.l[i], 0); !ok || err != nil || n < 0 || n%2 != 0 || n > len(v.l)-i-2 {
				return false
			}
			i += 2 + n
		}
		return true
	}
	return false
}

// remember keeps a script under its SHA-1.
func (s *store) remember(src string) string {
	sum := sha1Hex(src)
	if _, ok := s.scripts[sum]; !ok && len(s.scripts) < maxScripts && s.q.Add(len(src)+64) {
		s.scripts[sum] = src
	}
	return sum
}

// get returns a live key.
func (s *store) get(db int, k string) *value {
	v := s.db[db][k]
	if v != nil && !v.ttl.IsZero() && time.Now().After(v.ttl) {
		s.del(db, k)
		return nil
	}
	return v
}

// put stores a key if there is room for it.
func (s *store) put(db int, k string, v *value) bool {
	old := s.db[db][k]
	n := v.size() + len(k)
	if old != nil {
		n -= old.size() + len(k)
	} else if len(s.db[db]) >= maxKeys {
		return false
	}
	if !s.q.Add(n) {
		return false
	}
	s.db[db][k] = v
	s.dirty++
	return true
}

func (s *store) del(db int, k string) bool {
	v := s.db[db][k]
	if v == nil {
		return false
	}
	s.q.Add(-v.size() - len(k))
	delete(s.db[db], k)
	s.dirty++
	return true
}

func (s *store) keys(db int) []string {
	var out []string
	for k := range s.db[db] {
		if s.get(db, k) != nil {
			out = append(out, k)
		}
	}
	// In no order that means something, but always in the same one.
	slices.SortFunc(out, func(a, b string) int { return cmp.Or(cmp.Compare(scatter(a), scatter(b)), strings.Compare(a, b)) })
	return out
}

func scatter(k string) uint32 {
	h := fnv.New32a()
	_, _ = h.Write([]byte(k))
	return h.Sum32() * 2654435761
}

// glob is Redis's pattern matching, in time bounded by the product of the lengths.
func glob(p, s string) bool {
	i, j, star, mark := 0, 0, -1, 0
	for i < len(s) {
		if j < len(p) && p[j] == '*' {
			star, mark = j, i
			j++
			continue
		}
		if n := one(p[min(j, len(p)):], s[i]); n > 0 {
			i++
			j += n
			continue
		}
		if star < 0 {
			return false
		}
		mark++
		i, j = mark, star+1
	}
	return strings.Trim(p[min(j, len(p)):], "*") == ""
}

// one matches one byte and returns how much of the pattern that took, or 0.
func one(p string, c byte) int {
	switch {
	case p == "":
		return 0
	case p[0] == '?':
		return 1
	case p[0] == '\\' && len(p) > 1:
		if p[1] == c {
			return 2
		}
		return 0
	case p[0] == '[':
		e := strings.IndexByte(p, ']')
		if e < 0 {
			return 0
		}
		set, not := p[1:e], false
		if strings.HasPrefix(set, "^") {
			set, not = set[1:], true
		}
		hit := false
		for i := 0; i < len(set); i++ {
			if i+2 < len(set) && set[i+1] == '-' {
				hit = hit || c >= set[i] && c <= set[i+2]
				i += 2
			} else {
				hit = hit || c == set[i]
			}
		}
		if hit != not {
			return e + 1
		}
		return 0
	case p[0] == c:
		return 1
	}
	return 0
}
