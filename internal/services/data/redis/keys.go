package redis

import (
	"encoding/binary"
	"fmt"
	"hash/crc64"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/world"
)

// value is a key's content: a string, a list or set, or a hash (names and values in turn).
type value struct {
	kind string // "string", "list", "set", "hash"
	s    string
	l    []string
	ttl  time.Time // zero: none
}

func (v *value) size() int {
	n := 96 + len(v.s)
	for _, s := range v.l {
		n += len(s) + 24
	}
	return n
}

const maxKeys = 2000 // in one database, for one source

// store is one source's Redis: what it has changed is still there when it comes back.
type store struct {
	mu      sync.Mutex
	q       *wire.Quota
	db      [16]map[string]*value
	config  map[string]string
	master  string // host and port of a pretend master, or ""
	modules []string
	dirty   int
	saved   time.Time
	calls   int
}

func newStore(m *identity.Machine, q *wire.Quota) *store {
	s := &store{q: q, saved: time.Now().Add(-time.Duration(200+m.Seed.Int("redis/saved", 3000)) * time.Second)}
	for i := range s.db {
		s.db[i] = map[string]*value{}
	}
	now := time.Now()
	r := m.Seed.Rand("redis/keys")
	str := func(k, v string, ttl time.Duration) {
		x := &value{kind: "string", s: v}
		if ttl > 0 {
			x.ttl = now.Add(ttl)
		}
		s.db[0][k] = x
	}
	model := world.Served(m)
	for range 14 {
		id := fmt.Sprintf("%08x%08x", r.Uint32(), r.Uint32())
		str("session:"+id, fmt.Sprintf(`{"user_id":%d,"email":"%s@example.com","scope":"inference","iat":%d}`, 1+r.IntN(180), []string{"nadia.novak", "kofi.grant", "priya.kaur", "sven.berg"}[r.IntN(4)], now.Add(-time.Hour).Unix()), time.Duration(600+r.IntN(80000))*time.Second)
		str("ratelimit:gw-"+id[:6]+":rpm", strconv.Itoa(1+r.IntN(58)), time.Duration(5+r.IntN(55))*time.Second)
	}
	str("gateway:upstream", "http://"+m.PrivateIP.String()+":8000/v1", 0)
	str("gateway:model", model, 0)
	str("gateway:db_url", "postgresql://inference:"+world.Bait(m).DBPassword+"@127.0.0.1:5432/inference", 0)
	str("stats:tokens:"+now.UTC().Format("2006-01-02"), strconv.Itoa(40_000_000+r.IntN(90_000_000)), 0)
	g := telemetry.Read(m, now)
	h := &value{kind: "hash"}
	for _, x := range g {
		h.l = append(h.l, fmt.Sprintf("gpu%d", x.Index), fmt.Sprintf("%d", x.UtilPct))
	}
	s.db[0]["cluster:"+m.Hostname+":util"] = h
	s.db[0]["cluster:nodes"] = &value{kind: "set", l: []string{m.Hostname}}
	jobs := &value{kind: "list"}
	for i := range 5 {
		jobs.l = append(jobs.l, fmt.Sprintf(`{"id":"batch-%06x","model":"%s","priority":%d,"requests":%d}`, r.IntN(1<<24), model, i%3, 100+r.IntN(5000)))
	}
	s.db[0]["queue:batch"] = jobs
	s.config = map[string]string{"dir": "/var/lib/redis", "dbfilename": "dump.rdb", "save": "900 1 300 10 60 10000", "appendonly": "no", "maxmemory": "0", "maxmemory-policy": "noeviction", "bind": "0.0.0.0 ::",
		"port": "6379", "protected-mode": "no", "requirepass": "", "masterauth": "", "databases": "16", "rdbcompression": "yes", "rdbchecksum": "yes", "stop-writes-on-bgsave-error": "yes", "logfile": "/var/log/redis/redis-server.log",
		"loglevel": "notice", "daemonize": "yes", "supervised": "systemd", "pidfile": "/run/redis/redis-server.pid", "timeout": "0", "tcp-keepalive": "300", "tcp-backlog": "511", "maxclients": "10000", "slave-read-only": "yes", "replica-read-only": "yes",
		"slaveof": "", "replicaof": "", "unixsocket": "", "io-threads": "1", "lua-time-limit": "5000", "slowlog-log-slower-than": "10000", "slowlog-max-len": "128", "hz": "10", "activedefrag": "no", "client-output-buffer-limit": "normal 0 0 0 slave 268435456 67108864 60 pubsub 33554432 8388608 60"}
	return s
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
	slices.Sort(out)
	return out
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

var jones = crc64.MakeTable(0x95ac9329ac4bc9b5)

// crc is Redis's checksum. The library inverts the value before and after, which Redis does not.
func crc(v uint64, b []byte) uint64 { return ^crc64.Update(^v, jones, b) }

// dump is the database as an RDB file. Attackers use SAVE to write a file of their choosing with text of theirs in it, so
// strings are never compressed: the text has to be there for cron or sshd to find.
func (s *store) dump(version string, now time.Time) []byte {
	b := []byte("REDIS0009")
	str := func(v string) {
		switch n := len(v); {
		case n < 1<<6:
			b = append(b, byte(n))
		case n < 1<<14:
			b = append(b, 0x40|byte(n>>8), byte(n))
		default:
			b = binary.BigEndian.AppendUint32(append(b, 0x80), uint32(n))
		}
		b = append(b, v...)
	}
	for _, a := range [][2]string{{"redis-ver", version}, {"redis-bits", "64"}, {"ctime", strconv.FormatInt(now.Unix(), 10)}, {"used-mem", "874152"}, {"aof-preamble", "0"}} {
		b = append(b, 0xfa)
		str(a[0])
		str(a[1])
	}
	for db := range s.db {
		keys := s.keys(db)
		if len(keys) == 0 {
			continue
		}
		b = append(b, 0xfe, byte(db))
		for _, k := range keys {
			v := s.db[db][k]
			if !v.ttl.IsZero() {
				b = binary.LittleEndian.AppendUint64(append(b, 0xfc), uint64(v.ttl.UnixMilli()))
			}
			kind := map[string]byte{"string": 0, "list": 1, "set": 2, "hash": 4}[v.kind]
			b = append(b, kind)
			str(k)
			if kind == 0 {
				str(v.s)
				continue
			}
			n := len(v.l)
			if kind == 4 {
				n /= 2
			}
			b = binary.BigEndian.AppendUint32(append(b, 0x80), uint32(n))
			for _, x := range v.l {
				str(x)
			}
		}
	}
	b = append(b, 0xff)
	return binary.LittleEndian.AppendUint64(b, crc(0, b))
}
