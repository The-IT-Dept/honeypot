// Package memcached is a pretend Memcached. It is served over TCP only: over UDP a real one is the largest amplifier there
// is, so this service has no datagram side at all.
package memcached

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/world"
)

func init() { svc.Register("memcached", New) }

const (
	version  = "1.6.24 Ubuntu"
	maxLine  = 2048
	maxValue = 1 << 20
	maxRead  = 16 << 20 // of a value: a longer one than the server takes is worth keeping all the same
)

type item struct {
	value []byte
	flags uint32
	cas   uint64
}

// store is what one source sees.
type store struct {
	mu   sync.Mutex
	m    map[string]item
	q    *wire.Quota
	cas  uint64
	hits [2]int64 // found, missed
}

// kept is a store as it is saved.
type kept struct {
	Items wire.Map[keptItem]
	CAS   uint64
}

type keptItem struct {
	Value wire.Raw
	Flags uint32
	CAS   uint64
}

// Save implements wire.Kept.
func (st *store) Save() []byte {
	st.mu.Lock()
	defer st.mu.Unlock()
	k := kept{wire.Map[keptItem]{}, st.cas}
	for n, it := range st.m {
		k.Items[wire.Raw(n)] = keptItem{wire.Raw(it.value), it.flags, it.cas}
	}
	b, err := json.Marshal(k)
	if err != nil {
		return nil
	}
	return b
}

// Load implements wire.Kept.
func (st *store) Load(b []byte) {
	var k kept
	if json.Unmarshal(b, &k) != nil {
		return
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	st.m, st.cas = map[string]item{}, k.CAS
	for n, x := range k.Items {
		it := item{[]byte(x.Value), x.Flags, x.CAS}
		if len(n) <= 250 && len(it.value) <= maxValue && !strings.ContainsFunc(string(n), unicode.IsSpace) && st.q.Add(size(string(n), it)) {
			st.m[string(n)] = it
		}
	}
}

type service struct {
	d       svc.Deps
	open    atomic.Int64
	sources *wire.Sources[*store]
}

// cfgKey is under what the service in front of the models keeps where its database is.
func cfgKey(m *identity.Machine) string {
	return m.Story.Word("config") + ":" + m.Story.Word("inference") + ":db"
}

// New makes the service. It has no options.
func New(d svc.Deps) (any, error) {
	s := &service{d: d}
	seed, b := d.Machine.Seed, world.Bait(d.Machine)
	people := world.Staff(d.Machine)
	s.sources = wire.SourcesOf(d, "memcached", func(q *wire.Quota) *store {
		st := &store{m: map[string]item{}, q: q, cas: 48000 + uint64(seed.Int("memcached/cas", 9000))}
		for _, kv := range [][2]string{
			{"session:" + seed.Hex("memcached/a", 32), fmt.Sprintf(`{"user":%q,"role":"admin","ip":%q,"jwt_secret":%q}`, people[0], d.Machine.Gateway, b.JWT[:32])},
			{"session:" + seed.Hex("memcached/b", 32), fmt.Sprintf(`{"user":%q,"role":"member","ip":%q}`, people[1], d.Machine.Gateway)},
			{cfgKey(d.Machine), fmt.Sprintf("postgresql://gateway:%s@%s:5432/%s", b.DBPassword, d.Machine.PrivateIP, world.AppDB(d.Machine))},
			{"ratelimit:" + people[2], strconv.Itoa(seed.Int("memcached/rate", 600))},
			{d.Machine.Story.Word("models") + ":default", world.Served(d.Machine)},
		} {
			st.cas++
			st.m[kv[0]] = item{[]byte(kv[1]), 0, st.cas}
		}
		for i := range seed.Int("memcached/limits", 12) {
			st.cas++
			st.m["ratelimit:gw-"+seed.Hex(fmt.Sprint("memcached/g", i), 6)] = item{[]byte(strconv.Itoa(seed.Int(fmt.Sprint("memcached/r", i), 600))), 0, st.cas}
		}
		for i := range seed.Int("memcached/more", 40) { // the sessions of people who only look at pages
			st.cas++
			st.m["session:"+seed.Hex(fmt.Sprint("memcached/s", i), 32)] = item{fmt.Appendf(nil, `{"user_id":%d,"role":"member","csrf":%q}`, 100+seed.Int(fmt.Sprint("memcached/u", i), 4000), seed.Hex(fmt.Sprint("memcached/x", i), 24+8*seed.Int(fmt.Sprint("memcached/l", i), 4))), 0, st.cas}
		}
		return st
	})
	return s, wire.Options(d, "memcached")
}

func (s *service) Serve(ctx context.Context, c *svc.Conn) {
	s.open.Add(1)
	defer s.open.Add(-1)
	st := s.sources.For(c.Sess.Src.Addr())
	r := wire.NewReader(c)
	defer r.Release()
	for n := 0; ctx.Err() == nil; n++ {
		r.Release()
		l, err := r.Line(maxLine)
		if err != nil {
			if n == 0 || errors.Is(err, wire.ErrTooBig) {
				wire.Payload(c.Sess, []byte(l), "no line")
			}
			if errors.Is(err, wire.ErrTooBig) {
				_, _ = io.WriteString(c, "CLIENT_ERROR line too long\r\n")
			}
			return
		}
		if n == 0 {
			if g := wire.Guess([]byte(l + "\n")); g != "" {
				wire.Payload(c.Sess, []byte(l), "another protocol")
			}
		}
		out, more := s.command(c, r, st, l)
		if _, err := io.WriteString(c, out); err != nil || !more {
			return
		}
	}
}

const badFormat = "CLIENT_ERROR bad command line format\r\n"

func (s *service) command(c *svc.Conn, r *wire.Reader, st *store, l string) (out string, more bool) {
	a := strings.Fields(l)
	if len(a) == 0 {
		return "ERROR\r\n", true
	}
	quiet := a[len(a)-1] == "noreply" && len(a) > 2
	defer func() {
		if quiet {
			out = ""
		}
	}()
	cmd := a[0]
	switch cmd {
	case "set", "add", "replace", "append", "prepend", "cas", "ms":
		return st.set(s, c, r, a, l)
	}
	wire.Command(c.Sess, l)
	st.mu.Lock()
	defer st.mu.Unlock()
	switch cmd {
	case "get", "gets", "gat", "gats":
		keys := a[1:]
		if strings.HasPrefix(cmd, "gat") && len(keys) > 0 {
			keys = keys[1:]
		}
		if len(keys) == 0 {
			return "ERROR\r\n", true
		}
		var b strings.Builder
		for _, k := range keys {
			it, ok := st.m[k]
			if !ok {
				st.hits[1]++
				continue
			}
			st.hits[0]++
			if b.Len() > 2*maxValue {
				return "SERVER_ERROR out of memory writing get response\r\n", true
			}
			fmt.Fprintf(&b, "VALUE %s %d %d", k, it.flags, len(it.value))
			if strings.HasSuffix(cmd, "s") {
				fmt.Fprintf(&b, " %d", it.cas)
			}
			fmt.Fprintf(&b, "\r\n%s\r\n", it.value)
		}
		return b.String() + "END\r\n", true
	case "mg":
		if len(a) < 2 {
			return "CLIENT_ERROR bad command line format\r\n", true
		}
		it, ok := st.m[a[1]]
		switch {
		case !ok:
			return "EN\r\n", true
		case len(a) > 2 && strings.Contains(strings.Join(a[2:], " "), "v"):
			return fmt.Sprintf("VA %d\r\n%s\r\n", len(it.value), it.value), true
		}
		return "HD\r\n", true
	case "mn":
		return "MN\r\n", true
	case "delete":
		if len(a) < 2 {
			return "ERROR\r\n", true
		}
		if !st.forget(a[1]) {
			return "NOT_FOUND\r\n", true
		}
		return "DELETED\r\n", true
	case "touch":
		if len(a) < 3 {
			return "ERROR\r\n", true
		}
		if _, ok := st.m[a[1]]; !ok {
			return "NOT_FOUND\r\n", true
		}
		return "TOUCHED\r\n", true
	case "incr", "decr":
		if len(a) < 3 {
			return "ERROR\r\n", true
		}
		by, err := strconv.ParseUint(a[2], 10, 64)
		if err != nil {
			return "CLIENT_ERROR invalid numeric delta argument\r\n", true
		}
		it, ok := st.m[a[1]]
		if !ok {
			return "NOT_FOUND\r\n", true
		}
		n, err := strconv.ParseUint(string(it.value), 10, 64)
		if err != nil {
			return "CLIENT_ERROR cannot increment or decrement non-numeric value\r\n", true
		}
		if cmd == "incr" {
			n += by
		} else {
			n -= min(n, by)
		}
		it.value = strconv.AppendUint(nil, n, 10)
		st.m[a[1]] = it
		st.q.Add(0)
		return string(it.value) + "\r\n", true
	case "flush_all":
		for k := range st.m {
			st.forget(k)
		}
		return "OK\r\n", true
	case "version":
		return "VERSION " + version + "\r\n", true
	case "verbosity":
		return "OK\r\n", true
	case "stats":
		return s.stats(st, a[1:]), true
	case "lru_crawler":
		if len(a) > 1 && a[1] == "metadump" {
			var b strings.Builder
			for _, k := range st.keys() {
				fmt.Fprintf(&b, "key=%s exp=-1 la=%d cas=%d fetch=yes cls=%d size=%d\n", strings.ReplaceAll(k, "%", "%25"), time.Now().Unix()-240, st.m[k].cas, class(st.m[k]), size(k, st.m[k]))
			}
			return b.String() + "END\r\n", true
		}
		return "OK\r\n", true
	case "shutdown":
		return "ERROR: shutdown not enabled\r\n", true
	case "quit":
		return "", false
	}
	return "ERROR\r\n", true
}

// set handles every command that is followed by a value.
func (st *store) set(s *service, c *svc.Conn, r *wire.Reader, a []string, l string) (string, bool) {
	at, need := 4, 5 // where the length is, and the fewest words
	switch a[0] {
	case "ms":
		at, need = 2, 3
	case "cas":
		need = 6
	}
	if len(a) < need {
		wire.Command(c.Sess, l)
		return "ERROR\r\n", true
	}
	n, err := strconv.Atoi(a[at])
	if err != nil || n < 0 || len(a[1]) > 250 {
		wire.Command(c.Sess, l)
		return badFormat, false
	}
	if n > maxValue {
		wire.Command(c.Sess, l)
		v, err := r.Next(n, maxRead)
		wire.Keep(s.d, c.Sess, string(v), "memcached "+a[1])
		if err != nil || r.Skip(2) != nil {
			return "", false
		}
		return "SERVER_ERROR object too large for cache\r\n", true
	}
	v, err := r.Next(n, maxValue)
	e := event.Event{Kind: event.Command, Command: l, Size: int64(n), Data: map[string]any{"value": v[:min(len(v), 4096)]}}
	if len(v) > 4096 {
		e.SHA256, _ = s.d.Quarantine.Put(v)
	}
	c.Sess.Log(e)
	if err != nil {
		return "", false
	}
	if end, err := r.Next(2, 2); err != nil || string(end) != "\r\n" {
		return "CLIENT_ERROR bad data chunk\r\n", false
	}
	wire.Ransom(c.Sess, a[1], string(v))
	st.mu.Lock()
	defer st.mu.Unlock()
	old, had := st.m[a[1]]
	it := item{value: v}
	switch a[0] {
	case "add":
		if had {
			return "NOT_STORED\r\n", true
		}
	case "replace", "append", "prepend":
		if !had {
			return "NOT_STORED\r\n", true
		}
		switch a[0] {
		case "append":
			it.value = append(append([]byte{}, old.value...), v...)
		case "prepend":
			it.value = append(append([]byte{}, v...), old.value...)
		}
	case "cas":
		if !had {
			return "NOT_FOUND\r\n", true
		}
		if want, _ := strconv.ParseUint(a[5], 10, 64); want != old.cas {
			return "EXISTS\r\n", true
		}
	}
	grow := size(a[1], it)
	if had {
		grow -= size(a[1], old)
	}
	if len(v) != len(it.value) {
		c.Sess.AtEnd(joined(a[1]), func() { s.joined(c.Sess, st, a[1]) })
	}
	if len(it.value) > maxValue || !st.q.Add(grow) {
		return "SERVER_ERROR out of memory storing object\r\n", true
	}
	switch a[0] {
	case "append", "prepend":
		it.flags = old.flags
	case "set", "add", "replace", "cas":
		f, _ := strconv.ParseUint(a[2], 10, 32)
		it.flags = uint32(f)
	}
	st.cas++
	it.cas = st.cas
	st.m[a[1]] = it
	if a[0] == "ms" {
		return "HD\r\n", true
	}
	return "STORED\r\n", true
}

// joined is a value that was put together piece by piece. It is kept when the client leaves.
type joined string

func (s *service) joined(sess *svc.Session, st *store, k string) {
	st.mu.Lock()
	v := string(st.m[k].value)
	st.mu.Unlock()
	wire.Keep(s.d, sess, v, "memcached "+k)
}

func (st *store) forget(k string) bool {
	it, ok := st.m[k]
	if ok {
		st.q.Add(-size(k, it))
		delete(st.m, k)
	}
	return ok
}

func (st *store) keys() []string {
	k := make([]string, 0, len(st.m))
	for s := range st.m {
		k = append(k, s)
	}
	sort.Strings(k)
	return k
}

// size is what memcached would charge for an item.
func size(k string, it item) int { return 56 + len(k) + 1 + len(it.value) + 2 }

// class is the slab an item falls in: chunks start at 96 bytes and grow by a quarter.
func class(it item) int {
	n, at := 1, 96.0
	for at < float64(len(it.value)+80) && n < 63 {
		n, at = n+1, at*1.25
	}
	return n
}

func (s *service) stats(st *store, a []string) string {
	var b strings.Builder
	stat := func(k string, v any) { fmt.Fprintf(&b, "STAT %s %v\r\n", k, v) }
	if len(a) > 0 {
		classes := map[int]int{}
		for _, it := range st.m {
			classes[class(it)]++
		}
		switch a[0] {
		case "items":
			for i := range 64 {
				if classes[i] > 0 {
					stat(fmt.Sprintf("items:%d:number", i), classes[i])
					stat(fmt.Sprintf("items:%d:age", i), int64(s.d.Machine.Story.Ago(fmt.Sprintf("memcached/age/%d", i), 3*time.Hour, time.Now()).Seconds()))
					stat(fmt.Sprintf("items:%d:evicted", i), 0)
				}
			}
		case "slabs":
			for i := range 64 {
				if classes[i] > 0 {
					stat(fmt.Sprintf("%d:used_chunks", i), classes[i])
				}
			}
			stat("active_slabs", len(classes))
			stat("total_malloced", len(classes)<<20)
		case "cachedump":
			if len(a) < 3 {
				return "CLIENT_ERROR bad command line format\r\n"
			}
			cl, _ := strconv.Atoi(a[1])
			most, _ := strconv.Atoi(a[2])
			for _, k := range st.keys() {
				if class(st.m[k]) == cl {
					fmt.Fprintf(&b, "ITEM %s [%d b; 0 s]\r\n", k, len(st.m[k].value))
					if most--; most == 0 {
						break
					}
				}
			}
		case "settings":
			for _, kv := range [][2]string{{"maxbytes", "1073741824"}, {"maxconns", "1024"}, {"tcpport", "11211"}, {"udpport", "0"}, {"inter", "0.0.0.0"}, {"verbosity", "0"}, {"evictions", "on"}, {"num_threads", "4"}, {"auth_enabled_sasl", "no"}, {"item_size_max", "1048576"}, {"dump_enabled", "yes"}} {
				stat(kv[0], kv[1])
			}
		case "reset":
			return "RESET\r\n"
		}
		return b.String() + "END\r\n"
	}
	now, m := time.Now(), s.d.Machine
	total := telemetry.Counter(m, "memcached/conns", 0.21, now)
	bytes := 0
	for k, it := range st.m {
		bytes += size(k, it)
	}
	stat("pid", world.PIDOf(m, "memcached"))
	stat("uptime", int64(m.Uptime(now).Seconds())-41)
	stat("time", now.Unix())
	stat("version", version)
	stat("libevent", "2.1.12-stable")
	stat("pointer_size", 64)
	stat("rusage_user", fmt.Sprintf("%.6f", float64(telemetry.Counter(m, "memcached/user", 1.4, now))/1e4))
	stat("rusage_system", fmt.Sprintf("%.6f", float64(telemetry.Counter(m, "memcached/sys", 2.2, now))/1e4))
	stat("max_connections", 1024)
	others := s.open.Load() + int64(2+m.Seed.Int("memcached/open", 60)) // of the programs that use it, and its own two
	stat("curr_connections", others)
	stat("total_connections", total)
	stat("rejected_connections", 0)
	stat("connection_structures", others+int64(1+m.Seed.Int("memcached/idle", 20)))
	gets := telemetry.Counter(m, "memcached/gets", 3.9, now)
	stat("cmd_get", gets)
	stat("cmd_set", gets/7)
	stat("cmd_flush", 0)
	stat("get_hits", gets-gets/11+st.hits[0])
	stat("get_misses", gets/11+st.hits[1])
	stat("bytes_read", gets*61)
	stat("bytes_written", gets*188)
	stat("limit_maxbytes", 1<<30)
	stat("accepting_conns", 1)
	stat("threads", 4)
	stat("bytes", bytes)
	stat("curr_items", len(st.m))
	stat("total_items", gets/7)
	stat("evictions", 0)
	return b.String() + "END\r\n"
}
