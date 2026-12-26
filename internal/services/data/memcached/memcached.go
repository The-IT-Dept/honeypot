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
	version  = "1.6.24"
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
	hits [2]int64       // found, missed
	used map[string]use // since the source came: what was there before has a past of its own
}

// use is when an item was last asked for, or stored, and whether anybody ever asked.
type use struct {
	at   int64
	read bool
}

func (st *store) touch(k string, read bool) {
	if st.used == nil {
		st.used = map[string]use{}
	}
	st.used[k] = use{time.Now().Unix(), read || st.used[k].read}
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
			{d.Machine.Story.Word("models") + ":" + d.Machine.Pick("memcached/alias", "default", "current", "chat", "main", "primary", "live", "active", "0"), world.Served(d.Machine)},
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
			st.touch(k, true)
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
		return s.stats(s.d.Seen(c.Sess.Src.Addr()).Machine, st, a[1:]), true
	case "lru_crawler":
		if len(a) > 1 && a[1] == "metadump" {
			var b strings.Builder
			for _, k := range st.keys() {
				u, ok := st.used[k]
				if m, now := s.d.Machine, time.Now(); !ok {
					u = use{now.Add(-m.Story.Ago("memcached/used/"+k, 2*time.Hour, now)).Unix(), m.Seed.Int("memcached/read/"+k, 5) > 0}
				}
				fmt.Fprintf(&b, "key=%s exp=-1 la=%d cas=%d fetch=%s cls=%d size=%d\n", strings.ReplaceAll(k, "%", "%25"), u.at, st.m[k].cas, map[bool]string{true: "yes", false: "no"}[u.read], class(k, st.m[k]), size(k, st.m[k]))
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
	delete(st.used, a[1])
	st.touch(a[1], false)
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
		delete(st.used, k)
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
func class(k string, it item) int {
	n, need := 1, size(k, it)
	for n < 39 {
		if chunk, _ := chunkSize(n); chunk >= need {
			break
		}
		n++
	}
	return n
}

// What 1.6.24 says of itself, in its order: a name, and what it says when nothing here knows better, which is 0 where
// there is only a name.
const (
	statNames = `pid uptime time version libevent=2.1.12-stable pointer_size=64 rusage_user rusage_system max_connections=1024 curr_connections total_connections rejected_connections connection_structures
response_obj_oom response_obj_count response_obj_bytes read_buf_count read_buf_bytes read_buf_bytes_free read_buf_oom reserved_fds=20 cmd_get cmd_set cmd_flush cmd_touch cmd_meta get_hits get_misses get_expired get_flushed
delete_misses delete_hits incr_misses incr_hits decr_misses decr_hits cas_misses cas_hits cas_badval touch_hits touch_misses store_too_large store_no_memory auth_cmds auth_errors bytes_read bytes_written limit_maxbytes
accepting_conns=1 listen_disabled_num time_in_listen_disabled_us threads=4 conn_yields hash_power_level=16 hash_bytes=524288 hash_is_expanding slab_reassign_rescues slab_reassign_chunk_rescues slab_reassign_evictions_nomem
slab_reassign_inline_reclaim slab_reassign_busy_items slab_reassign_busy_deletes slab_reassign_running slabs_moved lru_crawler_running lru_crawler_starts lru_maintainer_juggles malloc_fails log_worker_dropped log_worker_written
log_watcher_skipped log_watcher_sent log_watchers unexpected_napi_ids round_robin_fallback bytes curr_items total_items slab_global_page_pool expired_unfetched evicted_unfetched evicted_active evictions reclaimed
crawler_reclaimed crawler_items_checked lrutail_reflocked moves_to_cold moves_to_warm moves_within_lru direct_reclaims lru_bumps_dropped`
	settingNames = `maxbytes maxconns=1024 tcpport udpport inter=0.0.0.0 verbosity oldest evictions=on domain_socket=NULL umask=700 shutdown_command=no growth_factor=1.25 chunk_size=48 num_threads=4 num_threads_per_udp=4
stat_key_prefix=: detail_enabled=no reqs_per_event=20 cas_enabled=yes tcp_backlog=1024 binding_protocol=auto-negotiate auth_enabled_sasl=no auth_enabled_ascii=no item_size_max=1048576 maxconns_fast=yes hashpower_init
slab_reassign=yes slab_automove=1 slab_automove_ratio=0.80 slab_automove_window=30 slab_chunk_max=524288 lru_crawler=yes lru_crawler_sleep=100 lru_crawler_tocrawl tail_repair_time flush_enabled=yes dump_enabled=yes
hash_algorithm=murmur3 lru_maintainer_thread=yes lru_segmented=yes hot_lru_pct=20 warm_lru_pct=40 hot_max_factor=0.20 warm_max_factor=2.00 temp_lru=no temporary_ttl=61 idle_timeout watcher_logbuf_size=262144
worker_logbuf_size=65536 read_buf_mem_limit track_sizes=no inline_ascii_response=no ext_item_size=512 ext_item_age=4294967295 ext_low_ttl ext_recache_rate=2000 ext_wbuf_size=4194304 ext_compact_under ext_drop_under
ext_max_sleep=1000000 ext_max_frag=0.80 slab_automove_freeratio=0.010 ext_drop_unread=no ssl_enabled=no ssl_chain_cert=(null) ssl_key=(null) ssl_verify_mode ssl_keyformat=1 ssl_ciphers=NULL ssl_ca_cert=NULL
ssl_wbuf_size=16384 ssl_session_cache=no ssl_kernel_tls=no ssl_min_version=tlsv1.2 num_napi_ids=(null) memory_file=(null) client_flags_size=4`
	itemNames = `number number_hot number_warm number_cold age_hot age_warm age mem_requested evicted evicted_nonzero evicted_time outofmemory tailrepairs reclaimed expired_unfetched evicted_unfetched evicted_active
crawler_reclaimed crawler_items_checked lrutail_reflocked moves_to_cold moves_to_warm moves_within_lru direct_reclaims hits_to_hot hits_to_warm hits_to_cold hits_to_temp`
	slabNames = `chunk_size chunks_per_page total_pages=1 total_chunks used_chunks free_chunks free_chunks_end get_hits cmd_set delete_hits incr_hits decr_hits cas_hits cas_badval touch_hits`
)

// told writes a list of names with their values, each after prefix.
func told(b *strings.Builder, names, prefix string, is map[string]any) {
	for f := range strings.FieldsSeq(names) {
		name, usual, _ := strings.Cut(f, "=")
		v, ok := is[name]
		if !ok {
			v = or(usual, "0")
		}
		fmt.Fprintf(b, "STAT %s%s %v\r\n", prefix, name, v)
	}
}

func or(a, b string) string {
	if a == "" {
		return b
	}
	return a
}

// chunkSize is what an item of a class takes, and its page has room for so many.
func chunkSize(class int) (bytes, perPage int) {
	bytes = 96
	for range class - 1 {
		bytes = (bytes*5/4 + 7) &^ 7
	}
	return bytes, (1 << 20) / bytes
}

func (s *service) stats(m *identity.Machine, st *store, a []string) string {
	var b strings.Builder
	now := time.Now()
	const memory = 1 << 30
	gets, conns := telemetry.Counter(m, "memcached/gets", 3.9, now), s.open.Load()+int64(2+m.Seed.Int("memcached/open", 60)) // of the programs that use it, and its own two
	if len(a) > 0 {
		classes, weight := map[int]int{}, map[int]int{}
		for k, it := range st.m {
			classes[class(k, it)]++
			weight[class(k, it)] += size(k, it)
		}
		switch a[0] {
		case "items":
			for i := range 64 {
				if n := classes[i]; n > 0 {
					age := int64(m.Story.Ago(fmt.Sprintf("memcached/age/%d", i), 3*time.Hour, now).Seconds())
					told(&b, itemNames, fmt.Sprintf("items:%d:", i), map[string]any{"number": n, "number_cold": n, "age": age, "mem_requested": weight[i], "moves_to_cold": n,
						"crawler_items_checked": m.Story.Counter(fmt.Sprint("memcached/checked/", i), 0.002*float64(n), now), "hits_to_cold": gets / int64(8+i)})
				}
			}
		case "slabs":
			for i := range 64 {
				if n := classes[i]; n > 0 {
					chunk, room := chunkSize(i)
					told(&b, slabNames, fmt.Sprintf("%d:", i), map[string]any{"chunk_size": chunk, "chunks_per_page": room, "total_chunks": room, "used_chunks": n, "free_chunks": max(room-n, 0), "get_hits": gets / int64(8+i), "cmd_set": gets / int64(50+i)})
				}
			}
			fmt.Fprintf(&b, "STAT active_slabs %d\r\nSTAT total_malloced %d\r\n", len(classes), max(len(classes), 1)<<20)
		case "sizes":
			b.WriteString("STAT sizes_status disabled\r\n")
		case "cachedump":
			if len(a) < 3 {
				return "CLIENT_ERROR bad command line format\r\n"
			}
			cl, _ := strconv.Atoi(a[1])
			most, _ := strconv.Atoi(a[2])
			for _, k := range st.keys() {
				if class(k, st.m[k]) == cl {
					fmt.Fprintf(&b, "ITEM %s [%d b; 0 s]\r\n", k, len(st.m[k].value))
					if most--; most == 0 {
						break
					}
				}
			}
		case "settings":
			told(&b, settingNames, "", map[string]any{"maxbytes": memory, "tcpport": 11211})
		case "reset":
			return "RESET\r\n"
		}
		return b.String() + "END\r\n"
	}
	bytes := 0
	for k, it := range st.m {
		bytes += size(k, it)
	}
	up := int64(m.Uptime(now).Seconds()) - 41
	buffers := int64(2 + m.Seed.Int("memcached/buffers", 6))
	told(&b, statNames, "", map[string]any{
		"pid": world.PIDOf(m, "memcached"), "uptime": up, "time": now.Unix(), "version": version, "limit_maxbytes": memory,
		"rusage_user":      fmt.Sprintf("%.6f", float64(telemetry.Counter(m, "memcached/user", 1.4, now))/1e4),
		"rusage_system":    fmt.Sprintf("%.6f", float64(telemetry.Counter(m, "memcached/sys", 2.2, now))/1e4),
		"curr_connections": conns, "total_connections": telemetry.Counter(m, "memcached/conns", 0.21, now), "connection_structures": conns + int64(1+m.Seed.Int("memcached/idle", 20)),
		"response_obj_count": buffers, "response_obj_bytes": buffers * 16384, "read_buf_count": 2 * buffers, "read_buf_bytes": buffers * 32768, "read_buf_bytes_free": (buffers - 1) * 16384,
		"cmd_get": gets, "cmd_set": gets / 7, "get_hits": gets - gets/11 + st.hits[0], "get_misses": gets/11 + st.hits[1], "get_expired": gets / 390, "bytes_read": gets * 61, "bytes_written": gets * 188,
		// The threads that look after the lists wake on their own.
		"lru_crawler_starts": up / 61 * 4, "lru_maintainer_juggles": up*11/10 + int64(m.Seed.Int("memcached/juggles", 900)),
		"bytes": bytes, "curr_items": len(st.m), "total_items": gets / 7, "expired_unfetched": gets / 900, "reclaimed": gets / 340, "crawler_reclaimed": gets / 720, "crawler_items_checked": up / 61 * int64(len(st.m)), "moves_to_cold": gets / 7, "moves_to_warm": gets / 40, "moves_within_lru": gets / 55,
	})
	return b.String() + "END\r\n"
}
