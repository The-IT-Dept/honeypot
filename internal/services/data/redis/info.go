package redis

import (
	"cmp"
	"context"
	"crypto/sha1" //nolint:gosec // Redis names scripts by it
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/world"
)

func sha1Hex(s string) string {
	h := sha1.Sum([]byte(s)) //nolint:gosec // Redis names scripts by it
	return hex.EncodeToString(h[:])
}

// human is a size as Redis writes it.
func human(n int64) string {
	f := float64(n)
	for _, u := range []string{"B", "K", "M", "G"} {
		if f < 1024 {
			if u == "B" {
				return fmt.Sprintf("%dB", n)
			}
			return fmt.Sprintf("%.2f%s", f, u)
		}
		f /= 1024
	}
	return fmt.Sprintf("%.2fT", f)
}

// heap is what the server holds: what it asked for, what the allocator takes for that, and what the process has.
type heap struct{ used, peak, over, clients, mine, active, resident, rss int64 }

func (s *store) heap(seed identity.Seed) heap {
	some := func(what string, least, more int) int64 { return int64(least + seed.Int("redis/mem/"+what, more)) }
	h := heap{used: int64(s.used(seed)), clients: int64(len(s.clients))*22_426 + 1800*some("idle", 1, 14)}
	h.over = startUsed + h.clients
	for db := range s.db {
		h.over += 72 * int64(len(s.db[db]))
	}
	h.used &^= 7 // what an allocator hands out is in steps of eight bytes, and what it takes from the kernel in pages
	h.peak = (h.used + some("peak", 40_000, 200_000)) &^ 7
	h.mine = (h.used + some("mine", 100_000, 60_000)) &^ 7
	h.active = (h.mine + some("frag", 220_000, 200_000)) &^ 4095
	h.resident = (h.active + some("resident", 1_900_000, 1_100_000)) &^ 4095
	h.rss = (h.resident + some("rss", 5_800_000, 1_800_000)) &^ 4095
	return h
}

// traffic counts what has gone through the server: what this source did, and before it and beside it the programs of the
// machine. No two of the numbers keep step.
type traffic struct{ conns, calls, in, out, reads, writes, hits, misses, expired, cycle, refused int64 }

func (x *conn) traffic(now time.Time) traffic {
	s, st := x.d.Machine.Story, x.st
	n := func(what string, rate float64) int64 { return s.Counter("redis/"+what, rate, now) }
	t := traffic{conns: n("conns", 0.004), calls: n("calls", 0.42), hits: n("hits", 0.13), misses: n("misses", 0.02), expired: n("expired", 0.0009), cycle: n("cycle", 0.018), refused: s.Counter("redis/refused", 0.000004, now)}
	// A command takes about as many bytes here as the programs here say, and some come in one read.
	t.in, t.out = n("in", 38*s.Rate("redis/calls", 0.42)), n("out", 52*s.Rate("redis/calls", 0.42))
	alone := int64(float64(t.calls) * (0.84 + 0.15*float64(x.d.Machine.Seed.Int("redis/piped", 1000))/1000))
	t.reads, t.writes = alone+t.conns, alone+n("late", 0.0007)
	t.conns += int64(st.conns)
	t.calls += int64(st.calls)
	t.in += int64(st.in)
	t.out += int64(st.out)
	t.reads += int64(st.reads)
	t.writes += int64(st.writes)
	t.hits += int64(st.hits)
	t.misses += int64(st.misses)
	t.refused += int64(st.refused)
	return t
}

// usage is what each command was used for, as INFO all lists it: the programs here use a few.
func usage(m *identity.Machine, now time.Time, calls int64) (stats, latencies string) {
	for _, c := range strings.Fields("ping get set setex exists incr expire hset hgetall lpush brpop info scan ttl client|setname") {
		if m.Seed.Int("redis/uses/"+c, 4) == 0 {
			continue
		}
		n := min(m.Story.Counter("redis/uses/"+c, 0.03, now), calls/8)
		each := float64(100+m.Seed.Int("redis/takes/"+c, 900)) / 100
		stats += fmt.Sprintf("cmdstat_%s:calls=%d,usec=%d,usec_per_call=%.2f,rejected_calls=0,failed_calls=0\n", c, n, int64(float64(n)*each), each)
		at := func(times float64) float64 { return float64(int(each*times/1.003)+1)*1.003 - 0.002 } // the middle of a bucket
		latencies += fmt.Sprintf("latency_percentiles_usec_%s:p50=%.3f,p99=%.3f,p99.9=%.3f\n", c, at(0.9), at(1.5+float64(m.Seed.Int("redis/slow/"+c, 400))/100), at(7+float64(m.Seed.Int("redis/slowest/"+c, 3000))/100))
	}
	return stats, latencies
}

func info(x *conn, _ context.Context, a []string) {
	m, now := x.d.Seen(x.c.Sess.Src.Addr()).Machine, time.Now()
	up := int(now.Sub(m.Boot).Seconds()) - 24 - m.Seed.Int("redis/late", 40)
	seed, st := m.Seed, x.st
	some := func(what string, least, more int) int { return least + seed.Int("redis/"+what, more) }
	boot := fmt.Sprint(m.Boot.Unix())
	h, ratio := st.heap(seed), func(a, b int64) float64 { return float64(a) / float64(b) }
	total, t := telemetry.MemoryAt(m, now).Total*1024, x.traffic(now)
	topics, patterns, scripts := map[string]bool{}, map[string]bool{}, 0
	for _, l := range st.listeners {
		for _, t := range l.topics {
			if t[0] == 'p' {
				patterns[t] = true
			} else {
				topics[t] = true
			}
		}
	}
	for _, src := range st.scripts {
		scripts += len(src) + 120
	}
	limit, _ := strconv.Atoi(st.config["maxmemory"])
	repl := "role:master\n"
	if h, p, ok := strings.Cut(st.master, " "); ok {
		repl = fmt.Sprintf("role:slave\nmaster_host:%s\nmaster_port:%s\nmaster_link_status:down\nmaster_last_io_seconds_ago:-1\nmaster_sync_in_progress:0\nslave_read_repl_offset:0\nslave_repl_offset:0\nmaster_link_down_since_seconds:-1\nslave_priority:100\nslave_read_only:1\nreplica_announced:1\n", h, p)
	}
	mods := ""
	for _, l := range st.modules {
		mods += "module:name=" + l + ",ver=1,api=1,filters=0,usedby=[],using=[],options=[]\n"
	}
	space := ""
	for db := range st.db {
		n, ex, ttl := 0, 0, int64(0)
		for _, k := range st.keys(db) {
			n++
			if v := st.db[db][k]; !v.ttl.IsZero() {
				ex++
				ttl += time.Until(v.ttl).Milliseconds()
			}
		}
		if n > 0 {
			space += fmt.Sprintf("db%d:keys=%d,expires=%d,avg_ttl=%d\n", db, n, ex, ttl/int64(max(1, ex)))
		}
	}
	system, user := float64(m.Story.Counter("redis/cpu/sys", 910, now))/1e6, float64(m.Story.Counter("redis/cpu/user", 1020, now))/1e6
	commands, latencies := usage(m, now, t.calls)
	forks := int(m.Story.Counter("redis/forks", 0.0006, now))
	sections := []struct {
		name, body string
		long       bool // it is only shown to who asks for all
	}{
		{"Server", fmt.Sprintf("redis_version:%s\nredis_git_sha1:00000000\nredis_git_dirty:0\nredis_build_id:%s\nredis_mode:standalone\nos:Linux %s x86_64\narch_bits:64\nmonotonic_clock:POSIX clock_gettime\nmultiplexing_api:epoll\natomicvar_api:c11-builtin\ngcc_version:13.3.0\nprocess_id:%d\nprocess_supervised:systemd\nrun_id:%s\ntcp_port:%d\nserver_time_usec:%d\nuptime_in_seconds:%d\nuptime_in_days:%d\nhz:%s\nconfigured_hz:%[10]s\nlru_clock:%d\nexecutable:/usr/bin/redis-server\nconfig_file:/etc/redis/redis.conf\nio_threads_active:0\n",
			version, world.Redis.Build, m.Versions.Kernel, world.PIDOf(m, "redis"), seed.Hex("redis/run/"+boot, 40), cmp.Or(int(x.c.Sess.DstPort), 6379), now.UnixMicro(), up, up/86400, st.config["hz"], now.Unix()&0xffffff), false},
		{"Clients", fmt.Sprintf("connected_clients:%d\ncluster_connections:0\nmaxclients:%s\nclient_recent_max_input_buffer:20480\nclient_recent_max_output_buffer:0\nblocked_clients:0\ntracking_clients:0\nclients_in_timeout_table:0\n", len(st.clients)+some("clients", 1, 14), st.config["maxclients"]), false},
		{"Memory", fmt.Sprintf("used_memory:%d\nused_memory_human:%s\nused_memory_rss:%d\nused_memory_rss_human:%s\nused_memory_peak:%d\nused_memory_peak_human:%s\nused_memory_peak_perc:%.2f%%\nused_memory_overhead:%d\nused_memory_startup:%d\nused_memory_dataset:%d\nused_memory_dataset_perc:%.2f%%\nallocator_allocated:%d\nallocator_active:%d\nallocator_resident:%d\ntotal_system_memory:%d\ntotal_system_memory_human:%s\nused_memory_lua:31744\nused_memory_vm_eval:31744\nused_memory_lua_human:31.00K\nused_memory_scripts_eval:%d\nnumber_of_cached_scripts:%d\nnumber_of_functions:0\nnumber_of_libraries:0\nused_memory_vm_functions:33792\nused_memory_vm_total:65536\nused_memory_vm_total_human:64.00K\nused_memory_functions:200\nused_memory_scripts:%d\nused_memory_scripts_human:%s\nmaxmemory:%d\nmaxmemory_human:%s\nmaxmemory_policy:%s\nallocator_frag_ratio:%.2f\nallocator_frag_bytes:%d\nallocator_rss_ratio:%.2f\nallocator_rss_bytes:%d\nrss_overhead_ratio:%.2f\nrss_overhead_bytes:%d\nmem_fragmentation_ratio:%.2f\nmem_fragmentation_bytes:%d\nmem_not_counted_for_evict:0\nmem_replication_backlog:0\nmem_total_replication_buffers:0\nmem_clients_slaves:0\nmem_clients_normal:%d\nmem_cluster_links:0\nmem_aof_buffer:0\nmem_allocator:jemalloc-5.3.0\nactive_defrag_running:0\nlazyfree_pending_objects:0\nlazyfreed_objects:0\n",
			h.used, human(h.used), h.rss, human(h.rss), h.peak, human(h.peak), 100*ratio(h.used, h.peak), h.over, startUsed, h.used-h.over, 100*ratio(h.used-h.over, h.used-startUsed), h.mine, h.active, h.resident, total, human(total), scripts, len(st.scripts), scripts+200, human(int64(scripts+200)), limit, human(int64(limit)), st.config["maxmemory-policy"], ratio(h.active, h.mine), h.active-h.mine, ratio(h.resident, h.active), h.resident-h.active, ratio(h.rss, h.resident), h.rss-h.resident, ratio(h.rss, h.used), h.rss-h.used, h.clients), false},
		{"Persistence", fmt.Sprintf("loading:0\nasync_loading:0\ncurrent_cow_peak:0\ncurrent_cow_size:0\ncurrent_cow_size_age:0\ncurrent_fork_perc:0.00\ncurrent_save_keys_processed:0\ncurrent_save_keys_total:0\nrdb_changes_since_last_save:%d\nrdb_bgsave_in_progress:0\nrdb_last_save_time:%d\nrdb_last_bgsave_status:ok\nrdb_last_bgsave_time_sec:0\nrdb_current_bgsave_time_sec:-1\nrdb_saves:%d\nrdb_last_cow_size:%d\nrdb_last_load_keys_expired:%d\nrdb_last_load_keys_loaded:%d\naof_enabled:0\naof_rewrite_in_progress:0\naof_rewrite_scheduled:0\naof_last_rewrite_time_sec:-1\naof_current_rewrite_time_sec:-1\naof_last_bgrewrite_status:ok\naof_rewrites:0\naof_rewrites_consecutive_failures:0\naof_last_write_status:ok\naof_last_cow_size:0\nmodule_fork_in_progress:0\nmodule_fork_last_cow_size:0\n", st.dirty, st.saved.Unix(), forks+some("saves", 0, 4), 4096*some("cow", 80, 90), some("loaded/expired", 0, 40), some("loaded", 9, 130)), false},
		{"Stats", fmt.Sprintf("total_connections_received:%d\ntotal_commands_processed:%d\ninstantaneous_ops_per_sec:%d\ntotal_net_input_bytes:%d\ntotal_net_output_bytes:%d\ntotal_net_repl_input_bytes:0\ntotal_net_repl_output_bytes:0\ninstantaneous_input_kbps:%.2f\ninstantaneous_output_kbps:%.2f\ninstantaneous_input_repl_kbps:0.00\ninstantaneous_output_repl_kbps:0.00\nrejected_connections:0\nsync_full:0\nsync_partial_ok:0\nsync_partial_err:0\nexpired_keys:%d\nexpired_stale_perc:%.2f\nexpired_time_cap_reached_count:0\nexpire_cycle_cpu_milliseconds:%d\nevicted_keys:0\nevicted_clients:0\ntotal_eviction_exceeded_time:0\ncurrent_eviction_exceeded_time:0\nkeyspace_hits:%d\nkeyspace_misses:%d\npubsub_channels:%d\npubsub_patterns:%d\npubsubshard_channels:0\nlatest_fork_usec:%d\ntotal_forks:%d\nmigrate_cached_sockets:0\nslave_expires_tracked_keys:0\nactive_defrag_hits:0\nactive_defrag_misses:0\nactive_defrag_key_hits:0\nactive_defrag_key_misses:0\ntotal_active_defrag_time:0\ncurrent_active_defrag_time:0\ntracking_total_keys:0\ntracking_total_items:0\ntracking_total_prefixes:0\nunexpected_error_replies:0\ntotal_error_replies:%d\ndump_payload_sanitizations:0\ntotal_reads_processed:%d\ntotal_writes_processed:%d\nio_threaded_reads_processed:0\nio_threaded_writes_processed:0\nreply_buffer_shrinks:%d\nreply_buffer_expands:%d\n",
			t.conns, t.calls, int(m.Story.Gauge("redis/ops", 0, 5, now)), t.in, t.out, m.Story.Gauge("redis/in", 0.02, 0.4, now), m.Story.Gauge("redis/out", 0.01, 0.9, now), t.expired, m.Story.Gauge("redis/stale", 0, 3, now), t.cycle, t.hits, t.misses, len(topics), len(patterns), some("fork", 250, 900), forks, t.refused, t.reads, t.writes, m.Story.Counter("redis/shrinks", 0.0003, now), m.Story.Counter("redis/expands", 0.0002, now)), false},
		{"Replication", repl + fmt.Sprintf("connected_slaves:0\nmaster_failover_state:no-failover\nmaster_replid:%s\nmaster_replid2:0000000000000000000000000000000000000000\nmaster_repl_offset:0\nsecond_repl_offset:-1\nrepl_backlog_active:0\nrepl_backlog_size:1048576\nrepl_backlog_first_byte_offset:0\nrepl_backlog_histlen:0\n", x.replid()), false},
		{"CPU", fmt.Sprintf("used_cpu_sys:%.6f\nused_cpu_user:%.6f\nused_cpu_sys_children:%.6f\nused_cpu_user_children:%.6f\nused_cpu_sys_main_thread:%.6f\nused_cpu_user_main_thread:%.6f\n", system, user, float64(forks)*0.0021+float64(some("cpu/sys", 7000, 14_000))/1e6, float64(forks)*0.0009+float64(some("cpu/user", 2000, 7000))/1e6, system*(0.995-float64(some("cpu/rest", 0, 9000))/1e6), user*(0.996-float64(some("cpu/apart", 0, 7000))/1e6)), false},
		{"Modules", mods, false},
		{"Commandstats", commands, true},
		{"Errorstats", map[bool]string{true: fmt.Sprintf("errorstat_ERR:count=%d\n", t.refused)}[t.refused > 0], false},
		{"Latencystats", latencies, true},
		{"Cluster", "cluster_enabled:0\n", false},
		{"Keyspace", space, false},
	}
	want := map[string]bool{}
	for _, w := range a[1:] {
		want[strings.ToLower(w)] = true
	}
	all := len(want) == 0 || want["default"] || want["all"] || want["everything"]
	var b strings.Builder
	for _, s := range sections {
		if want[strings.ToLower(s.name)] || all && (!s.long || want["all"] || want["everything"]) {
			if b.Len() > 0 {
				b.WriteByte('\n')
			}
			b.WriteString("# " + s.name + "\n" + s.body)
		}
	}
	x.o.bulk(strings.ReplaceAll(b.String(), "\n", "\r\n"))
}
