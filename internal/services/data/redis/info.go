package redis

import (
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
type heap struct{ used, peak, over, mine, active, resident, rss int64 }

func (s *store) heap(seed identity.Seed) heap {
	some := func(what string, least, more int) int64 { return int64(least + seed.Int("redis/mem/"+what, more)) }
	h := heap{used: int64(s.used()), over: startUsed + 20_496}
	for db := range s.db {
		h.over += 72 * int64(len(s.db[db]))
	}
	h.peak = h.used + some("peak", 40_000, 200_000)
	h.mine = h.used + some("mine", 100_000, 60_000)
	h.active = h.mine + some("frag", 220_000, 200_000)
	h.resident = h.active + some("resident", 1_900_000, 1_100_000)
	h.rss = h.resident + some("rss", 5_800_000, 1_800_000)
	return h
}

func info(x *conn, _ context.Context, a []string) {
	want := "default"
	if len(a) > 1 {
		want = strings.ToLower(a[1])
	}
	if len(a) > 2 {
		x.o.fail("ERR syntax error")
		return
	}
	m, now := x.d.Seen(x.c.Sess.Src.Addr()).Machine, time.Now()
	up := int(now.Sub(m.Boot).Seconds()) - 38
	seed, st := m.Seed, x.st
	boot := fmt.Sprint(m.Boot.Unix())
	h, ratio := st.heap(seed), func(a, b int64) float64 { return float64(a) / float64(b) }
	total := telemetry.MemoryAt(m, now).Total * 1024
	calls := up/2 + st.calls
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
		repl = fmt.Sprintf("role:slave\nmaster_host:%s\nmaster_port:%s\nmaster_link_status:down\nmaster_last_io_seconds_ago:-1\nmaster_sync_in_progress:0\nslave_repl_offset:0\nmaster_link_down_since_seconds:%d\nslave_priority:100\nslave_read_only:1\n", h, p, now.Unix())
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
	sections := []struct{ name, body string }{
		{"Server", fmt.Sprintf("redis_version:%s\nredis_git_sha1:00000000\nredis_git_dirty:0\nredis_build_id:a3fdef44459b3ad6\nredis_mode:standalone\nos:Linux %s x86_64\narch_bits:64\nmultiplexing_api:epoll\natomicvar_api:atomic-builtin\ngcc_version:11.2.0\nprocess_id:%d\nrun_id:%s\ntcp_port:6379\nuptime_in_seconds:%d\nuptime_in_days:%d\nhz:%s\nconfigured_hz:%[7]s\nlru_clock:%d\nexecutable:/usr/bin/redis-server\nconfig_file:/etc/redis/redis.conf\nio_threads_active:0\n",
			version, m.Versions.Kernel, world.PIDOf(m, "redis"), seed.Hex("redis/run/"+boot, 40), up, up/86400, st.config["hz"], now.Unix()&0xffffff)},
		{"Clients", fmt.Sprintf("connected_clients:%d\nclient_recent_max_input_buffer:2\nclient_recent_max_output_buffer:0\nblocked_clients:0\ntracking_clients:0\nclients_in_timeout_table:0\n", len(st.clients))},
		{"Memory", fmt.Sprintf("used_memory:%d\nused_memory_human:%s\nused_memory_rss:%d\nused_memory_rss_human:%s\nused_memory_peak:%d\nused_memory_peak_human:%s\nused_memory_peak_perc:%.2f%%\nused_memory_overhead:%d\nused_memory_startup:%d\nused_memory_dataset:%d\nused_memory_dataset_perc:%.2f%%\nallocator_allocated:%d\nallocator_active:%d\nallocator_resident:%d\ntotal_system_memory:%d\ntotal_system_memory_human:%s\nused_memory_lua:37888\nused_memory_lua_human:37.00K\nused_memory_scripts:%d\nused_memory_scripts_human:%s\nnumber_of_cached_scripts:%d\nmaxmemory:%d\nmaxmemory_human:%s\nmaxmemory_policy:%s\nallocator_frag_ratio:%.2f\nallocator_frag_bytes:%d\nallocator_rss_ratio:%.2f\nallocator_rss_bytes:%d\nrss_overhead_ratio:%.2f\nrss_overhead_bytes:%d\nmem_fragmentation_ratio:%.2f\nmem_fragmentation_bytes:%d\nmem_not_counted_for_evict:0\nmem_replication_backlog:0\nmem_clients_slaves:0\nmem_clients_normal:20496\nmem_aof_buffer:0\nmem_allocator:jemalloc-5.2.1\nactive_defrag_running:0\nlazyfree_pending_objects:0\n",
			h.used, human(h.used), h.rss, human(h.rss), h.peak, human(h.peak), 100*ratio(h.used, h.peak), h.over, startUsed, h.used-h.over, 100*ratio(h.used-h.over, h.used-startUsed), h.mine, h.active, h.resident, total, human(total), scripts, human(int64(scripts)), len(st.scripts), limit, human(int64(limit)), st.config["maxmemory-policy"], ratio(h.active, h.mine), h.active-h.mine, ratio(h.resident, h.active), h.resident-h.active, ratio(h.rss, h.resident), h.rss-h.resident, ratio(h.rss, h.used), h.rss-h.used)},
		{"Persistence", fmt.Sprintf("loading:0\nrdb_changes_since_last_save:%d\nrdb_bgsave_in_progress:0\nrdb_last_save_time:%d\nrdb_last_bgsave_status:ok\nrdb_last_bgsave_time_sec:0\nrdb_current_bgsave_time_sec:-1\nrdb_last_cow_size:%d\naof_enabled:0\naof_rewrite_in_progress:0\naof_rewrite_scheduled:0\naof_last_rewrite_time_sec:-1\naof_current_rewrite_time_sec:-1\naof_last_bgrewrite_status:ok\naof_last_write_status:ok\naof_last_cow_size:0\nmodule_fork_in_progress:0\nmodule_fork_last_cow_size:0\n", st.dirty, st.saved.Unix(), 4096*(80+seed.Int("redis/cow", 90)))},
		{"Stats", fmt.Sprintf("total_connections_received:%d\ntotal_commands_processed:%d\ninstantaneous_ops_per_sec:%d\ntotal_net_input_bytes:%d\ntotal_net_output_bytes:%d\ninstantaneous_input_kbps:%.2f\ninstantaneous_output_kbps:%.2f\nrejected_connections:0\nsync_full:0\nsync_partial_ok:0\nsync_partial_err:0\nexpired_keys:%d\nexpired_stale_perc:0.00\nexpired_time_cap_reached_count:0\nexpire_cycle_cpu_milliseconds:%d\nevicted_keys:0\nkeyspace_hits:%d\nkeyspace_misses:%d\npubsub_channels:%d\npubsub_patterns:%d\nlatest_fork_usec:%d\nmigrate_cached_sockets:0\nslave_expires_tracked_keys:0\nactive_defrag_hits:0\nactive_defrag_misses:0\nactive_defrag_key_hits:0\nactive_defrag_key_misses:0\ntracking_total_keys:0\ntracking_total_items:0\ntracking_total_prefixes:0\nunexpected_error_replies:0\ntotal_reads_processed:%d\ntotal_writes_processed:%d\nio_threaded_reads_processed:0\nio_threaded_writes_processed:0\n",
			x.id, calls, int(m.Story.Gauge("redis/ops", 0, 5, now)), calls*61, calls*37, m.Story.Gauge("redis/in", 0.02, 0.4, now), m.Story.Gauge("redis/out", 0.01, 0.9, now), up/40, up/50, calls/2, calls/19, len(topics), len(patterns), 350+seed.Int("redis/fork", 900), calls, calls-1)},
		{"Replication", repl + fmt.Sprintf("connected_slaves:0\nmaster_replid:%s\nmaster_replid2:0000000000000000000000000000000000000000\nmaster_repl_offset:0\nsecond_repl_offset:-1\nrepl_backlog_active:0\nrepl_backlog_size:1048576\nrepl_backlog_first_byte_offset:0\nrepl_backlog_histlen:0\n", x.replid())},
		{"CPU", fmt.Sprintf("used_cpu_sys:%.6f\nused_cpu_user:%.6f\nused_cpu_sys_children:%.6f\nused_cpu_user_children:%.6f\n", float64(up)*m.Story.Rate("redis/cpu/sys", 0.00091), float64(up)*m.Story.Rate("redis/cpu/user", 0.00102), 0.007+float64(seed.Int("redis/cpu/sys", 14_000))/1e6, 0.002+float64(seed.Int("redis/cpu/user", 7_000))/1e6)},
		{"Modules", mods},
		{"Cluster", "cluster_enabled:0\n"},
		{"Keyspace", space},
	}
	var b strings.Builder
	for _, s := range sections {
		if want == "default" || want == "all" || want == "everything" || strings.EqualFold(want, s.name) {
			if b.Len() > 0 {
				b.WriteByte('\n')
			}
			b.WriteString("# " + s.name + "\n" + s.body)
		}
	}
	x.o.bulk(strings.ReplaceAll(b.String(), "\n", "\r\n"))
}
