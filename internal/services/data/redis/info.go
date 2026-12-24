package redis

import (
	"context"
	"crypto/sha1" //nolint:gosec // Redis names scripts by it
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/telemetry"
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

func info(x *conn, _ context.Context, a []string) {
	want := "default"
	if len(a) > 1 {
		want = strings.ToLower(a[1])
	}
	if len(a) > 2 {
		x.o.fail("ERR syntax error")
		return
	}
	m, now := x.d.Machine, time.Now()
	up := int(now.Sub(m.Boot).Seconds()) - 38
	seed, st := m.Seed, x.st
	boot := fmt.Sprint(m.Boot.Unix())
	used := int64(1_104_152 + 96*x.st.calls)
	for db := range st.db {
		for k, v := range st.db[db] {
			used += int64(v.size() + len(k))
		}
	}
	peak := used + 58_632
	total := telemetry.MemoryAt(m, now).Total * 1024
	calls := up/2 + st.calls
	repl := "role:master\n"
	if h, p, ok := strings.Cut(st.master, " "); ok {
		repl = fmt.Sprintf("role:slave\nmaster_host:%s\nmaster_port:%s\nmaster_link_status:down\nmaster_last_io_seconds_ago:-1\nmaster_sync_in_progress:0\nslave_repl_offset:0\nmaster_link_down_since_seconds:%d\nslave_priority:100\nslave_read_only:1\n", h, p, now.Unix())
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
		{"Server", fmt.Sprintf("redis_version:%s\nredis_git_sha1:00000000\nredis_git_dirty:0\nredis_build_id:a3fdef44459b3ad6\nredis_mode:standalone\nos:Linux %s x86_64\narch_bits:64\nmultiplexing_api:epoll\natomicvar_api:atomic-builtin\ngcc_version:11.2.0\nprocess_id:%d\nrun_id:%s\ntcp_port:6379\nuptime_in_seconds:%d\nuptime_in_days:%d\nhz:10\nconfigured_hz:10\nlru_clock:%d\nexecutable:/usr/bin/redis-server\nconfig_file:/etc/redis/redis.conf\nio_threads_active:0\n",
			version, m.Versions.Kernel, 1100+seed.Int("redis/pid", 900), seed.Hex("redis/run/"+boot, 40), up, up/86400, now.Unix()&0xffffff)},
		{"Clients", "connected_clients:2\nclient_recent_max_input_buffer:2\nclient_recent_max_output_buffer:0\nblocked_clients:0\ntracking_clients:0\nclients_in_timeout_table:0\n"},
		{"Memory", fmt.Sprintf("used_memory:%d\nused_memory_human:%s\nused_memory_rss:%d\nused_memory_rss_human:%s\nused_memory_peak:%d\nused_memory_peak_human:%s\nused_memory_peak_perc:%.2f%%\nused_memory_overhead:830328\nused_memory_startup:809832\nused_memory_dataset:%d\nused_memory_dataset_perc:%.2f%%\nallocator_allocated:%d\nallocator_active:%d\nallocator_resident:%d\ntotal_system_memory:%d\ntotal_system_memory_human:%s\nused_memory_lua:37888\nused_memory_lua_human:37.00K\nused_memory_scripts:0\nused_memory_scripts_human:0B\nnumber_of_cached_scripts:0\nmaxmemory:0\nmaxmemory_human:0B\nmaxmemory_policy:%s\nallocator_frag_ratio:1.30\nallocator_frag_bytes:299344\nallocator_rss_ratio:2.80\nallocator_rss_bytes:2347008\nrss_overhead_ratio:2.84\nrss_overhead_bytes:6725632\nmem_fragmentation_ratio:%.2f\nmem_fragmentation_bytes:%d\nmem_not_counted_for_evict:0\nmem_replication_backlog:0\nmem_clients_slaves:0\nmem_clients_normal:20496\nmem_aof_buffer:0\nmem_allocator:jemalloc-5.2.1\nactive_defrag_running:0\nlazyfree_pending_objects:0\n",
			used, human(used), used+9_501_016, human(used+9_501_016), peak, human(peak), 100*float64(used)/float64(peak), used-830328, 100*float64(used-830328)/float64(used-809832), used+129_032, used+428_376, used+2_775_384, total, human(total), st.config["maxmemory-policy"], float64(used+9_501_016)/float64(used), 9_501_016)},
		{"Persistence", fmt.Sprintf("loading:0\nrdb_changes_since_last_save:%d\nrdb_bgsave_in_progress:0\nrdb_last_save_time:%d\nrdb_last_bgsave_status:ok\nrdb_last_bgsave_time_sec:0\nrdb_current_bgsave_time_sec:-1\nrdb_last_cow_size:450560\naof_enabled:0\naof_rewrite_in_progress:0\naof_rewrite_scheduled:0\naof_last_rewrite_time_sec:-1\naof_current_rewrite_time_sec:-1\naof_last_bgrewrite_status:ok\naof_last_write_status:ok\naof_last_cow_size:0\nmodule_fork_in_progress:0\nmodule_fork_last_cow_size:0\n", st.dirty, st.saved.Unix())},
		{"Stats", fmt.Sprintf("total_connections_received:%d\ntotal_commands_processed:%d\ninstantaneous_ops_per_sec:1\ntotal_net_input_bytes:%d\ntotal_net_output_bytes:%d\ninstantaneous_input_kbps:0.05\ninstantaneous_output_kbps:0.02\nrejected_connections:0\nsync_full:0\nsync_partial_ok:0\nsync_partial_err:0\nexpired_keys:%d\nexpired_stale_perc:0.00\nexpired_time_cap_reached_count:0\nexpire_cycle_cpu_milliseconds:%d\nevicted_keys:0\nkeyspace_hits:%d\nkeyspace_misses:%d\npubsub_channels:0\npubsub_patterns:0\nlatest_fork_usec:612\nmigrate_cached_sockets:0\nslave_expires_tracked_keys:0\nactive_defrag_hits:0\nactive_defrag_misses:0\nactive_defrag_key_hits:0\nactive_defrag_key_misses:0\ntracking_total_keys:0\ntracking_total_items:0\ntracking_total_prefixes:0\nunexpected_error_replies:0\ntotal_reads_processed:%d\ntotal_writes_processed:%d\nio_threaded_reads_processed:0\nio_threaded_writes_processed:0\n",
			x.id, calls, calls*61, calls*37, up/40, up/50, calls/2, calls/19, calls, calls-1)},
		{"Replication", repl + fmt.Sprintf("connected_slaves:0\nmaster_replid:%s\nmaster_replid2:0000000000000000000000000000000000000000\nmaster_repl_offset:0\nsecond_repl_offset:-1\nrepl_backlog_active:0\nrepl_backlog_size:1048576\nrepl_backlog_first_byte_offset:0\nrepl_backlog_histlen:0\n", seed.Hex("redis/replid/"+boot, 40))},
		{"CPU", fmt.Sprintf("used_cpu_sys:%.6f\nused_cpu_user:%.6f\nused_cpu_sys_children:0.013206\nused_cpu_user_children:0.004823\n", float64(up)*0.00091, float64(up)*0.00102)},
		{"Modules", ""},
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
