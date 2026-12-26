package cloud

import (
	_ "embed"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/ai/web"
)

// etcdMetricsPage is what etcd 3.5.21 answers, less the numbers of the histograms.
//
//go:embed pages/etcd-metrics.txt
var etcdMetricsPage string

var etcdScrape = sync.OnceValue(func() *web.Scrape { return web.ParseScrape(etcdMetricsPage) })

// etcdLoad is what an API server makes this etcd do.
type etcdLoad struct {
	r                          *web.Req
	up                         float64 // seconds
	keys, rev, index           float64
	size, used                 float64 // of the file
	reads, writes, watches, gc float64
}

func newEtcdLoad(r *web.Req, n *etcdNotes) *etcdLoad {
	e := &etcdLoad{r: r, up: r.Now.Sub(etcdStart(r)).Seconds(), keys: float64(len(n.all(r))), rev: float64(n.rev(r))}
	e.index, e.used = e.rev+4100, float64(len(n.file(r)))
	e.size = max(float64(etcdSize(r.M)), e.used)
	e.reads, e.writes, e.watches, e.gc = e.grown("range", 17), e.rev-1, e.grown("watch", 0.012), e.grown("gc", 1.0/38)
	return e
}

func etcdStart(r *web.Req) time.Time { return r.M.Boot.Add(14 * time.Second) }

func (e *etcdLoad) grown(label string, perSecond float64) float64 {
	return math.Floor(e.r.M.Story.Rate("etcd/"+label, perSecond) * e.r.M.Story.Grown("etcd/"+label, e.up))
}

// near is a size that differs between machines, and wanders a little.
func (e *etcdLoad) near(label string, lo, hi float64) float64 {
	return math.Round((lo + (hi-lo)*e.r.M.Seed.Rand("etcd/near/"+label).Float64()) * e.r.M.Story.Gauge("etcd/near/"+label, 0.96, 1.04, e.r.Now))
}

// called is how often a client called a method, and nearly always it went well.
func (e *etcdLoad) called(labels string) float64 {
	switch label(labels, "grpc_method") {
	case "Range":
		return e.reads
	case "Txn":
		return e.writes
	case "Watch":
		return e.watches
	case "LeaseGrant":
		return e.grown("lease", 0.017)
	case "Status":
		return e.grown("status", 0.0005)
	}
	return 0
}

func (e *etcdLoad) value(name, labels string, was float64) float64 {
	heap := e.near("heap", 28e6, 90e6)
	switch name {
	case "etcd_debugging_mvcc_keys_total":
		return e.keys
	case "etcd_debugging_mvcc_current_revision":
		return e.rev
	case "etcd_debugging_mvcc_compact_revision", "etcd_debugging_mvcc_db_compaction_last":
		return max(0, e.rev-e.near("compact", 40, 200))
	case "etcd_debugging_mvcc_db_compaction_keys_total", "etcd_debugging_mvcc_events_total":
		return math.Floor(e.writes * 0.94)
	case "etcd_debugging_mvcc_range_total", "etcd_mvcc_range_total":
		return e.reads + math.Floor(e.writes/3)
	case "etcd_debugging_mvcc_total_put_size_in_bytes":
		return math.Floor(e.writes * 2914)
	case "etcd_debugging_mvcc_watch_stream_total", "etcd_debugging_mvcc_watcher_total":
		return e.near("watchers", 60, 130)
	case "etcd_debugging_lease_granted_total":
		return e.called(`grpc_method="LeaseGrant"`)
	case "etcd_debugging_server_lease_expired_total", "etcd_debugging_lease_revoked_total":
		return max(0, e.called(`grpc_method="LeaseGrant"`)-e.near("leases", 50, 70))
	case "etcd_disk_wal_write_bytes_total":
		return math.Floor(e.index*3100/4096) * 4096
	case "etcd_mvcc_db_total_size_in_bytes":
		return e.size
	case "etcd_mvcc_db_total_size_in_use_in_bytes":
		return e.used
	case "etcd_mvcc_put_total", "etcd_mvcc_txn_total":
		return e.writes
	case "etcd_mvcc_delete_total":
		return math.Floor(e.writes / 61)
	case "etcd_network_client_grpc_received_bytes_total":
		return math.Floor(e.writes*3090 + e.reads*71)
	case "etcd_network_client_grpc_sent_bytes_total":
		return math.Floor(e.reads*5200 + e.writes*140)
	case "etcd_server_proposals_applied_total", "etcd_server_proposals_committed_total":
		return e.index
	case "etcd_server_slow_apply_total":
		return e.grown("slow", 1.0/70000)
	case "etcd_server_health_success":
		return e.grown("health", 0.1)
	case "etcd_server_client_requests_total":
		return e.reads + e.writes
	case "grpc_server_started_total", "grpc_server_msg_received_total", "grpc_server_msg_sent_total":
		return e.called(labels)
	case "grpc_server_handled_total":
		switch n := e.called(labels); label(labels, "grpc_code") {
		case "OK":
			return n
		case "Unavailable":
			if label(labels, "grpc_method") == "Watch" {
				return math.Floor(n / 30)
			}
		}
		return 0
	case "process_start_time_seconds":
		return float64(etcdStart(e.r).UnixMilli()) / 1000
	case "process_cpu_seconds_total":
		return e.grown("cpu", 2.1) / 100
	case "process_resident_memory_bytes":
		return math.Floor((heap*1.5+34e6)/4096) * 4096
	case "process_open_fds", "os_fd_used":
		return e.near("files", 90, 170) + map[bool]float64{true: 3}[name == "process_open_fds"]
	case "go_goroutines":
		return e.near("goroutines", 500, 1100)
	case "go_threads":
		return e.near("threads", 18, 44)
	case "go_memstats_last_gc_time_seconds":
		return float64(e.r.Now.Add(-e.r.M.Story.Ago("etcd/gc", 38*time.Second, e.r.Now)).UnixMicro()) / 1e6
	case "go_memstats_alloc_bytes_total":
		return heap + math.Floor(e.gc*heap*0.8)
	case "go_memstats_mallocs_total":
		return math.Floor((heap + e.gc*heap*0.8) / 190)
	case "go_memstats_frees_total":
		return math.Floor(e.gc * heap * 0.8 / 190)
	case "go_memstats_heap_objects":
		return math.Floor(heap/190) + 1
	case "go_memstats_alloc_bytes", "go_memstats_heap_alloc_bytes":
		return heap
	case "go_memstats_heap_inuse_bytes":
		return math.Floor(heap*1.13/8192) * 8192
	case "go_memstats_heap_idle_bytes":
		return math.Floor(heap*0.6/8192) * 8192
	case "go_memstats_heap_sys_bytes":
		return (math.Floor(heap*1.13/8192) + math.Floor(heap*0.6/8192)) * 8192
	case "go_memstats_heap_released_bytes":
		return math.Floor(heap*0.31/8192) * 8192
	case "go_memstats_next_gc_bytes":
		return math.Round(heap * 1.31)
	case "go_memstats_sys_bytes":
		return math.Floor(heap*2/8192) * 8192
	case "go_memstats_gc_cpu_fraction":
		return e.near("gc share", 200, 900) / 1e7
	case "go_gc_duration_seconds":
		return was * e.near("pause"+labels[strings.IndexByte(labels, '=')+1:], 500, 1500) / 1000
	case "promhttp_metric_handler_requests_total":
		if strings.Contains(labels, `"200"`) {
			return e.grown("scrapes", 1.0/30)
		}
	}
	if strings.HasPrefix(name, "go_memstats_") {
		return math.Round(was * (1 + e.near(name, 300, 900)/1000))
	}
	return was
}

func (e *etcdLoad) shape(name, labels string) web.Shape {
	n := func(v, mean, spread float64) web.Shape {
		return web.Shape{N: int64(v), Mean: mean * (0.6 + 0.9*e.r.M.Seed.Rand("etcd/shape/"+name).Float64()), Spread: spread}
	}
	switch name {
	case "etcd_disk_wal_fsync_duration_seconds":
		return n(e.index*0.93, 0.0017, 0.6)
	case "etcd_disk_wal_write_duration_seconds":
		return n(e.index*0.98, 0.000011, 0.8)
	case "etcd_disk_backend_commit_duration_seconds":
		return n(e.index*0.61, 0.0034, 0.5)
	case "etcd_debugging_disk_backend_commit_write_duration_seconds":
		return n(e.index*0.61, 0.0031, 0.5)
	case "etcd_debugging_disk_backend_commit_spill_duration_seconds":
		return n(e.index*0.61, 0.00006, 0.7)
	case "etcd_debugging_disk_backend_commit_rebalance_duration_seconds":
		return n(e.index*0.61, 0.00001, 0.7)
	case "etcd_server_apply_duration_seconds":
		if strings.Contains(labels, `"Txn"`) {
			return n(e.writes, 0.00021, 0.7)
		}
		return n(2, 0.00006, 0.3)
	case "etcd_debugging_mvcc_db_compaction_total_duration_milliseconds":
		s := n(e.up/300, 9, 0.6)
		s.Whole = true
		return s
	case "etcd_debugging_mvcc_index_compaction_pause_duration_milliseconds", "etcd_debugging_mvcc_db_compaction_pause_duration_milliseconds":
		return web.Shape{N: int64(e.up / 300), Mean: 1, Spread: 0.4, Whole: true}
	case "etcd_mvcc_hash_rev_duration_seconds":
		return n(e.up/600, 0.03, 0.3)
	case "etcd_snap_fsync_duration_seconds", "etcd_debugging_snap_save_total_duration_seconds", "etcd_debugging_snap_save_marshalling_duration_seconds":
		return n(e.index/100_000, 0.002, 0.4)
	}
	return web.Shape{Mean: 1, Spread: 1}
}

// etcdMetrics is /metrics.
func etcdMetrics(r *web.Req, n *etcdNotes) string {
	e := newEtcdLoad(r, n)
	return etcdScrape().Page(r.M.Story, web.Reading{Value: e.value, Histogram: e.shape, Number: web.Number})
}
