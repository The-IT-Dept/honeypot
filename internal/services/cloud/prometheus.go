package cloud

import (
	_ "embed"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/world"
)

var (
	//go:embed pages/prometheus-metrics.txt
	promMetricsPage string // of 3.8.1, a minute after its start
	//go:embed pages/prometheus.html
	promPage string
	//go:embed pages/go-pprof.html
	pprofPage string
)

const (
	promEvery  = 15             // seconds between two scrapes
	promBlock  = 7200           // seconds in one block of the database
	promRetain = 15 * 24 * 3600 // and in all of them
	promMemory = 0.9            // of the machine's is what Go may use
)

func promStart(m *identity.Machine) time.Time {
	return m.Boot.Add(m.Story.Offset("prometheus/started", 7*time.Second, 70*time.Second)).Truncate(time.Microsecond)
}

// promSelf is a Prometheus as its own metrics page describes it at one moment: what follows from the time since it
// started, and from how much it scrapes, is worked out in one place, so that the numbers agree.
type promSelf struct {
	m         *identity.Machine
	now       time.Time
	targets   int // how many it reads
	up        float64
	series    float64 // in the head
	scrapes   float64 // of each target
	blocks    float64 // written since the start
	kept      float64 // of the larger blocks they became
	headFrom  float64 // unix time of the oldest sample in memory
	heap      float64
	allocated float64
	sizes     float64 // how much memory it has, against the recording
	last      float64 // unix time of the newest sample
}

// lowest is when the oldest sample was taken that is still there: the first of the last start, or of a block of nine
// smaller ones.
func (x *promSelf) lowest() float64 {
	begun := float64(promStart(x.m).UnixMilli()) / 1000
	first := x.turn(0)
	for j := range x.targets {
		first = min(first, x.turn(j))
	}
	const block = 9 * promBlock
	return max(begun+first, math.Floor((float64(x.now.Unix())-promRetain)/block)*block+first)
}

func promAt(m *identity.Machine, now time.Time, series int) *promSelf {
	start := promStart(m)
	x := &promSelf{m: m, now: now, targets: promTargetsOf(m), up: max(0, now.Sub(start).Seconds()), series: float64(series)}
	x.scrapes = math.Floor(x.up / promEvery)
	first, last := math.Floor(float64(start.Unix())/promBlock), math.Floor(float64(now.Unix())/promBlock)
	x.headFrom = x.lowest()
	if x.blocks = max(0, last-first-1); x.blocks > 0 {
		x.headFrom = (last - 1) * promBlock
	}
	x.kept = min(math.Floor(x.blocks/9), promRetain/(9*promBlock)-1)
	x.sizes = 5 + 7*m.Seed.Rand("prometheus/size").Float64()
	x.heap = x.sizes * 13e6 * m.Story.Gauge("prometheus/heap", 0.72, 1.28, now)
	x.allocated = math.Floor(math.Pow(1.9, 1+x.sizes/6) * 1e6 * (x.up + 40*m.Story.Grown("prometheus/alloc", x.up)/41))
	for j := range x.targets {
		at := x.turn(j)
		x.last = max(x.last, math.Floor((float64(now.UnixMilli())/1000-at)/promEvery)*promEvery+at)
	}
	return x
}

// turn is when in every fifteen seconds a target is read.
func (x *promSelf) turn(job int) float64 { return promEvery * (0.02 + 0.9*promPhase(x.m, job)) }

func promTargetsOf(m *identity.Machine) (n int) {
	for _, j := range world.Scraped(m) {
		n += len(j.Targets)
	}
	return n
}

func promPhase(m *identity.Machine, job int) float64 {
	return m.Seed.Rand("prometheus/target/" + strconv.Itoa(job)).Float64()
}

// how is a trait of this server: a mean, or a share, that no two have the same.
func (x *promSelf) how(label string, lo, hi float64) float64 {
	return lo + (hi-lo)*float64(x.m.Seed.Int("prometheus/how/"+label, 1<<40))/(1<<40)
}

// sway is such a trait that changes as the server runs.
func (x *promSelf) sway(label string, lo, hi float64) float64 {
	return x.m.Story.Gauge("prometheus/sway/"+label, lo, hi, x.now) * x.how(label, 0.93, 1.07)
}

// total is the sum of n things of a usual size. Their mean is not quite the same for long.
func (x *promSelf) total(label string, n, mean float64) float64 {
	return mean * x.how(label, 0.6, 1.6) * (0.7*n + 0.3*x.m.Story.Grown("prometheus/total/"+label, n))
}

// objects are those in the heap, and freed those that were.
func (x *promSelf) objects() float64 { return math.Floor(x.heap / x.sway("object", 122, 168)) }
func (x *promSelf) freed() float64   { return math.Floor(x.total("freed", x.allocated, 1.0/143)) }
func (x *promSelf) tiny() float64    { return math.Floor(x.total("tiny", x.allocated, 1.0/3300)) }

// inUse is the heap with what is lost between the objects, and reserved all that was ever asked for.
func (x *promSelf) inUse() float64 { return math.Floor(x.heap*x.sway("spans", 1.11, 1.26)/8192) * 8192 }
func (x *promSelf) reserved() float64 {
	return math.Floor(x.sizes*13e6*x.how("reserved", 1.8, 2.3)/4194304) * 4194304
}

// logged is what was written ahead of a number of samples, in bytes.
func (x *promSelf) logged(samples float64) float64 {
	return math.Floor(samples * x.how("logged", 3.05, 3.8))
}

// grown is a total that grows by itself at so much a second.
func (x *promSelf) grown(label string, perSecond float64) float64 {
	return math.Floor(x.m.Story.Rate("prometheus/"+label, perSecond) * x.m.Story.Grown("prometheus/"+label, x.up))
}

// near is a size of this server that wanders a little about what the recording had.
func (x *promSelf) near(label string, v float64) float64 {
	f := 0.7 + 0.6*x.m.Seed.Rand("prometheus/near/"+label).Float64()
	if v *= f * x.m.Story.Gauge("prometheus/near/"+label, 0.97, 1.03, x.now); v > 1 {
		return math.Round(v)
	}
	return v
}

func (x *promSelf) samples() float64 { return x.series * x.scrapes }

// asked is how often a handler answered.
func (x *promSelf) asked(handler string) float64 {
	often := map[string]float64{"/api/v1/query": 1.0 / 900, "/api/v1/query_range": 1.0 / 260, "/api/v1/label/:name/values": 1.0 / 2600, "/api/v1/labels": 1.0 / 7000, "/api/v1/series": 1.0 / 9000, "/api/v1/metadata": 1.0 / 5000,
		"/": 1.0 / 14000, "/query": 1.0 / 16000, "/assets/*filepath": 1.0 / 8000, "/favicon.svg": 1.0 / 17000, "/api/v1/targets": 1.0 / 40000, "/api/v1/status/buildinfo": 1.0 / 30000, "/-/healthy": 1.0 / 30, "/version": 1.0 / 90000, "/graph": 1.0 / 60000}
	if handler == "/metrics" {
		return x.scrapes
	}
	return x.grown("asked"+handler, often[handler])
}

// label is the value of one label in the text of all.
func label(labels, name string) string {
	_, v, ok := strings.Cut(","+labels, ","+name+`="`)
	if !ok {
		return ""
	}
	v, _, _ = strings.Cut(v, `"`)
	return v
}

// value is what the server says for a name that the recording has as was.
func (x *promSelf) value(name, labels string, was float64) float64 {
	unix := float64(x.now.UnixMilli()) / 1000
	start := promStart(x.m)
	cut := x.how("cut", 0.93, 1) * x.series // the others had no value for a while, and so no new chunk each half hour
	chunks := x.series + math.Floor(cut*math.Floor(x.up/1800))
	inHead := min(chunks, x.series+math.Floor(cut*math.Floor((unix-x.headFrom)/1800)))
	busy := x.up * 0.004 * x.sizes
	switch name {
	case "go_info", "prometheus_build_info", "go_gc_gogc_percent", "go_gc_stack_starting_size_bytes", "process_max_fds", "process_virtual_memory_max_bytes":
		return was
	case "go_gc_gomemlimit_bytes":
		return goMemoryLimit(x.m, x.now)
	case "go_sched_gomaxprocs_threads":
		return float64(x.m.CPUs)
	case "go_threads":
		return math.Round(x.near("threads", float64(min(x.m.CPUs, 64)+9)))
	case "go_goroutines", "go_sched_goroutines_goroutines":
		return math.Round(x.m.Story.Gauge("prometheus/goroutines", 58, 74, x.now))
	case "go_gc_cycles_automatic_gc_cycles_total", "go_gc_cycles_total_gc_cycles_total", "go_gc_duration_seconds_count":
		return x.grown("gc", 1.0/45)
	case "go_gc_duration_seconds": // the least, the quarters and the most of the last cycles
		v, q := x.how("least", 1.4e-5, 5.5e-5), label(labels, "quantile")
		for _, up := range []string{"0.25", "0.5", "0.75", "1"} {
			if q >= up {
				v *= x.sway("pause"+up, 1.15, map[bool]float64{true: 5, false: 2.4}[up == "1"])
			}
		}
		return math.Floor(v*1e9) / 1e9
	case "go_gc_duration_seconds_sum":
		return x.total("stopped", x.grown("gc", 1.0/45), 0.00011)
	case "go_memstats_alloc_bytes", "go_memstats_heap_alloc_bytes":
		return math.Floor(x.heap)
	case "go_gc_heap_live_bytes":
		return math.Floor(x.heap * x.sway("live", 0.7, 0.86))
	case "go_gc_heap_goal_bytes", "go_memstats_next_gc_bytes":
		return math.Floor(x.sizes * 13e6 * x.sway("goal", 1.29, 1.45))
	case "go_memstats_heap_inuse_bytes":
		return x.inUse()
	case "go_memstats_heap_idle_bytes":
		return max(0, x.reserved()-x.inUse())
	case "go_memstats_heap_sys_bytes":
		return max(x.reserved(), x.inUse())
	case "go_memstats_sys_bytes":
		return math.Floor(x.reserved()*x.how("system", 1.12, 1.24)/4096)*4096 + 8
	case "go_memstats_heap_objects", "go_gc_heap_objects_objects":
		return x.objects()
	case "go_memstats_alloc_bytes_total", "go_gc_heap_allocs_bytes_total":
		return x.allocated + math.Floor(x.heap)
	case "go_gc_heap_frees_bytes_total":
		return x.allocated
	case "go_gc_heap_allocs_objects_total":
		return x.freed() + x.objects()
	case "go_gc_heap_frees_objects_total":
		return x.freed()
	case "go_gc_heap_tiny_allocs_objects_total":
		return x.tiny()
	case "go_memstats_mallocs_total":
		return x.freed() + x.objects() + x.tiny()
	case "go_memstats_frees_total":
		return x.freed() + x.tiny()
	case "go_memstats_last_gc_time_seconds":
		return unix - x.m.Story.Ago("prometheus/gc", 45*time.Second, x.now).Seconds()
	case "go_sync_mutex_wait_total_seconds_total":
		return x.total("mutex", busy, 1.0/900)
	case "process_cpu_seconds_total":
		return math.Round(busy*100+x.grown("cpu", 0.4)) / 100
	case "process_start_time_seconds":
		return math.Round(float64(start.UnixMilli())/10) / 100
	case "process_resident_memory_bytes":
		return math.Floor(x.sizes*13e6*x.m.Story.Gauge("prometheus/rss", 1.9, 2.05, x.now)/4096) * 4096
	case "process_virtual_memory_bytes":
		return math.Floor((1.3e9+x.sizes*3e7)/4096) * 4096
	case "process_open_fds":
		return math.Round(x.m.Story.Gauge("prometheus/files", 24, 41, x.now)) + min(x.kept, 20)
	case "process_network_receive_bytes_total":
		return math.Floor(x.total("rx", x.scrapes, 231000)) + x.grown("rx", 40)
	case "process_network_transmit_bytes_total":
		return math.Floor(x.total("tx", x.scrapes, 14100)) + x.grown("tx", 900)
	case "net_conntrack_dialer_conn_attempted_total", "net_conntrack_dialer_conn_established_total":
		if label(labels, "dialer_name") == "default" {
			return 0
		}
		return 1
	case "net_conntrack_listener_conn_accepted_total":
		return 2 + x.grown("accepted", 1.0/70)
	case "net_conntrack_listener_conn_closed_total":
		return x.grown("accepted", 1.0/70)
	case "prometheus_config_last_reload_success_timestamp_seconds":
		return float64(start.UnixMicro())/1e6 + 0.04 + 0.1*x.m.Seed.Rand("prometheus/reload").Float64()
	case "prometheus_http_requests_total":
		return x.asked(label(labels, "handler"))
	case "prometheus_engine_query_samples_total":
		return math.Floor(x.total("samples", x.asked("/api/v1/query_range"), 9713))
	case "prometheus_engine_query_duration_seconds":
		return math.NaN() // of the last ten minutes, in which nobody asked
	case "prometheus_engine_query_duration_seconds_count":
		n := x.asked("/api/v1/query") + x.asked("/api/v1/query_range")
		if label(labels, "slice") == "result_sort" {
			n = x.asked("/api/v1/query_range")
		}
		return n
	case "prometheus_engine_query_duration_seconds_sum":
		mean := map[string]float64{"inner_eval": 0.0041, "prepare_time": 0.00021, "queue_time": 0.000019, "result_sort": 0.0000024}[label(labels, "slice")]
		return x.total("slow"+labels, x.asked("/api/v1/query")+x.asked("/api/v1/query_range"), mean)
	case "prometheus_remote_storage_highest_timestamp_in_seconds", "prometheus_tsdb_head_max_time_seconds":
		return math.Floor(x.last)
	case "prometheus_tsdb_head_max_time":
		return math.Floor(x.last * 1000)
	case "prometheus_tsdb_head_min_time": // a block's edge, once the first has been written
		return x.headFrom * 1000
	case "prometheus_tsdb_head_min_time_seconds":
		return math.Floor(x.headFrom)
	case "prometheus_tsdb_lowest_timestamp": // the first sample of the oldest block there is
		return math.Floor(x.lowest() * 1000)
	case "prometheus_tsdb_lowest_timestamp_seconds":
		return math.Floor(x.lowest())
	case "promhttp_metric_handler_requests_total":
		if label(labels, "code") == "200" {
			return x.scrapes
		}
		return 0
	case "prometheus_target_interval_length_seconds":
		q, _ := strconv.ParseFloat(label(labels, "quantile"), 64)
		return promEvery + (q-0.5)*(0.002+0.009*x.m.Seed.Rand("prometheus/late").Float64())*x.m.Story.Gauge("prometheus/late", 0.6, 1.4, x.now) + x.m.Story.Gauge("prometheus/even/"+label(labels, "quantile"), -3e-5, 3e-5, x.now)
	case "prometheus_target_interval_length_seconds_count":
		return float64(x.targets) * x.scrapes
	case "prometheus_target_interval_length_seconds_sum":
		return float64(x.targets)*x.scrapes*promEvery + x.total("drift", x.scrapes, 0.0004)
	case "prometheus_target_metadata_cache_bytes":
		return math.Round(20083 * x.read(labels) * promShare[x.job(labels)] * (0.9 + 0.2*x.m.Seed.Rand("prometheus/meta/"+labels).Float64()))
	case "prometheus_target_metadata_cache_entries":
		return math.Round(226 * x.read(labels) * promShare[x.job(labels)] * (0.9 + 0.2*x.m.Seed.Rand("prometheus/meta/"+labels).Float64()))
	case "prometheus_target_scrape_pool_targets":
		return x.read(labels)
	case "prometheus_target_sync_length_seconds":
		return math.NaN() // the targets were read once, long ago
	case "prometheus_target_sync_length_seconds_sum":
		return was * (0.6 + x.m.Seed.Rand("prometheus/sync/"+labels).Float64())
	case "prometheus_tsdb_data_replay_duration_seconds":
		return was * (0.6 + 4000*x.m.Seed.Rand("prometheus/replay").Float64())
	case "prometheus_tsdb_blocks_loaded":
		return math.Mod(x.blocks, 3) + math.Mod(math.Floor(x.blocks/3), 3) + x.kept
	case "prometheus_tsdb_checkpoint_creations_total", "prometheus_tsdb_checkpoint_deletions_total", "prometheus_tsdb_head_truncations_total", "prometheus_tsdb_head_gc_duration_seconds_count", "prometheus_tsdb_wal_truncate_duration_seconds_count":
		return x.blocks
	case "prometheus_tsdb_wal_fsync_duration_seconds_count":
		return 2 * x.blocks
	case "prometheus_tsdb_head_gc_duration_seconds_sum":
		return x.total("gc2", x.blocks, 0.011)
	case "prometheus_tsdb_wal_truncate_duration_seconds_sum":
		return x.total("wal", x.blocks, 0.29)
	case "prometheus_tsdb_wal_fsync_duration_seconds_sum":
		return x.total("fsync", x.blocks, 0.0041)
	case "prometheus_tsdb_compactions_total":
		return x.compactions()
	case "prometheus_tsdb_compactions_triggered_total":
		return math.Floor(x.up / 60)
	case "prometheus_tsdb_reloads_total":
		return 1 + 2*x.compactions() + math.Floor(x.up/60)
	case "prometheus_tsdb_time_retentions_total":
		return max(0, math.Floor(x.blocks/9)-promRetain/(9*promBlock)+1)
	case "prometheus_tsdb_storage_blocks_bytes":
		return math.Floor(x.series * min(x.blocks*promBlock, promRetain) / promEvery * (1.2 + 0.5*x.m.Seed.Rand("prometheus/bytes").Float64()))
	case "prometheus_tsdb_symbol_table_size_bytes":
		return math.Floor((math.Mod(x.blocks, 3) + x.kept) * x.how("symbols", 1500, 2150))
	case "prometheus_tsdb_head_active_appenders":
		return 0
	case "prometheus_tsdb_head_chunks":
		return inHead
	case "prometheus_tsdb_head_chunks_created_total":
		return chunks
	case "prometheus_tsdb_head_chunks_removed_total":
		return max(0, chunks-inHead)
	case "prometheus_tsdb_mmap_chunks_total":
		return chunks - x.series
	case "prometheus_tsdb_head_chunks_storage_size_bytes":
		return math.Floor((inHead - x.series) * x.how("chunks", 150, 240))
	case "prometheus_tsdb_head_series", "prometheus_tsdb_head_series_created_total":
		return x.series
	case "prometheus_remote_storage_samples_in_total":
		return x.samples()
	case "prometheus_tsdb_head_samples_appended_total":
		if label(labels, "type") != "float" {
			return 0
		}
		return x.samples()
	case "prometheus_tsdb_isolation_high_watermark", "prometheus_tsdb_isolation_low_watermark":
		return float64(x.targets)*x.scrapes + x.blocks
	case "prometheus_tsdb_wal_segment_current":
		return x.blocks + math.Floor(x.up/80000)
	case "prometheus_tsdb_wal_page_flushes_total", "prometheus_tsdb_wal_record_part_writes_total":
		return math.Floor(float64(x.targets)*x.scrapes*x.how("flushes", 1.01, 1.06)) + math.Floor(x.logged(x.samples())/32768)
	case "prometheus_tsdb_wal_completed_pages_total":
		return math.Floor(x.logged(x.samples()) / 32768)
	case "prometheus_tsdb_wal_record_parts_bytes_written_total":
		return x.logged(x.samples())
	case "prometheus_tsdb_wal_record_bytes_saved_total":
		return math.Floor(x.total("saved", x.samples(), 8.9))
	case "prometheus_tsdb_wal_storage_size_bytes":
		return x.logged(x.series * (unix - x.headFrom + promBlock/2) / promEvery)
	case "prometheus_sd_received_updates_total":
		return was
	}
	if strings.HasPrefix(name, "go_") && was != 0 && !math.IsNaN(was) {
		return x.near(name, was*x.sizes/2)
	}
	return was
}

// compactions are those of the head, and of the blocks that three smaller ones became.
func (x *promSelf) compactions() float64 {
	return x.blocks + math.Floor(x.blocks/3) + math.Floor(x.blocks/9)
}

// promShare is how much each job's target says, against what this server says of itself.
var promShare = [4]float64{0.21, 1.3, 1, 0.34}

func (x *promSelf) job(labels string) int {
	i := slices.IndexFunc(promJobs[:], func(s string) bool { return s == label(labels, "scrape_job") })
	return max(i, 0)
}

// read is how many targets the job of a line has.
func (x *promSelf) read(labels string) float64 {
	return float64(len(world.Scraped(x.m)[x.job(labels)].Targets))
}

// promJobs are the jobs in the recording, in the order of world.Scraped.
var promJobs = [4]string{"dcgm", "node", "prometheus", "vllm"}

func (x *promSelf) shape(name, labels string) web.Shape {
	n := func(v float64) int64 { return int64(max(0, v)) }
	h := label(labels, "handler")
	switch name {
	case "prometheus_http_request_duration_seconds":
		mean := map[string]float64{"/metrics": 0.006, "/api/v1/query": 0.004, "/api/v1/query_range": 0.03, "/api/v1/metadata": 0.002, "/api/v1/series": 0.002, "/api/v1/label/:name/values": 0.0009}[h]
		return web.Shape{N: n(x.asked(h)), Mean: max(mean, 0.00004) * x.how(h, 0.5, 1.8), Spread: 0.8}
	case "prometheus_http_response_size_bytes":
		size := map[string]float64{"/": 29, "/-/healthy": 30, "/graph": 30, "/query": 1752, "/favicon.svg": 2777, "/version": 177, "/api/v1/status/buildinfo": 204}[h]
		if size > 0 {
			return web.Shape{N: n(x.asked(h)), Mean: size, Spread: 0.001, Sum: size * float64(n(x.asked(h))), Whole: true}
		}
		mean := map[string]float64{"/metrics": 14100, "/api/v1/query": 700, "/api/v1/query_range": 21000, "/api/v1/metadata": 9000, "/assets/*filepath": 600000, "/api/v1/targets": 2300}[h]
		return web.Shape{N: n(x.asked(h)), Mean: max(mean, 300) * x.how("size"+h, 0.6, 1.5), Spread: map[bool]float64{true: 0.05, false: 0.7}[h == "/metrics"], Whole: true}
	case "go_gc_heap_allocs_by_size_bytes":
		return web.Shape{N: n(x.freed() + x.objects()), Mean: x.how("object size", 120, 180), Spread: 1.4, Sum: x.allocated + math.Floor(x.heap)}
	case "go_gc_heap_frees_by_size_bytes":
		return web.Shape{N: n(x.freed()), Mean: x.how("object size", 120, 180), Spread: 1.4, Sum: x.allocated, Like: "frees"}
	case "go_gc_pauses_seconds", "go_sched_pauses_total_gc_seconds", "go_sched_pauses_stopping_gc_seconds":
		return web.Shape{N: 2 * n(x.grown("gc", 1.0/45)), Mean: 0.000022 * x.how("pause", 0.6, 2.2), Spread: 0.9, Like: map[bool]string{true: "stopping", false: "pauses"}[name == "go_sched_pauses_stopping_gc_seconds"]}
	case "go_sched_latencies_seconds":
		return web.Shape{N: n(x.grown("scheduled", 31)), Mean: 0.000012 * x.how("latency", 0.5, 2.5), Spread: 1.6}
	case "prometheus_tsdb_compaction_duration_seconds":
		return web.Shape{N: n(x.compactions()), Mean: 0.31 * x.how("compact", 0.4, 2.2), Spread: 0.5}
	case "prometheus_tsdb_compaction_chunk_range_seconds": // despite its name, in milliseconds
		return web.Shape{N: n(x.blocks * x.series * 4), Mean: 1.74e6, Spread: 0.12, Whole: true}
	case "prometheus_tsdb_compaction_chunk_samples":
		return web.Shape{N: n(x.blocks * x.series * 4), Mean: 118, Spread: 0.1, Whole: true}
	case "prometheus_tsdb_compaction_chunk_size_bytes":
		return web.Shape{N: n(x.blocks * x.series * 4), Mean: 190 * x.how("chunk", 0.6, 1.4), Spread: 0.8, Whole: true}
	}
	return web.Shape{Mean: 1, Spread: 1}
}

// page is /metrics, or only what is wanted of it.
func (x *promSelf) page(s *web.Scrape, only func(string) bool) string {
	jobs := world.Scraped(x.m)
	made := built["prometheus"][promVersion(x.m)]
	names := []string{"BUILD", `branch="HEAD",goarch="amd64",goos="linux",goversion="` + made[2] + `",revision="` + x.m.Story.Release("prometheus").Commit + `",tags="netgo,builtinassets",version="` + promVersion(x.m) + `"`, "GO", `version="` + made[2] + `"`}
	for i, j := range promJobs {
		if j != "prometheus" {
			names = append(names, `="`+j+`"`, `="`+jobs[i].Name+`"`)
		}
	}
	return s.Page(x.m.Story, web.Reading{Only: only, Value: x.value, Histogram: x.shape, Number: web.Number, Labels: strings.NewReplacer(names...)})
}

// promTemplate is the recorded page as this release has it, without the handlers that nobody asked here, and with the
// jobs in the order of the names that they have on this machine.
func promTemplate(m *identity.Machine) *web.Scrape {
	jobs := world.Scraped(m)
	name := func(l string) string {
		for i, j := range promJobs {
			if strings.Contains(l, `="`+j+`"`) {
				return jobs[i].Name
			}
		}
		if strings.Contains(l, `dialer_name="default"`) {
			return "default"
		}
		return ""
	}
	small := strings.HasPrefix(promVersion(m), "3.6.")
	var out, block []string
	flush := func() {
		slices.SortStableFunc(block, func(a, b string) int { return strings.Compare(name(a), name(b)) })
		out, block = append(out, block...), nil
	}
	for l := range strings.Lines(promMetricsPage) {
		switch h := label(l[strings.IndexByte(l, '{')+1:], "handler"); {
		case strings.HasPrefix(l, "#"):
			if i := strings.Index(l, ". Deprecated, check "); small && i > 0 {
				l = l[:i] + ".\n"
			}
			flush()
			out = append(out, l)
		case !strings.HasPrefix(promVersion(m), "3.8.") && h == "/api/v1/targets/relabel_steps":
		case strings.Contains("/version /graph /api/v1/targets /api/v1/status/buildinfo /-/healthy /api/v1/metadata", h) && h != "" && m.Seed.Int("prometheus/unasked"+h, 2) == 0 && !strings.HasPrefix(l, "prometheus_http_requests_total"):
		case name(l) == "":
			flush()
			out = append(out, l)
		default:
			block = append(block, l)
		}
	}
	flush()
	return web.ParseScrape(strings.Join(out, ""))
}

// files are the blocks on the disk, the oldest first.
func (x *promSelf) files() web.A {
	l, end := web.A{}, math.Floor(float64(x.now.Unix())/promBlock)-1
	from := end - x.blocks
	id := func(from, n float64) string {
		return ulid(time.Unix(int64((from+n)*promBlock)+promBlock/2, 0), "0000000000"+strings.ToUpper(world.Token(x.m.Seed, fmt.Sprint("prometheus/block/", from, n), "0123456789abcdefghjkmnpqrstvwxyz", 16)))
	}
	add := func(n float64, level int) {
		how, sources := web.O{"level", level}, web.A{}
		for i := range int(n) {
			sources = append(sources, id(from+float64(i), 1))
		}
		how = append(how, "sources", sources)
		if level > 1 {
			parents := web.A{}
			for i := 0.0; i < n; i += n / 3 {
				parents = append(parents, web.O{"ulid", id(from+i, n/3), "minTime", int64((from + i) * promBlock * 1000), "maxTime", int64((from + i + n/3) * promBlock * 1000)})
			}
			how = append(how, "parents", parents)
		}
		samples := x.series * n * promBlock / promEvery
		l = append(l, web.O{"ulid", id(from, n), "minTime", int64(from * promBlock * 1000), "maxTime", int64((from + n) * promBlock * 1000),
			"stats", web.O{"numSamples", int64(samples), "numFloatSamples", int64(samples), "numSeries", int64(x.series), "numChunks", int64(samples / 120)}, "compaction", how, "version", 1})
		from += n
	}
	if from += max(0, math.Floor(x.blocks/9)-x.kept) * 9; x.blocks > 0 {
		for range int(x.kept) {
			add(9, 3)
		}
		for range int(math.Mod(math.Floor(x.blocks/3), 3)) {
			add(3, 2)
		}
		for range int(math.Mod(x.blocks, 3)) {
			add(1, 1)
		}
	}
	return l
}

// ulid is an identifier that begins with the time at which it was made.
func ulid(t time.Time, rest string) string {
	const digits = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	b := []byte(rest)
	for i, ms := 9, t.UnixMilli(); i >= 0; i-- {
		b[i], ms = digits[ms&31], ms>>5
	}
	return string(b)
}
