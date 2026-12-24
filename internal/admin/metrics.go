package admin

import (
	"bytes"
	"fmt"
	"net/http"
	"runtime"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/store"
)

var escape = strings.NewReplacer(`\`, `\\`, "\n", `\n`, `"`, `\"`)

// metrics writes the counts in the Prometheus text format.
func (s *Server) metrics(w http.ResponseWriter, _ *http.Request) {
	var b bytes.Buffer
	head := func(name, kind, help string) { fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, kind) }
	one := func(name, kind, help string, v any) { head(name, kind, help); fmt.Fprintf(&b, "%s %v\n", name, v) }
	by := func(name, help, label string, l []store.Item) {
		head(name, "counter", help)
		for _, i := range l {
			fmt.Fprintf(&b, "%s{%s=\"%s\"} %d\n", name, label, escape.Replace(i.Key), i.N)
		}
	}
	v := s.o.Stats.View(1)
	by("honeypot_events_total", "Events by kind.", "event", store.Sorted(v.All.Kinds))
	by("honeypot_service_events_total", "Events by service.", "service", store.Sorted(v.All.Services))
	one("honeypot_connections", "gauge", "Connections open now.", s.o.Active())
	one("honeypot_source_networks_24h", "gauge", "Different source networks in the last 24 hours, estimated.", v.Day.Networks())
	one("honeypot_samples", "gauge", "Different files remembered.", len(s.o.Stats.Samples()))
	_, dropped := s.o.Bus.Counts()
	one("honeypot_events_dropped_total", "counter", "Events lost because the queue was full.", dropped)
	written, lost := s.o.EventLog.Counts()
	one("honeypot_log_written_total", "counter", "Events written to the log since the start.", written)
	one("honeypot_log_lost_total", "counter", "Events not written to the log, for want of disk space or because of an error.", lost)
	one("honeypot_log_sampled_out_total", "counter", "Events not written to the log because their source had had its share of the day.", s.o.EventLog.Sampled())
	one("honeypot_samples_refused_total", "counter", "Files that were only hashed: too large, over their source's share of the day, or no room.", s.o.Quarantine.Refused())
	if s.o.Turned != nil {
		refused, evicted := s.o.Turned()
		one("honeypot_connections_refused_total", "counter", "Connections closed at once for want of a place.", refused)
		one("honeypot_connections_evicted_total", "counter", "Idle connections closed to make a place for another.", evicted)
	}
	full := 0
	if s.o.EventLog.Full() {
		full = 1
	}
	one("honeypot_disk_full", "gauge", "1 while the disk is too full to write events.", full)
	head("honeypot_build_info", "gauge", "The running version.")
	fmt.Fprintf(&b, "honeypot_build_info{version=\"%s\"} 1\n", escape.Replace(s.o.Version))
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	one("process_start_time_seconds", "gauge", "When the process started.", s.start.Unix())
	one("go_goroutines", "gauge", "Goroutines.", runtime.NumGoroutine())
	one("go_memstats_heap_alloc_bytes", "gauge", "Bytes of heap in use.", m.HeapAlloc)
	one("go_memstats_sys_bytes", "gauge", "Bytes taken from the system.", m.Sys)
	one("honeypot_uptime_seconds", "gauge", "Seconds since the start.", int64(time.Since(s.start).Seconds()))
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = w.Write(b.Bytes())
}
