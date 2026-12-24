package admin

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/store"
)

func inNet(addr, network string) bool {
	a, err := netip.ParseAddr(addr)
	p, err2 := netip.ParsePrefix(network)
	return err == nil && err2 == nil && p.Contains(a)
}

// row is an event as the live page shows it, already made safe.
type row struct {
	Time    string `json:"time"`
	Session string `json:"session"`
	Source  string `json:"source"`
	Service string `json:"service"`
	Kind    string `json:"kind"`
	Line    string `json:"line"`
}

func rowOf(e event.Event) row {
	r := row{Time: e.Time.UTC().Format("15:04:05"), Session: store.Show(e.Session), Service: store.Show(e.Service), Kind: store.Show(string(e.Kind)), Line: store.Line(e)}
	if e.SrcIP.IsValid() {
		r.Source = e.SrcIP.String()
	}
	return r
}

func (s *Server) live(w http.ResponseWriter, _ *http.Request) { s.show(w, http.StatusOK, "live", nil) }

// events streams events to the live page: first the latest, then the new ones a few times a second, at most a hundred
// at once, since nobody reads faster.
func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	const batch = 100
	c := make(chan event.Event, 256)
	missed, stop, ok := s.o.Recent.Watch(c)
	if !ok {
		http.Error(w, "Too many live pages are open.", http.StatusServiceUnavailable)
		return
	}
	defer stop()
	w.Header().Set("Content-Type", "text/event-stream")
	out := http.NewResponseController(w)
	send := func(l []row, missed uint64) bool {
		b, err := json.Marshal(map[string]any{"rows": l, "missed": missed, "active": s.o.Active()})
		if err != nil {
			return false
		}
		_ = out.SetWriteDeadline(time.Now().Add(10 * time.Second))
		_, err = fmt.Fprintf(w, "data: %s\n\n", b)
		return err == nil && out.Flush() == nil
	}
	var l []row
	for _, e := range s.o.Recent.Events(batch) {
		l = append(l, rowOf(e))
	}
	if !send(l, 0) {
		return
	}
	t := time.NewTicker(250 * time.Millisecond)
	defer t.Stop()
	idle := 0
	for {
		select {
		case <-r.Context().Done():
			return
		case <-t.C:
		}
		l = l[:0]
	drain:
		for len(l) < batch {
			select {
			case e := <-c:
				l = append(l, rowOf(e))
			default:
				break drain
			}
		}
		if idle++; len(l) == 0 && idle < 20 {
			continue
		}
		idle = 0
		if !send(l, missed()) {
			return
		}
	}
}
