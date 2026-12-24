package main

import (
	"bytes"
	"context"
	"io"
	"math/rand/v2"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/config"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/store"
	"github.com/the-it-dept/honeypot/internal/svc"
)

// all is a configuration with every service on a free port of loopback.
func all(t *testing.T) *config.Config {
	cfg := parse(t, "state_dir: "+filepath.Join(t.TempDir(), "state")+"\nmodel: b200\npublic_ip: 203.0.113.10\nzones: [example.test]\nlimits: {connections_per_source: 2000}")
	for _, n := range svc.Names() {
		for _, proto := range []string{"tcp", "udp"} {
			one := *cfg
			one.Listeners = []config.Listener{{Service: n, Addr: "127.0.0.1:0", Proto: proto}}
			if _, err := check(&one, false); err == nil {
				cfg.Listeners = append(cfg.Listeners, one.Listeners[0])
			}
		}
	}
	return cfg
}

// Every service gets what no client of its own would send. None may panic, and none may keep the honeypot from stopping.
func TestNoServiceMindsRubbish(t *testing.T) {
	cfg := all(t)
	if len(cfg.Listeners) < len(svc.Names()) {
		t.Fatalf("%d listeners for %d services", len(cfg.Listeners), len(svc.Names()))
	}
	addrs, stop := start(t, cfg, nil)
	r := rand.New(rand.NewPCG(1, 2))
	noise := make([]byte, 3000)
	for i := range noise {
		noise[i] = byte(r.Uint32())
	}
	payloads := [][]byte{nil, {0}, noise, bytes.Repeat([]byte{0xff}, 1200), make([]byte, 1200), bytes.Repeat([]byte("A"), 1400), bytes.Repeat([]byte("\r\n"), 600),
		[]byte("GET /\xff%zz?a=%n HTTP/1.1\r\nHost: \x00\r\nContent-Length: 99999999999999\r\n\r\n"),
		[]byte("POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\n"),
		append([]byte{0x16, 3, 1, 0xff, 0xff, 1, 0xff, 0xff, 0xff}, noise[:600]...),
		append([]byte{3, 0, 0xff, 0xff}, noise[:900]...), append([]byte{0x7f, 0xff, 0xff, 0xff}, noise[:900]...), append([]byte{0xff, 0xff, 0xff, 0x7f}, noise[:900]...)}
	var wg sync.WaitGroup
	slots := make(chan struct{}, 200)
	for _, a := range addrs {
		for _, p := range payloads {
			slots <- struct{}{}
			wg.Go(func() {
				defer func() { <-slots }()
				c, err := net.Dial(a.Network(), a.String())
				if err != nil {
					t.Errorf("%s: %v", a, err)
					return
				}
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(400 * time.Millisecond))
				_, _ = c.Write(p)
				if tc, ok := c.(*net.TCPConn); ok && len(p)%2 == 0 {
					_ = tc.CloseWrite()
				}
				n, _ := io.Copy(io.Discard, io.LimitReader(c, 1<<20))
				if a.Network() == "udp" && int(n) > max(len(p), 512) {
					t.Errorf("%s: %d bytes for %d", a, n, len(p))
				}
			})
		}
	}
	wg.Wait()
	stop()
	opened := map[string]bool{}
	if _, err := store.Scan(context.Background(), filepath.Join(cfg.StateDir, eventDir), time.Time{}, func(e event.Event) error {
		opened[e.Service] = true
		if e.Kind == event.Internal && e.Data["panic"] != nil {
			t.Errorf("%s panicked: %v\n%v", e.Service, e.Data["panic"], e.Data["stack"])
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, l := range cfg.Listeners {
		if l.Proto == "tcp" && !opened[l.Service] {
			t.Errorf("%s recorded nothing", l.Service)
		}
	}
}
