package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/admin"
	"github.com/the-it-dept/honeypot/internal/certs"
	_ "github.com/the-it-dept/honeypot/internal/cmds/core" // the programs of the pretend machine
	_ "github.com/the-it-dept/honeypot/internal/cmds/sys"
	"github.com/the-it-dept/honeypot/internal/config"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/fetch"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/quarantine"
	"github.com/the-it-dept/honeypot/internal/record"
	_ "github.com/the-it-dept/honeypot/internal/services" // everything that can listen
	"github.com/the-it-dept/honeypot/internal/store"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
)

// What is in the state directory.
const (
	identityFile = "identity.json"
	eventDir     = "events"
	recordingDir = "recordings"
	sampleDir    = "samples"
	certDir      = "certs"
	statsFile    = "stats.json.gz"
)

const (
	homes     = 64 // attackers whose files are remembered; each may have 32 MiB
	topValues = 2000
)

// tune sets memory limits for a machine with 2 GB. GOMEMLIMIT and GOGC in the environment win.
func tune() {
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(1200 << 20)
	}
	if os.Getenv("GOGC") == "" {
		debug.SetGCPercent(75)
	}
}

func newSeed() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// saved is what makes the pretend machine the same one after a restart.
type saved struct {
	Seed  string    `json:"seed"`
	First time.Time `json:"first_start"`
}

// loadIdentity reads the seed and the time of the first start, or makes them. A seed in the configuration wins.
func loadIdentity(dir, seed string) (saved, error) {
	path := filepath.Join(dir, identityFile)
	var s saved
	b, err := os.ReadFile(path) //nolint:gosec // in the operator's own directory
	switch {
	case err == nil:
		if err := json.Unmarshal(b, &s); err != nil || s.Seed == "" || s.First.IsZero() {
			return s, fmt.Errorf("%s is damaged: put it back from a copy, or remove it and become a different machine", path)
		}
	case errors.Is(err, fs.ErrNotExist):
		s = saved{Seed: seed, First: time.Now().UTC().Truncate(time.Second)}
		if s.Seed == "" {
			s.Seed = newSeed()
		}
		b, err := json.Marshal(s)
		if err != nil {
			return s, err
		}
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // the same
		if err != nil {
			return s, err
		}
		_, err = f.Write(append(b, '\n'))
		if err := errors.Join(err, f.Sync(), f.Close()); err != nil {
			return s, err
		}
	default:
		return s, err
	}
	if seed != "" {
		s.Seed = seed
	}
	return s, nil
}

// listener is an address and the service behind it. Two addresses of one entry share a service.
type listener struct {
	name    string
	stream  net.Listener
	packets net.PacketConn
	service any
}

func (l listener) close() {
	if l.stream != nil {
		_ = l.stream.Close()
	}
	if l.packets != nil {
		_ = l.packets.Close()
	}
}

// build makes the service of each entry, and listens for it if bind is set. It reports everything that is wrong, not
// only the first thing, and then leaves nothing open.
func build(cfg *config.Config, d svc.Deps, bind bool) (out []listener, err error) {
	var errs []error
	for _, x := range cfg.Listeners {
		fail := func(err error) { errs = append(errs, fmt.Errorf("%s on %s: %w", x.Service, x.Addr, err)) }
		f, ok := svc.Lookup(x.Service)
		if !ok {
			fail(errors.New("no such service"))
			continue
		}
		d := d
		d.Options = options(cfg, x)
		s, err := f(d)
		if err != nil {
			fail(err)
			continue
		}
		_, stream := s.(svc.Service)
		_, packets := s.(svc.PacketService)
		if x.Proto != "udp" && !stream || x.Proto != "tcp" && !packets {
			fail(fmt.Errorf("it does not speak %s", x.Proto))
			continue
		}
		if _, _, err := net.SplitHostPort(x.Addr); err != nil {
			fail(err)
			continue
		}
		if !bind {
			continue
		}
		l := listener{name: x.Service, service: s}
		if x.Proto != "udp" {
			if l.stream, err = net.Listen("tcp", x.Addr); err != nil {
				fail(err)
			}
		}
		if x.Proto != "tcp" {
			if l.packets, err = net.ListenPacket("udp", x.Addr); err != nil {
				fail(err)
			}
		}
		out = append(out, l)
	}
	if len(errs) > 0 {
		for _, l := range out {
			l.close()
		}
		return nil, errors.Join(errs...)
	}
	return out, nil
}

// options are a listener's own, with those of the whole configuration that its service needs.
func options(cfg *config.Config, l config.Listener) map[string]string {
	o := map[string]string{}
	for k, v := range l.Options {
		o[k] = v
	}
	if l.Service == "dns" {
		if _, ok := o["name_servers"]; !ok && len(cfg.NameServer) > 0 {
			o["name_servers"] = strings.Join(cfg.NameServer, ",")
		}
		if _, ok := o["public_ipv6"]; !ok && cfg.PublicIPv6.IsValid() {
			o["public_ipv6"] = cfg.PublicIPv6.String()
		}
	}
	return o
}

// check builds everything without keeping it or writing anything.
func check(cfg *config.Config, bind bool) error {
	if cfg.Admin.Addr != "" {
		if err := admin.Check(cfg.Admin.Addr, cfg.Admin.Token); err != nil {
			return err
		}
	}
	p, err := newPassive(cfg.PassivePorts)
	if err != nil {
		return err
	}
	seed := cfg.Seed
	if seed == "" {
		seed = "check"
	}
	now := time.Now()
	m := identity.New(identity.Seed(seed), cfg.Model, cfg.PublicIP, now)
	bus := event.NewBus("")
	defer bus.Close()
	d := svc.Deps{Machine: m, Homes: vfs.NewHomes(world.Build(m, now), 1), Bus: bus, Quarantine: &quarantine.Store{},
		TLS: &certs.SelfSigned{Default: m.FQDN()}, Log: slog.New(slog.DiscardHandler), Zones: cfg.Zones, Passive: p.orNil()}
	l, err := build(cfg, d, bind)
	for _, x := range l {
		x.close()
	}
	if err == nil && bind && cfg.Admin.Addr != "" {
		var a net.Listener
		if a, err = net.Listen("tcp", cfg.Admin.Addr); err == nil {
			_ = a.Close()
		}
	}
	return err
}

// recorder makes no recordings while the disk is nearly full.
type recorder struct {
	*record.Dir
	full func() bool
}

func (r recorder) Start(session string, cols, rows int) svc.Recording {
	if r.full() {
		return unrecorded{}
	}
	return r.Dir.Start(session, cols, rows)
}

type unrecorded struct{}

func (unrecorded) Output([]byte)   {}
func (unrecorded) Input([]byte)    {}
func (unrecorded) Resize(_, _ int) {}
func (unrecorded) Close()          {}

// run is the honeypot. It returns when ctx ends, within ten seconds, or at once if something is wrong at the start.
// ready, if given, is told the addresses once all of them are open; the last is the dashboard's, if there is one.
func run(ctx context.Context, cfg *config.Config, log *slog.Logger, hup <-chan os.Signal, ready func([]net.Addr)) error {
	if len(cfg.Listeners) == 0 {
		return errors.New("the configuration has no listeners")
	}
	if cfg.Admin.Addr != "" {
		if err := admin.Check(cfg.Admin.Addr, cfg.Admin.Token); err != nil {
			return err
		}
	}
	if os.Geteuid() == 0 {
		log.Warn("running as root: give the honeypot a user of its own, and CAP_NET_BIND_SERVICE for the low ports")
	}
	if !cfg.PublicIP.IsValid() {
		log.Warn("public_ip is not set: the DNS service has no address to answer with, and pages name a private one")
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return err
	}
	id, err := loadIdentity(cfg.StateDir, cfg.Seed)
	if err != nil {
		return err
	}
	passive, err := newPassive(cfg.PassivePorts)
	if err != nil {
		return err
	}
	dir := func(name string) string { return filepath.Join(cfg.StateDir, name) }
	m := identity.New(identity.Seed(id.Seed), cfg.Model, cfg.PublicIP, id.First)

	events, err := store.OpenLog(store.Options{Dir: dir(eventDir), MaxTotal: cfg.Log.MaxBytes, Log: log})
	if err != nil {
		return err
	}
	defer func() { _ = events.Close() }()
	stats, recent := store.NewStats(topValues), store.NewRecent()
	if err := stats.Load(dir(statsFile)); err != nil { // the counts are lost, but not the events
		log.Error("the saved counts cannot be read, so counting begins again", "error", err)
		_ = os.Rename(dir(statsFile), dir(statsFile)+".damaged")
	}
	fill, cancel := context.WithTimeout(ctx, 5*time.Second)
	if err := recent.Fill(fill, dir(eventDir)); err != nil {
		log.Warn("reading the latest events back", "error", err)
	}
	cancel()
	bus := event.NewBus(cfg.Sensor, events, stats, recent)
	defer bus.Close() // before the log, so that what is queued is written

	ca := certs.Options{Dir: dir(certDir), Default: m.FQDN(), Address: cfg.PublicIP, Since: m.Installed, Zones: cfg.Zones, Bus: bus, Log: log}
	if cfg.ACME.Enabled {
		ca.Email, ca.CA, ca.Wildcard, ca.PerHost = cfg.ACME.Email, cfg.ACME.CA, cfg.ACME.Wildcard, cfg.ACME.PerHost
	}
	tls, err := certs.New(ca)
	if err != nil {
		return err
	}
	recordings := &record.Dir{Path: dir(recordingDir), Quota: cfg.Log.Recordings}
	d := svc.Deps{Machine: m, Homes: vfs.NewHomes(world.Build(m, time.Now()), homes), Bus: bus,
		Quarantine: &quarantine.Store{Dir: dir(sampleDir), Quota: cfg.Log.Quarantine}, TLS: tls, Recorder: recorder{recordings, events.Full},
		Passive: passive.orNil(), Log: log, Zones: cfg.Zones}
	if cfg.Fetch.Enabled {
		d.Fetch = fetch.New(fetch.Options{MaxBytes: cfg.Fetch.MaxBytes, PerSource: cfg.Fetch.PerSource, Total: cfg.Fetch.Total, Own: []netip.Addr{cfg.PublicIP, cfg.PublicIPv6}})
	}
	var board net.Listener
	if cfg.Admin.Addr != "" {
		if board, err = net.Listen("tcp", cfg.Admin.Addr); err != nil {
			return fmt.Errorf("admin: %w", err)
		}
		defer func() { _ = board.Close() }()
	}
	listeners, err := build(cfg, d, true)
	if err != nil {
		return err
	}
	runner := &svc.Runner{Bus: bus, Limits: cfg.Limits.Service(), Log: log}
	for _, p := range cfg.Ignore {
		runner.Ignore = append(runner.Ignore, netip.MustParsePrefix(p)) // config.Parse has checked it
	}

	ctx, stop := context.WithCancel(ctx)
	defer stop()
	var wg sync.WaitGroup
	var addrs []net.Addr
	for _, l := range listeners {
		if l.stream != nil {
			addrs = append(addrs, l.stream.Addr())
			wg.Go(func() { _ = runner.Serve(ctx, l.name, l.stream, l.service.(svc.Service)) })
		}
		if l.packets != nil {
			addrs = append(addrs, l.packets.LocalAddr())
			wg.Go(func() { _ = runner.ServePacket(ctx, l.name, l.packets, l.service.(svc.PacketService)) })
		}
	}
	if board != nil {
		addrs = append(addrs, board.Addr())
		a := admin.New(admin.Options{Token: cfg.Admin.Token, Version: versionString(), Sensor: cfg.Sensor, Stats: stats, Recent: recent, EventLog: events, Bus: bus,
			Active: runner.Active, Recordings: recordings, Samples: os.DirFS(dir(sampleDir)), Log: log})
		wg.Go(func() {
			if err := a.Serve(ctx, board); err != nil {
				log.Error("the dashboard has stopped", "error", err)
			}
		})
	}
	tls.Start(ctx)
	log.Info("listening", "version", versionString(), "listeners", len(listeners), "posing as", m.FQDN(), "model", m.Model, "state", cfg.StateDir, "dashboard", cfg.Admin.Addr)
	bus.Emit(event.Event{Kind: event.Internal, Data: map[string]any{"message": "started", "version": versionString()}})
	if ready != nil {
		ready(addrs)
	}

	minute := time.NewTicker(time.Minute)
	defer minute.Stop()
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
		case <-hup:
			if err := events.Reopen(); err != nil {
				log.Error("opening the event log again", "error", err)
			} else {
				log.Info("the event log is open again")
			}
		case <-minute.C:
			if events.Full() {
				continue
			}
			if err := stats.Save(dir(statsFile)); err != nil {
				log.Error("saving the counts", "error", err)
			}
		}
	}
	log.Info("stopping", "connections", runner.Active())
	stop()
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second): // a service that will not let go is let go of
		log.Warn("some connections did not end in time", "connections", runner.Active())
	}
	bus.Emit(event.Event{Kind: event.Internal, Data: map[string]any{"message": "stopped"}})
	bus.Close()
	return errors.Join(stats.Save(dir(statsFile)), events.Close())
}
