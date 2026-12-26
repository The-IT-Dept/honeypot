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
	"net/url"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/access"
	"github.com/the-it-dept/honeypot/internal/admin"
	"github.com/the-it-dept/honeypot/internal/bait"
	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/certs"
	_ "github.com/the-it-dept/honeypot/internal/cmds/core" // the programs of the pretend machine
	"github.com/the-it-dept/honeypot/internal/cmds/sys"
	"github.com/the-it-dept/honeypot/internal/config"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/evidence"
	"github.com/the-it-dept/honeypot/internal/fetch"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/loot"
	"github.com/the-it-dept/honeypot/internal/notify"
	"github.com/the-it-dept/honeypot/internal/pace"
	"github.com/the-it-dept/honeypot/internal/quarantine"
	"github.com/the-it-dept/honeypot/internal/record"
	_ "github.com/the-it-dept/honeypot/internal/services" // everything that can listen
	"github.com/the-it-dept/honeypot/internal/store"
	"github.com/the-it-dept/honeypot/internal/story"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/taken"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/bmc"
	"github.com/the-it-dept/honeypot/internal/world/eos"
	"github.com/the-it-dept/honeypot/internal/xcrypto/prime"
)

// What is in the state directory.
const (
	identityFile = "identity.json"
	eventDir     = "events"
	indexDir     = "index"
	promptDir    = "prompts"
	recordingDir = "recordings"
	visitorDir   = "visitors"
	sampleDir    = "samples"
	certDir      = "certs"
	statsFile    = "stats.json.gz"
	evidenceFile = "evidence.json.gz"
	primesFile   = "primes.json"
)

const (
	homes     = 1000 // attackers whose files are remembered; each may have 32 MiB, and all together budget.Files
	topValues = 2000
)

// tune sets memory limits for a machine with 2 GB, or less where the kernel lets the process have less. GOMEMLIMIT and GOGC
// in the environment win.
func tune() {
	if os.Getenv("GOMEMLIMIT") == "" {
		limit := int64(1000 << 20)
		if _, most := kernelMemory(cgroup("/")); most > 0 {
			limit = min(limit, most/100*70)
		}
		debug.SetMemoryLimit(limit)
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
	Seed   string            `json:"seed"`
	First  time.Time         `json:"first_start"`
	Asked  string            `json:"asked,omitempty"`  // what the operator had chosen when Chosen was made
	Chosen map[string]string `json:"chosen,omitempty"` // see story.Kept
}

func (s saved) write(dir string) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return writeWhole(filepath.Join(dir, identityFile), append(b, '\n'))
}

// kept is what the install has chosen so far. An operator who asks for another name, place or model gets a machine that
// agrees with it, so then everything is chosen again.
func (s *saved) kept(cfg *config.Config) *story.Kept {
	n := cfg.Names()
	asked := fmt.Sprintf("%.8s %q", s.Seed, []string{cfg.Model, n.Hostname, n.Domain, n.WinHostname, n.WinDomain, n.Organisation, n.Site})
	if s.Asked != asked {
		s.Asked, s.Chosen = asked, nil
	}
	return story.Keep(s.Chosen)
}

// readIdentity reads what loadIdentity has written. There is nothing in it before the first start, nor after one on a
// disk that was full, which leaves the file empty.
func readIdentity(dir string) (s saved, _ error) {
	path := filepath.Join(dir, identityFile)
	b, err := os.ReadFile(path) //nolint:gosec // in the operator's own directory
	if err == nil && len(b) == 0 || errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	if err := json.Unmarshal(b, &s); err != nil || s.Seed == "" || s.First.IsZero() {
		return s, fmt.Errorf("%s is damaged: put it back from a copy, or remove it and become a different machine", path)
	}
	return s, nil
}

// recallPrimes reads what savePrimes has written: where the keys of this seed are, which otherwise takes a small host
// seconds to find at each start. Without it, or if it is damaged, they are looked for again.
func recallPrimes(dir string) {
	var at map[string]int
	if b, err := os.ReadFile(filepath.Join(dir, primesFile)); err == nil && json.Unmarshal(b, &at) == nil { //nolint:gosec // in the operator's own directory
		prime.Recall(at)
	}
}

func savePrimes(dir string) error {
	at := prime.Grown()
	if at == nil {
		return nil
	}
	b, err := json.Marshal(at)
	if err != nil {
		return err
	}
	return writeWhole(filepath.Join(dir, primesFile), append(b, '\n'))
}

// loadIdentity reads the seed and the time of the first start, or makes them. A seed in the configuration wins.
func loadIdentity(dir, seed string) (saved, error) {
	s, err := readIdentity(dir)
	if err != nil {
		return s, err
	}
	if s.Seed == "" {
		s = saved{Seed: seed, First: time.Now().UTC().Truncate(time.Second)}
		if s.Seed == "" {
			s.Seed = newSeed()
		}
		if err := s.write(dir); err != nil {
			return s, err
		}
	}
	if seed != "" {
		s.Seed = seed
	}
	return s, nil
}

// writeWhole writes a file in such a way that after a power cut or on a full disk there is all of it or nothing.
func writeWhole(path string, b []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*") // made with mode 0600
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err = errors.Join(err, f.Sync(), f.Close()); err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		_ = os.Remove(f.Name())
		return err
	}
	if d, err := os.Open(filepath.Dir(path)); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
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
		if err := checkOptions(x); err != nil {
			fail(err)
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
		if _, err := address(x.Addr); err != nil {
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

// expose tells the pretend machine what it is seen to answer on, so that it has a program behind each port. A router's
// telnet is another machine's, and so are the management controllers and the switches.
func expose(cfg *config.Config) {
	p := world.Ports{TCP: map[uint16]string{}, UDP: map[uint16]string{}}
	for _, l := range cfg.Listeners {
		_, port, _ := net.SplitHostPort(l.Addr)
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || l.Options["persona"] == "router" || slices.Contains([]string{"bmc", "ipmi", "eapi"}, l.Service) {
			continue
		}
		if l.Proto != "udp" {
			p.TCP[uint16(n)] = l.Service
		}
		if l.Proto != "tcp" {
			p.UDP[uint16(n)] = l.Service
		}
	}
	world.Expose(p)
}

// fill adds the listeners of the profile, which the seed chooses from. make is for one who may make the seed.
func fill(cfg *config.Config, make bool) error {
	seed := cfg.Seed
	if cfg.Profile != "" && seed == "" {
		read := readIdentity
		if make {
			read = func(dir string) (saved, error) {
				if err := os.MkdirAll(dir, 0o700); err != nil {
					return saved{}, err
				}
				return loadIdentity(dir, "")
			}
		}
		id, err := read(cfg.StateDir)
		if err != nil && make {
			return err
		}
		seed = id.Seed
	}
	if seed == "" {
		return cfg.Fill(nil)
	}
	return cfg.Fill(identity.Seed(seed).Int)
}

// check builds everything without keeping it or writing anything.
func check(cfg *config.Config, bind bool) (warnings []string, _ error) {
	if err := fill(cfg, false); err != nil {
		return nil, err
	}
	p, warnings, wrong := validate(cfg)
	seed := cfg.Seed
	if seed == "" {
		seed = "check"
	}
	now := time.Now()
	m := identity.Named(identity.Seed(seed), cfg.Model, cfg.PublicIP, now, cfg.Names())
	bus := event.NewBus("")
	defer bus.Close()
	expose(cfg)
	d := svc.Deps{Machine: m, Homes: vfs.NewHomes(world.Build(m, now), 1), Bus: bus, Quarantine: &quarantine.Store{},
		TLS: &certs.SelfSigned{Default: m.FQDN()}, Log: slog.New(slog.DiscardHandler), Zones: cfg.Zones, Passive: p.orNil(),
		Access: access.New(cfg.Access()), Budget: budget.New(budget.Options{})}
	if _, err := cfg.FrontFiles(); err != nil {
		wrong = errors.Join(wrong, err)
	}
	if !filepath.IsAbs(cfg.StateDir) {
		warnings = append(warnings, fmt.Sprintf("state_dir: %s is under whatever directory the honeypot is started in", cfg.StateDir))
	}
	if _, err := readIdentity(cfg.StateDir); err != nil && !errors.Is(err, fs.ErrPermission) { // writable has told of that
		wrong = errors.Join(wrong, err)
	}
	if l := foreign(cfg.StateDir); len(l) > 0 {
		warnings = append(warnings, fmt.Sprintf("state_dir: not everything belongs to the owner of %[2]s, and the honeypot may not be able to read %[1]s: sudo chown -R --reference=%[2]s %[2]s", strings.Join(l, ", "), cfg.StateDir))
	}
	l, err := build(cfg, d, bind)
	for _, x := range l {
		x.close()
	}
	if bind {
		if cfg.Admin.Addr != "" {
			a, e := net.Listen("tcp", cfg.Admin.Addr)
			if e == nil {
				_ = a.Close()
			} else {
				err = errors.Join(err, fmt.Errorf("the dashboard: %w", e))
			}
		}
		err = inUse(err, len(cfg.Listeners))
		warnings = append(warnings, busy(p)...)
		if a, b, _ := portRange("", cfg.VisitorPorts, ""); a > 0 {
			warnings = append(warnings, held("visitor_ports", "a visitor's program", "", a, b)...)
		}
		warnings = append(warnings, absent(cfg.PublicIPv6)...)
	}
	return warnings, errors.Join(wrong, err)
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

func (r recorder) StartOn(machine, session string, cols, rows int) svc.Recording {
	if r.full() {
		return unrecorded{}
	}
	return r.Dir.StartOn(machine, session, cols, rows)
}

type unrecorded struct{}

func (unrecorded) Output([]byte)   {}
func (unrecorded) Input([]byte)    {}
func (unrecorded) Resize(_, _ int) {}
func (unrecorded) Close()          {}

// newcomer says what a session has come to if nobody knows its party: not the journal, which has the last day, nor the
// casebook, which goes back further.
func newcomer(book *evidence.Casebook, j *evidence.Journal) func(from netip.Addr, session string) (string, bool) {
	return func(from netip.Addr, session string) (string, bool) {
		if c, ok := book.Campaign(book.Of(session)); ok && time.Since(c.First) > time.Hour {
			return "", false
		}
		return j.First(from)
	}
}

// readBack gives the journal the last day before the start, slowly, since there are visitors to answer.
func readBack(ctx context.Context, dir string, started time.Time, j *evidence.Journal) {
	past, n, began := evidence.NewJournal(), 0, time.Now()
	past.Own = j.Own
	_, _ = store.ScanDeeds(ctx, dir, started.Add(-24*time.Hour), func(e event.Event) error {
		if n++; n%500 == 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(giveWay(time.Since(began))):
			}
			began = time.Now()
		}
		if e.Time.Before(started) {
			past.Write(e)
		}
		return nil
	})
	j.Take(past)
}

// giveWay is how long to stop after having worked for that long: three quarters of a processor are for visitors, who are
// there from the first second and take a slow machine for a pretended one. If they are many, the work itself takes longer
// and so do the stops.
func giveWay(worked time.Duration) time.Duration {
	return min(max(3*worked, 5*time.Millisecond), 2*time.Second)
}

// run is the honeypot. It returns when ctx ends, within ten seconds, or at once if something is wrong at the start.
// ready, if given, is told the addresses once all of them are open; the last is the dashboard's, if there is one.
func run(ctx context.Context, cfg *config.Config, log *slog.Logger, hup <-chan os.Signal, ready func([]net.Addr)) error {
	if err := fill(cfg, true); err != nil {
		return err
	}
	passive, warnings, err := validate(cfg)
	if err != nil {
		return err
	}
	if os.Geteuid() == 0 {
		warnings = append(warnings, "running as root: give the honeypot a user of its own, and CAP_NET_BIND_SERVICE for the low ports")
	}
	for _, w := range warnings {
		log.Warn(w)
	}
	open, err := newDoors(cfg.VisitorPorts)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return err
	}
	id, err := loadIdentity(cfg.StateDir, cfg.Seed)
	if err != nil {
		return err
	}
	dir := func(name string) string { return filepath.Join(cfg.StateDir, name) }
	age := time.Duration(cfg.Log.MaxAge)
	names := cfg.Names()
	names.Kept = id.kept(cfg)
	m := identity.Named(identity.Seed(id.Seed), cfg.Model, cfg.PublicIP, id.First, names)
	recallPrimes(cfg.StateDir)
	keep := func() error { // choices are also made while visitors look around
		if err := savePrimes(cfg.StateDir); err != nil {
			return err
		}
		if w := names.Kept.Grown(); w != nil {
			id.Chosen = w
			return id.write(cfg.StateDir)
		}
		return nil
	}

	events, err := store.OpenLog(store.Options{Dir: dir(eventDir), MaxTotal: cfg.Log.MaxBytes, Age: age, Log: log})
	if err != nil {
		return err
	}
	defer func() { _ = events.Close() }()
	index, err := store.OpenIndex(store.IndexOptions{Dir: dir(indexDir), Max: cfg.Log.MaxBytes / 16, Age: age, Full: events.Full, Log: log})
	if err != nil {
		return err
	}
	defer func() { _ = index.Close() }()
	prompts, err := store.OpenPrompts(dir(promptDir), cfg.Log.MaxBytes/32, age, events.Full)
	if err != nil {
		return err
	}
	defer func() { _ = prompts.Close() }()
	stats, recent := store.NewStats(topValues), store.NewRecent()
	if err := stats.Load(dir(statsFile)); err != nil { // the counts are lost, but not the events
		log.Error("the saved counts cannot be read, so counting begins again", "error", err)
		_ = os.Rename(dir(statsFile), dir(statsFile)+".damaged")
	}
	recent.Wait()
	book, err := casebook(cfg.StateDir)
	if err != nil {
		log.Error("the saved campaigns cannot be read, so they begin again", "error", err)
		_ = os.Rename(dir(evidenceFile), dir(evidenceFile)+".damaged")
	}
	recordings := &record.Dir{Path: dir(recordingDir), Quota: cfg.Log.Recordings}
	book.Own, book.Typed, book.Names = own(cfg, m), typed(recordings), world.KnownHere(m)
	journal := evidence.NewJournal()
	journal.Own = book.Own
	started := time.Now()
	sinks := []event.Sink{events, stats, recent, index, prompts, book, journal}
	var teller *notify.Notifier
	if cfg.Notify.URL != "" {
		teller = notify.New(notify.Options{URL: cfg.Notify.URL, PerHour: cfg.Notify.PerHour, Sensor: cfg.Sensor, New: newcomer(book, journal), Log: log})
		sinks = append(sinks, teller)
	}
	bus := event.NewBus(cfg.Sensor, sinks...)
	defer bus.Close() // before the log, so that what is queued is written
	bus.Pace(200, 2000)

	ca := certs.Options{Dir: dir(certDir), Self: certs.Of(m, certs.OpenSSL), Zones: cfg.Zones, Bus: bus, Log: log}
	if cfg.ACME.Enabled {
		ca.Email, ca.CA, ca.Wildcard, ca.PerHost = cfg.ACME.Email, cfg.ACME.CA, cfg.ACME.Wildcard, cfg.ACME.PerHost
	}
	tls, err := certs.New(ca)
	if err != nil {
		return err
	}
	fronts, err := cfg.FrontFiles()
	if err != nil {
		return err
	}
	samples := &quarantine.Store{Dir: dir(sampleDir), Quota: cfg.Log.Quarantine}
	lures := bait.New(bait.Of(m))
	recordings.Hide = lures.HideIn
	bus.Vet = func(e *event.Event) {
		samples.Note(e)
		for _, x := range lures.Watch(e) {
			bus.Emit(x)
		}
		lures.Hide(e)
	}
	expose(cfg)
	logins := cfg.Access()
	logins.Joined = func(from netip.Addr, to netip.Prefix, user, how string) {
		bus.Emit(event.Event{Kind: event.Linked, SrcIP: from, User: user, Data: map[string]any{"to": to.String(), "how": how}})
	}
	logins.Seen = func(from netip.Addr, to netip.Prefix, user, key string) {
		bus.Emit(event.Event{Kind: event.KeySeen, SrcIP: from, User: user, Key: key, Data: map[string]any{"planted_by": to.String()}})
	}
	logins.Taker = lures.Taker
	d := svc.Deps{Machine: m, Homes: vfs.NewHomes(world.Build(m, time.Now()), homes), Bus: bus, Fronts: fronts,
		Quarantine: samples, TLS: tls, Recorder: recorder{recordings, events.Full},
		Passive: passive.orNil(), Doors: open.orNil(), Log: log, Zones: cfg.Zones, Access: access.New(logins), Budget: budget.New(budget.Options{})}
	bus.Aside = d.Budget.Turns().Aside
	d.Quarantine.Aside = bus.Aside
	memory := &store.Visitors{Dir: dir(visitorDir)}
	if age > 0 {
		memory.Age = min(age, 60*24*time.Hour)
	}
	forget := func() {
		if age > 0 {
			before := time.Now().Add(-age)
			stats.Forget(before)
			recordings.Forget(before)
			samples.Forget(before)
			prompts.Forget()
			book.Forget(before)
			lures.Forget(before)
			memory.Forget()
		}
	}
	d.Memory = memory
	d.Homes.Limit(budget.Share(budget.Files))
	d.Homes.Mark = world.Marks(m)
	world.WatchKeys(m, d.Homes, d.Access)
	d.Access.Keep(svc.Shelf{Memory: memory, Kind: "access"})
	memory.OnSave(d.Access.Save)
	d.Access.Lures(lures.Passwords())
	shown := svc.Shelf{Memory: memory, Kind: "bait"}
	lures.Keep(shown)
	memory.OnSave(func() { lures.Save(shown) })
	svc.Remember(memory, "linux", d.Homes)
	away := svc.Shelf{Memory: memory, Kind: "away"}
	svc.LoadAbsences(bus, away)
	memory.OnSave(func() { svc.SaveAbsences(bus, away) })
	if cfg.Fetch.Enabled {
		d.Fetch = fetch.New(fetch.Options{MaxBytes: cfg.Fetch.MaxBytes, PerSource: cfg.Fetch.PerSource, Total: cfg.Fetch.Total, Own: []netip.Addr{cfg.PublicIP, cfg.PublicIPv6},
			Bait: func(s string) bool { return len(lures.In([]byte(s))) > 0 || loot.Hides(m, s) }, Never: sys.NeverAsked,
			Tells: func(src netip.Addr, u *url.URL) bool { return loot.Tells(m, cfg.Zones, src, u) }})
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
	if err := keep(); err != nil {
		return err
	}
	speed := cfg.Limits.Pace()
	speed.Seed = m.Seed.Rand("pace").Uint64()
	runner := &svc.Runner{Bus: bus, Limits: cfg.Limits.Service(), Log: log, Budget: d.Budget, Ignore: cfg.Ignored, Seed: m.Seed, Bait: lures,
		Pace: pace.New(speed), Taken: taken.New(func(e event.Event) { bus.Emit(e) })}
	if passive != nil {
		passive.pace = runner.Pace
	}

	ctx, stop := context.WithCancel(ctx)
	defer stop()
	if open != nil {
		if err := open.begin(ctx, d, runner); err != nil {
			return err
		}
	}
	var wg sync.WaitGroup
	if open != nil {
		wg.Go(open.wait)
	}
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
		a := admin.New(admin.Options{Token: cfg.Admin.Token, Version: versionString(), Sensor: cfg.Sensor, Stats: stats, Recent: recent, Index: index, Prompts: prompts, Evidence: book, Journal: journal, Events: dir(eventDir), EventLog: events, Bus: bus,
			Active: runner.Active, Recordings: recordings, Samples: os.DirFS(dir(sampleDir)), Quarantine: samples, Turned: runner.Turned, Machines: machines(m), Log: log})
		wg.Go(func() {
			if err := a.Serve(ctx, board); err != nil {
				log.Error("the dashboard has stopped", "error", err)
			}
		})
	}
	wg.Go(func() { // one after the other: the second reads a whole day, and there may be one core
		fill, cancel := context.WithTimeout(ctx, 3*time.Minute)
		defer cancel()
		if err := recent.Fill(fill, dir(eventDir), started); err != nil {
			log.Warn("reading the latest events back", "error", err)
		}
		if board != nil || teller != nil {
			readBack(ctx, dir(eventDir), started, journal)
		}
	})
	wg.Go(func() {
		var more []string
		for _, u := range bmc.All(m) {
			more = append(more, u.KeyLabel())
		}
		for _, w := range eos.All(m) {
			more = append(more, w.KeyLabel())
		}
		world.Prepare(ctx, m, more...)
	})
	wg.Go(func() {
		d.Budget.Watch(ctx, func(s budget.Stopped) {
			if !s.From.IsValid() {
				log.Warn("memory is short, and no visitor's program is to blame", "in use", s.All)
				return
			}
			log.Warn("memory is short: what it grew by has been stopped", "source", s.From, "what", s.What, "grew by", s.Grew, "charged", s.Held, "in use", s.All)
		})
	})
	wg.Go(func() { press(ctx, d, log) })
	if teller != nil {
		wg.Go(func() { teller.Run(ctx) })
	}
	tls.Start(ctx)
	log.Info("listening", "version", versionString(), "listeners", len(listeners), "posing as", m.FQDN(), "model", m.Model, "state", cfg.StateDir, "dashboard", cfg.Admin.Addr)
	bus.Emit(event.Event{Kind: event.Internal, Data: map[string]any{"message": "started", "version": versionString()}})
	if ready != nil {
		ready(addrs)
	}

	for _, e := range events.Unfinished() { // what may have been the end of the last process
		bus.Emit(e)
	}

	saved, pause, cleared := time.Now(), time.Duration(0), time.Time{}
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
			if time.Since(cleared) > time.Hour && store.Steady() { // on a full disk too, where it may help
				cleared = time.Now()
				events.Prune()
				forget()
				journal.Forget(time.Now().Add(-48 * time.Hour))
			}
			if err := errors.Join(stats.Save(dir(statsFile)), saveCasebook(cfg.StateDir, book), keep()); err != nil {
				log.Error("saving the counts", "error", err)
			}
			if time.Since(saved) >= pause && !events.Full() {
				saved = time.Now()
				memory.Flush()
				pause = min(60*time.Since(saved), 5*time.Minute) // a sixtieth of the time at most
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
	runner.Taken.Close()
	bus.Emit(event.Event{Kind: event.Internal, Data: map[string]any{"message": "stopped"}})
	bus.Close()
	memory.Flush()
	return errors.Join(keep(), stats.Save(dir(statsFile)), saveCasebook(cfg.StateDir, book), index.Close(), prompts.Close(), events.Close())
}
