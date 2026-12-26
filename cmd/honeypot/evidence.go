package main

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/bait"
	"github.com/the-it-dept/honeypot/internal/config"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/evidence"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/names"
	"github.com/the-it-dept/honeypot/internal/record"
	"github.com/the-it-dept/honeypot/internal/report"
	"github.com/the-it-dept/honeypot/internal/store"
	"github.com/the-it-dept/honeypot/internal/story"
	"github.com/the-it-dept/honeypot/internal/world"
)

// casebook reads what was saved of the evidence. Without a file it is empty.
func casebook(dir string) (*evidence.Casebook, error) {
	c := evidence.New()
	f, err := os.Open(filepath.Join(dir, evidenceFile)) //nolint:gosec // in the operator's own directory
	if errors.Is(err, fs.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	defer func() { _ = f.Close() }()
	z, err := gzip.NewReader(f)
	if err != nil {
		return c, err
	}
	if err := c.Load(z); err != nil {
		return evidence.New(), err
	}
	return c, nil
}

func saveCasebook(dir string, c *evidence.Casebook) error {
	var b bytes.Buffer
	z, _ := gzip.NewWriterLevel(&b, gzip.BestSpeed)
	if err := errors.Join(c.Save(z), z.Close()); err != nil {
		return err
	}
	return writeWhole(filepath.Join(dir, evidenceFile), b.Bytes())
}

// own reports which hosts are this machine: whoever has it call itself is not known by that.
func own(cfg *config.Config, m *identity.Machine) func(host string) bool {
	mine := []string{m.Domain}
	for _, z := range cfg.Zones {
		mine = append(mine, strings.ToLower(strings.Trim(z, ".")))
	}
	coins := world.WalletsOf(m).Addresses()
	keys := map[string]bool{}
	for _, x := range bait.Of(m) {
		keys[x.Key] = x.Key != ""
	}
	return func(host string) bool {
		if k, ok := strings.CutSuffix(host, evidence.OwnKey); ok && keys[k] {
			return true
		}
		if a, ok := strings.CutSuffix(host, evidence.OwnWallet); ok && coins[a] {
			return true
		}
		if evidence.Local(host) || cfg.PublicIP.IsValid() && host == cfg.PublicIP.Unmap().String() || cfg.PublicIPv6.IsValid() && host == cfg.PublicIPv6.String() {
			return true
		}
		for _, d := range mine {
			if d != "" && (host == d || strings.HasSuffix(host, "."+d)) {
				return true
			}
		}
		return false
	}
}

// machines are the names of all of the site but the first: servers, and then switches and controllers.
func machines(m *identity.Machine) (l []string) {
	for _, h := range world.Peers(m) {
		l = append(l, h.Name)
	}
	if names.Devices != nil {
		for _, h := range names.Devices(m) {
			l = append(l, h.Name)
		}
	}
	return l
}

// own is that of the honeypot whose state is in dir. Without its configuration it is that of the machine which the seed
// alone makes.
func (c *cli) own(dir string) func(host string) bool {
	cfg, err := config.Load(c.fs.Lookup("config").Value.String())
	if err != nil {
		cfg = &config.Config{}
	}
	id, err := readIdentity(dir)
	if err != nil || id.Seed == "" {
		return evidence.Local
	}
	return own(cfg, machineOf(cfg, id))
}

// machineOf is the machine of an install.
func machineOf(cfg *config.Config, id saved) *identity.Machine {
	n := cfg.Names()
	if len(cfg.Listeners) > 0 {
		n.Kept = id.kept(cfg)
	} else { // it could not be read, so nobody knows whether another was asked for since
		n.Kept = story.Keep(id.Chosen)
	}
	return identity.Named(identity.Seed(cmp.Or(cfg.Seed, id.Seed)), cfg.Model, cfg.PublicIP, id.First, n)
}

// typed says how the terminals of a session were typed at, from the beginning of their recordings.
func typed(d *record.Dir) func(session string) evidence.Keys {
	return func(session string) (k evidence.Keys) {
		for _, id := range d.Of(session)[:min(1, len(d.Of(session)))] {
			f, err := d.Open(id)
			if err != nil {
				return k
			}
			if _, l, err := record.Read(io.LimitReader(f, 256<<10)); err == nil {
				k = evidence.Typing(l)
			}
			_ = f.Close()
		}
		return k
	}
}

// ours are the words that must not be in anything that is given away.
func ours(cfg *config.Config, id saved) *evidence.Words {
	more := append([]string{cfg.Sensor, cfg.Admin.Token, cfg.ACME.Email}, append(slices.Clone(cfg.Zones), cfg.NameServer...)...)
	for _, a := range []netip.Addr{cfg.PublicIP, cfg.PublicIPv6} {
		if a.IsValid() {
			more = append(more, a.String())
		}
	}
	return evidence.Ours(machineOf(cfg, id), time.Now(), more...)
}

func (c *cli) export(args []string) error {
	path := c.configFlag()
	dir := c.fs.String("state", "", "the state `directory`, instead of the one in the configuration")
	about := "how to write it:"
	for _, f := range evidence.Formats {
		about += "\n  " + f[0] + ": " + f[1]
	}
	format := c.fs.String("format", "json", about+"\n")
	since := c.fs.String("since", "7d", "what was seen from this `time` on: 24h or 7d ago, or 2026-12-24; empty for everything")
	public := c.fs.Bool("public", false, "only what can be given to anybody: brought by three networks or more, without a word of this machine or a sign of where it is")
	if _, err := c.parse(args, 0); err != nil {
		return err
	}
	from, err := report.Since(*since, time.Now())
	if err != nil {
		return err
	}
	cfg, err := config.Load(*path)
	if err != nil {
		if *public || *dir == "" { // without it nobody knows what must not be told
			return fmt.Errorf("%s: %w", *path, err)
		}
		cfg = &config.Config{}
	}
	if *dir != "" {
		cfg.StateDir = *dir
	}
	id, err := readIdentity(cfg.StateDir)
	if err != nil {
		return err
	}
	if id.Seed == "" {
		return fmt.Errorf("%s: no honeypot has run there", cfg.StateDir)
	}
	if cfg.Seed != "" {
		id.Seed = cfg.Seed
	}
	book, err := casebook(cfg.StateDir)
	if err != nil {
		return fmt.Errorf("%s: %w", evidenceFile, err)
	}
	book.Own = own(cfg, machineOf(cfg, id)) // older versions let some of ours in
	who := &evidence.Sources{Ignore: cfg.Ignored}
	if _, err := store.ScanDeeds(c.ctx, filepath.Join(cfg.StateDir, eventDir), from, func(e event.Event) error { who.Write(e); return nil }); err != nil {
		return err
	}
	l := book.Indicators(from, who)
	if *public {
		l = evidence.Public(l, book.Campaigns(from), ours(cfg, id), func(sum string) ([]byte, bool) {
			b, err := os.ReadFile(filepath.Join(cfg.StateDir, sampleDir, filepath.Base(sum))) //nolint:gosec // a hash
			return b, err == nil
		})
	}
	if err := evidence.Export(c.out, *format, l); err != nil {
		return err
	}
	_, err = fmt.Fprintf(c.err, "%d indicators\n", len(l))
	return err
}

func (c *cli) campaigns(args []string) error {
	state := c.stateDir()
	since := c.fs.String("since", "7d", "those heard of from this `time` on: 24h or 7d ago, or 2026-12-24; empty for all")
	asJSON := c.fs.Bool("json", false, "write JSON")
	rest, err := c.parse(args, 1)
	if err != nil {
		return err
	}
	from, err := report.Since(*since, time.Now())
	if err != nil {
		return err
	}
	dir, err := state()
	if err != nil {
		return err
	}
	book, err := casebook(dir)
	if err != nil {
		return err
	}
	if len(rest) == 0 {
		return report.Campaigns(c.out, book.Campaigns(from), *asJSON)
	}
	x, ok := book.Campaign(rest[0])
	if !ok {
		return fmt.Errorf("no campaign %q: honeypot campaigns lists those there are", rest[0])
	}
	return report.Campaign(c.out, x, *asJSON)
}
