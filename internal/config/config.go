// Package config reads the honeypot's configuration.
package config

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/mail"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"go.yaml.in/yaml/v3"

	"github.com/the-it-dept/honeypot/deploy"
	"github.com/the-it-dept/honeypot/internal/access"
	"github.com/the-it-dept/honeypot/internal/pace"
	"github.com/the-it-dept/honeypot/internal/source"
	"github.com/the-it-dept/honeypot/internal/story"
	"github.com/the-it-dept/honeypot/internal/svc"
)

// Config is the whole file. deploy/honeypot.example.yaml documents each field.
type Config struct {
	Sensor   string `yaml:"sensor"`
	StateDir string `yaml:"state_dir"`
	Seed     string `yaml:"seed"` // empty: made on first run and kept in the state directory
	Model    string `yaml:"model"`
	// The names of the pretend machines and of who owns them. Each one left empty comes from the seed.
	Hostname        string `yaml:"hostname"`
	Domain          string `yaml:"domain"`
	WindowsHostname string `yaml:"windows_hostname"`
	WindowsDomain   string `yaml:"windows_domain"`
	Organisation    string `yaml:"organisation"`
	// Site is the town the machine stands in, "fra", or its country, "DE". Empty comes from the seed.
	Site string `yaml:"site"`
	// Network is whose public_ip is, "AS64500 Example Networks", for scripts that ask a web page about it.
	Network string `yaml:"network"`
	// Bait is how many products the web root poses as: a few that the seed picks ("seeded"), or "all".
	Bait string `yaml:"bait"`
	// AgentNotes is whether notes ask visitors that are language models who they are: "on" (the default) or "off".
	AgentNotes string `yaml:"agent_notes"`
	Logins     Logins `yaml:"logins"`
	// Fronts is a directory with the files of the products' own web pages, recorded by deploy/capture-fronts.sh.
	Fronts   string     `yaml:"fronts"`
	PublicIP netip.Addr `yaml:"public_ip"`
	// PublicIPv6 is optional; DNS answers AAAA with it.
	PublicIPv6 netip.Addr `yaml:"public_ipv6"`
	// Profile is a ready set of listeners, of deploy.Profiles, which Fill adds to those in Listeners.
	Profile    string     `yaml:"profile"`
	Listeners  []Listener `yaml:"listeners"`
	Zones      []string   `yaml:"zones"`
	NameServer []string   `yaml:"name_servers"` // for the zones' NS records
	ACME       ACME       `yaml:"acme"`
	Fetch      Fetch      `yaml:"fetch"`
	Log        Log        `yaml:"log"`
	Admin      Admin      `yaml:"admin"`
	Notify     Notify     `yaml:"notify"`
	Limits     Limits     `yaml:"limits"`
	// PassivePorts is the range for FTP data connections, "50100-50150". Empty means FTP transfers are refused.
	PassivePorts string `yaml:"passive_ports"`
	// VisitorPorts is the range in which a program of a visitor's that listens can be reached from the network by that
	// visitor, "8000-8999". Empty means that only the pretend machine reaches it.
	VisitorPorts string   `yaml:"visitor_ports"`
	Ignore       []string `yaml:"ignore"` // addresses and networks
	// Ignored is what Parse made of it.
	Ignored []netip.Prefix `yaml:"-"`
}

// Listener starts a service on an address.
type Listener struct {
	Service string            `yaml:"service"`
	Addr    string            `yaml:"addr"`  // ":22"
	Proto   string            `yaml:"proto"` // tcp (the default), udp or both
	Options map[string]string `yaml:"options"`
}

// ACME gets real certificates for names in Zones. Names outside them, and names past the budget, get self-signed ones.
type ACME struct {
	Enabled bool   `yaml:"enabled"`
	Email   string `yaml:"email"`
	CA      string `yaml:"ca"` // directory URL; empty means Let's Encrypt
	// Wildcard gets *.zone at start through DNS-01, which the honeypot's own DNS service answers.
	Wildcard bool `yaml:"wildcard"`
	// PerHost is how many certificates a day may be issued for single names. Each one goes in the public certificate
	// logs, which is where scanners find new names. 0 means none.
	PerHost int `yaml:"per_host_daily"`
}

// Logins is which credentials get in; internal/access explains it.
type Logins struct {
	Policy      string `yaml:"policy"` // first (the default) or any
	RejectFirst int    `yaml:"reject_first"`
}

// Names are what the operator chose instead of the seed.
func (c *Config) Names() story.Options {
	return story.Options{Hostname: c.Hostname, Domain: c.Domain, WinHostname: c.WindowsHostname, WinDomain: c.WindowsDomain, Organisation: c.Organisation, Site: c.Site, Network: c.Network, AllBait: c.Bait == "all", NoNotes: c.AgentNotes == "off"}
}

// Access is the policy for logins.
func (c *Config) Access() access.Options {
	return access.Options{Any: c.Logins.Policy == "any", RejectFirst: c.Logins.RejectFirst}
}

// Fetch lets the fake wget and curl really download, so payloads can be kept.
type Fetch struct {
	Enabled   bool  `yaml:"enabled"`
	MaxBytes  int64 `yaml:"max_bytes"`
	PerSource int   `yaml:"per_source_hourly"`
	Total     int   `yaml:"total_hourly"`
}

// Age is a time to keep something for: "90d", or what Go takes ("36h"). 0 is for ever.
type Age time.Duration

// UnmarshalText implements encoding.TextUnmarshaler.
func (a *Age) UnmarshalText(b []byte) error {
	s := string(b)
	d, err := time.ParseDuration(s)
	if n, ok := strings.CutSuffix(s, "d"); ok {
		var days int
		if days, err = strconv.Atoi(n); days < 0 || days > 36500 {
			err = strconv.ErrRange
		}
		d = time.Duration(days) * 24 * time.Hour
	}
	if err != nil || d != 0 && d < 24*time.Hour {
		return fmt.Errorf("%q is not a time such as 90d, of a day or more", s)
	}
	*a = Age(d)
	return nil
}

// Log bounds what is kept.
type Log struct {
	MaxAge     Age   `yaml:"max_age"`    // of anything a visitor left or did
	MaxBytes   int64 `yaml:"max_bytes"`  // all event logs together
	Quarantine int64 `yaml:"quarantine"` // bytes of samples
	Recordings int64 `yaml:"recordings"` // bytes of terminal recordings
}

// Admin is the operator's dashboard. Keep it on loopback and reach it through an SSH tunnel.
type Admin struct {
	Addr  string `yaml:"addr"` // empty: off
	Token string `yaml:"token"`
}

// Notify is where the owner is told of the few things that matter; internal/notify says which.
type Notify struct {
	URL     string `yaml:"url"`      // empty: nowhere
	PerHour int    `yaml:"per_hour"` // messages
}

// Limits overrides svc.DefaultLimits, and what each service does by itself, where set.
type Limits struct {
	Conns     int           `yaml:"connections"`
	PerSource int           `yaml:"connections_per_source"`
	Idle      time.Duration `yaml:"idle"`
	Session   time.Duration `yaml:"session"`
	Bytes     int64         `yaml:"bytes"`
	// What visitors may be sent, in bytes a second and a day: see package pace.
	Upload          int64 `yaml:"upload"`
	UploadPerSource int64 `yaml:"upload_per_source"`
	UploadDaily     int64 `yaml:"upload_daily"`
	SourceDaily     int64 `yaml:"upload_per_source_daily"`
}

// FrontFiles opens the directory of the recorded web pages, so that nothing outside it can be read, or gives nil if there
// is none. It stays open for as long as the honeypot runs.
func (c *Config) FrontFiles() (fs.FS, error) {
	if c.Fronts == "" {
		return nil, nil //nolint:nilnil // none is what most have
	}
	r, err := os.OpenRoot(c.Fronts)
	if err != nil {
		return nil, fmt.Errorf("fronts: %w", err)
	}
	return r.FS(), nil
}

// Service returns the runner's limits.
func (l Limits) Service() svc.Limits {
	d := svc.DefaultLimits
	set(&d.Conns, l.Conns)
	set(&d.PerSource, l.PerSource)
	set(&d.Idle, l.Idle)
	set(&d.Session, l.Session)
	set(&d.Bytes, l.Bytes)
	return d
}

// Pace returns how fast things may go out.
func (l Limits) Pace() pace.Options {
	return pace.Options{Source: l.UploadPerSource, Total: l.Upload, SourceDay: l.SourceDaily, TotalDay: l.UploadDaily}
}

func set[T comparable](d *T, v T) {
	var zero T
	if v != zero {
		*d = v
	}
}

// network is an AS number and a name.
var network = regexp.MustCompile(`^AS[1-9][0-9]{0,9} [^[:cntrl:]"\\]{1,80}$`)

var hostName = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*$`)

// public is a name that the public DNS can lead to: two labels or more, and the last one no number, as an address has.
var public = regexp.MustCompile(`^([A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.?$`)

func isPublic(name string) bool {
	low := strings.ToLower(strings.TrimSuffix(name, "."))
	return len(name) <= 253 && public.MatchString(name) && !strings.HasSuffix(low, ".localhost") && !strings.HasSuffix(low, ".local")
}

// numbers finds those that would keep the honeypot from doing what it is for: a limit below nothing closes every
// connection, and a log of a hundred bytes keeps nobody's visit. 0 is a default everywhere.
func (c *Config) numbers() (errs []error) {
	for _, n := range []struct {
		field    string
		n, least int64
	}{
		{"limits: connections", int64(c.Limits.Conns), 1}, {"limits: connections_per_source", int64(c.Limits.PerSource), 1}, {"limits: bytes", c.Limits.Bytes, 1 << 10},
		{"limits: upload", c.Limits.Upload, 100_000}, {"limits: upload_per_source", c.Limits.UploadPerSource, 100_000}, {"limits: upload_daily", c.Limits.UploadDaily, 100_000_000}, {"limits: upload_per_source_daily", c.Limits.SourceDaily, 100_000_000},
		{"fetch: max_bytes", c.Fetch.MaxBytes, 1 << 10}, {"fetch: per_source_hourly", int64(c.Fetch.PerSource), 1}, {"fetch: total_hourly", int64(c.Fetch.Total), 1},
		{"log: max_bytes", c.Log.MaxBytes, 64 << 20}, {"log: quarantine", c.Log.Quarantine, 16 << 20}, {"log: recordings", c.Log.Recordings, 16 << 20},
	} {
		if n.n != 0 && n.n < n.least {
			errs = append(errs, fmt.Errorf("%s: %d is too little: it has to be %d or more", n.field, n.n, n.least))
		}
	}
	for _, d := range []struct {
		field string
		d     time.Duration
	}{{"idle", c.Limits.Idle}, {"session", c.Limits.Session}} {
		if d.d != 0 && d.d < time.Second {
			errs = append(errs, fmt.Errorf("limits: %s: %s is too short: it has to be 1s or more", d.field, d.d))
		}
	}
	if n := c.ACME.PerHost; n < 0 || n > 5 {
		errs = append(errs, fmt.Errorf("acme: per_host_daily: %d is not a number from 0 to 5", n))
	}
	return errs
}

// domains finds the names that no resolver on the internet could follow to this machine.
func (c *Config) domains() (errs []error) {
	for _, z := range c.Zones {
		if !isPublic(z) {
			errs = append(errs, fmt.Errorf("zones: %q is not a domain such as example.com: write it without https://, a path or *", z))
		}
	}
	for _, n := range c.NameServer {
		if !isPublic(n) {
			errs = append(errs, fmt.Errorf("name_servers: %q is not the name of a server such as ns1.example.com", n))
		}
	}
	return errs
}

// authority finds what the certificate authority would turn down, for ever.
func (a ACME) authority() (errs []error) {
	if !a.Enabled {
		return nil
	}
	switch m, err := mail.ParseAddress(a.Email); {
	case a.Email == "": // authorities take an account without one
	case err != nil || m.Address != a.Email || !isPublic(a.Email[strings.LastIndexByte(a.Email, '@')+1:]):
		errs = append(errs, fmt.Errorf("acme: email: %q is not an address such as you@example.com", a.Email))
	}
	if u, err := url.Parse(a.CA); a.CA != "" && (err != nil || u.Scheme != "https" || u.Host == "") {
		errs = append(errs, fmt.Errorf("acme: ca: %q is not the https:// address of an authority's directory; leave it empty for Let's Encrypt", a.CA))
	}
	return errs
}

// Off is the address of a listener that a profile is to do without.
const Off = "off"

// Fill adds the listeners of the profile, as the seed has them; without a seed it adds all that the profile may have. A
// listener in the file takes the place of those of the profile that are for the same service or on the same port.
func (c *Config) Fill(of func(label string, n int) int) error {
	mine := c.Listeners
	c.Listeners = slices.DeleteFunc(slices.Clone(mine), func(l Listener) bool { return l.Addr == Off })
	if c.Profile == "" {
		return nil
	}
	var more []Listener
	if c.Profile == deploy.Everything {
		text, err := deploy.Config(deploy.Everything, of)
		if err != nil {
			return err
		}
		all, err := Parse([]byte(text))
		if err != nil {
			return err
		}
		more, c.Bait = all.Listeners, cmp.Or(c.Bait, all.Bait)
	} else {
		ports, err := deploy.Listeners(c.Profile, of)
		if err != nil {
			return err
		}
		for _, p := range ports {
			more = append(more, Listener{Service: p.Service, Addr: p.Addr, Proto: p.Proto})
		}
	}
	port := func(l Listener) string { return l.Addr[strings.LastIndexByte(l.Addr, ':')+1:] }
	for _, x := range more {
		if !slices.ContainsFunc(mine, func(l Listener) bool {
			return l.Service == x.Service || port(l) == port(x) && (l.Proto == x.Proto || l.Proto == "both" || x.Proto == "both")
		}) {
			c.Listeners = append(c.Listeners, x)
		}
	}
	return nil
}

// Load reads and checks a file.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path) //nolint:gosec // the operator's own path
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

// Parse reads a configuration, refusing fields it does not know.
func Parse(b []byte) (*Config, error) {
	usual := Log{MaxBytes: 8 << 30, Quarantine: 2 << 30, Recordings: 1 << 30}
	c := &Config{Sensor: "honeypot", StateDir: "/var/lib/honeypot", Fetch: Fetch{MaxBytes: 16 << 20, PerSource: 10, Total: 60}, Log: usual}
	d := yaml.NewDecoder(bytes.NewReader(b))
	d.KnownFields(true)
	if err := d.Decode(c); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	var errs []error
	switch c.Model {
	case "", "b200", "b300":
	default:
		errs = append(errs, fmt.Errorf("model: %q is not b200 or b300", c.Model))
	}
	if c.AgentNotes != "" && c.AgentNotes != "on" && c.AgentNotes != "off" {
		errs = append(errs, fmt.Errorf("agent_notes: %q is not on or off", c.AgentNotes))
	}
	if c.Bait != "" && c.Bait != "all" && c.Bait != "seeded" {
		errs = append(errs, fmt.Errorf("bait: %q is not seeded or all", c.Bait))
	}
	if p := c.Logins.Policy; p != "" && p != "first" && p != "any" {
		errs = append(errs, fmt.Errorf("logins: policy: %q is not first or any", p))
	}
	if c.Logins.RejectFirst < 0 {
		errs = append(errs, fmt.Errorf("logins: reject_first: %d is negative", c.Logins.RejectFirst))
	}
	for _, n := range []struct {
		field, name string
		longest     int
		dots        bool
	}{{"hostname", c.Hostname, 63, false}, {"domain", c.Domain, 190, true}, {"windows_hostname", c.WindowsHostname, 15, false}, {"windows_domain", c.WindowsDomain, 190, true}} {
		if n.name != "" && (len(n.name) > n.longest || !hostName.MatchString(n.name) || !n.dots && strings.Contains(n.name, ".")) {
			errs = append(errs, fmt.Errorf("%s: %q is not a name for a machine or a domain", n.field, n.name))
		}
	}
	if strings.ContainsFunc(c.Organisation, unicode.IsControl) || len(c.Organisation) > 80 {
		errs = append(errs, errors.New("organisation: not a name"))
	}
	if c.Site != "" && len(story.Sites(c.Site)) == 0 {
		errs = append(errs, fmt.Errorf("site: %q is neither the airport code of a town with data centres nor the code of a country that we have one in", c.Site))
	}
	if c.Network != "" && !network.MatchString(c.Network) {
		errs = append(errs, fmt.Errorf("network: %q is not like \"AS64500 Example Networks\"", c.Network))
	}
	if c.Profile != "" {
		if _, err := deploy.Listeners(c.Profile, nil); err != nil {
			errs = append(errs, err)
		}
	}
	for i := range c.Listeners {
		l := &c.Listeners[i]
		if _, ok := svc.Lookup(l.Service); !ok {
			errs = append(errs, fmt.Errorf("listeners[%d]: no service named %q", i, l.Service))
		}
		if l.Proto == "" {
			l.Proto = "tcp"
		}
		if l.Proto != "tcp" && l.Proto != "udp" && l.Proto != "both" {
			errs = append(errs, fmt.Errorf("listeners[%d]: proto %q is not tcp, udp or both", i, l.Proto))
		}
	}
	for _, s := range c.Ignore {
		p, err := source.Parse(s)
		if err != nil {
			errs = append(errs, fmt.Errorf("ignore: %w", err))
		}
		c.Ignored = append(c.Ignored, p)
	}
	if c.PublicIP.IsValid() && !c.PublicIP.Unmap().Is4() {
		errs = append(errs, fmt.Errorf("public_ip: %s is not an IPv4 address: it belongs in public_ipv6", c.PublicIP))
	}
	if c.PublicIPv6.IsValid() && c.PublicIPv6.Unmap().Is4() {
		errs = append(errs, fmt.Errorf("public_ipv6: %s is not an IPv6 address", c.PublicIPv6))
	}
	if strings.TrimSpace(c.StateDir) == "" {
		errs = append(errs, errors.New("state_dir: it is empty"))
	}
	errs = append(errs, c.numbers()...)
	errs = append(errs, c.domains()...)
	errs = append(errs, c.ACME.authority()...)
	if u, err := url.Parse(c.Notify.URL); c.Notify.URL != "" && (err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil) {
		errs = append(errs, errors.New("notify: url: it is not an https:// address")) // which is not said here, since it may be a secret
	}
	if c.Notify.PerHour < 0 || c.Notify.PerHour > 1000 {
		errs = append(errs, fmt.Errorf("notify: per_hour: %d is not from 0 to 1000", c.Notify.PerHour))
	}
	c.Log.MaxBytes, c.Log.Quarantine, c.Log.Recordings = cmp.Or(c.Log.MaxBytes, usual.MaxBytes), cmp.Or(c.Log.Quarantine, usual.Quarantine), cmp.Or(c.Log.Recordings, usual.Recordings)
	return c, errors.Join(errs...)
}
