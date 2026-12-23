// Package config reads the honeypot's configuration.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/the-it-dept/honeypot/internal/svc"
)

// Config is the whole file. deploy/honeypot.example.yaml documents each field.
type Config struct {
	Sensor   string     `yaml:"sensor"`
	StateDir string     `yaml:"state_dir"`
	Seed     string     `yaml:"seed"` // empty: made on first run and kept in the state directory
	Model    string     `yaml:"model"`
	PublicIP netip.Addr `yaml:"public_ip"`
	// PublicIPv6 is optional; DNS answers AAAA with it.
	PublicIPv6 netip.Addr `yaml:"public_ipv6"`
	Listeners  []Listener `yaml:"listeners"`
	Zones      []string   `yaml:"zones"`
	NameServer []string   `yaml:"name_servers"` // for the zones' NS records
	ACME       ACME       `yaml:"acme"`
	Fetch      Fetch      `yaml:"fetch"`
	Log        Log        `yaml:"log"`
	Admin      Admin      `yaml:"admin"`
	Limits     Limits     `yaml:"limits"`
	// PassivePorts is the range for FTP data connections, "50000-50050". Empty means FTP transfers are refused.
	PassivePorts string   `yaml:"passive_ports"`
	Ignore       []string `yaml:"ignore"`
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

// Fetch lets the fake wget and curl really download, so payloads can be kept.
type Fetch struct {
	Enabled   bool  `yaml:"enabled"`
	MaxBytes  int64 `yaml:"max_bytes"`
	PerSource int   `yaml:"per_source_hourly"`
	Total     int   `yaml:"total_hourly"`
}

// Log bounds what is kept.
type Log struct {
	MaxBytes   int64 `yaml:"max_bytes"`  // all event logs together
	Quarantine int64 `yaml:"quarantine"` // bytes of samples
	Recordings int64 `yaml:"recordings"` // bytes of terminal recordings
}

// Admin is the operator's dashboard. Keep it on loopback and reach it through an SSH tunnel.
type Admin struct {
	Addr  string `yaml:"addr"` // empty: off
	Token string `yaml:"token"`
}

// Limits overrides svc.DefaultLimits where set.
type Limits struct {
	Conns     int           `yaml:"connections"`
	PerSource int           `yaml:"connections_per_source"`
	Idle      time.Duration `yaml:"idle"`
	Session   time.Duration `yaml:"session"`
	Bytes     int64         `yaml:"bytes"`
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

func set[T comparable](d *T, v T) {
	var zero T
	if v != zero {
		*d = v
	}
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
	c := &Config{Sensor: "honeypot", StateDir: "/var/lib/honeypot",
		Fetch: Fetch{MaxBytes: 16 << 20, PerSource: 10, Total: 60},
		Log:   Log{MaxBytes: 8 << 30, Quarantine: 2 << 30, Recordings: 1 << 30}}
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
		if _, err := netip.ParsePrefix(s); err != nil {
			errs = append(errs, fmt.Errorf("ignore: %w", err))
		}
	}
	if c.ACME.Enabled && c.ACME.Email == "" {
		errs = append(errs, errors.New("acme: email is required"))
	}
	return c, errors.Join(errs...)
}
