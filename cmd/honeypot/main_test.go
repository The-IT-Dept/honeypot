package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/deploy"
	"github.com/the-it-dept/honeypot/internal/config"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/svc"
)

func parse(t *testing.T, text string) *config.Config {
	t.Helper()
	cfg, err := config.Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// start runs a honeypot and returns its addresses and a function that stops it.
func start(t *testing.T, cfg *config.Config, hup chan os.Signal) ([]net.Addr, func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	up, done := make(chan []net.Addr, 1), make(chan error, 1)
	go func() { done <- run(ctx, cfg, slog.New(slog.DiscardHandler), hup, func(a []net.Addr) { up <- a }) }()
	select {
	case a := <-up:
		return a, func() {
			t.Helper()
			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("still running ten seconds after it was told to stop")
			}
		}
	case err := <-done:
		t.Fatal(err)
	case <-time.After(30 * time.Second):
		t.Fatal("not listening after 30 seconds")
	}
	return nil, nil
}

func call(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out, errs bytes.Buffer
	err := (&cli{ctx: t.Context(), out: &out, err: &errs}).main(args)
	return out.String() + errs.String(), err
}

func banner(t *testing.T, a net.Addr) string {
	t.Helper()
	c, err := net.Dial("tcp", a.String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	l, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestRunAnswersRecordsAndIsTheSameMachineAfterARestart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	cfg := parse(t, `
state_dir: `+dir+`
sensor: unit
model: b300
public_ip: 203.0.113.10
zones: [example.test]
admin: {addr: "127.0.0.1:0"}
listeners:
  - {service: ssh, addr: "127.0.0.1:0"}
  - {service: http, addr: "127.0.0.1:0"}
  - {service: dns, addr: "127.0.0.1:0", proto: both}
`)
	hup := make(chan os.Signal, 1)
	addrs, stop := start(t, cfg, hup)
	if len(addrs) != 5 {
		t.Fatalf("%d addresses: %v", len(addrs), addrs)
	}
	if b := banner(t, addrs[0]); !strings.HasPrefix(b, "SSH-2.0-OpenSSH") {
		t.Fatalf("ssh says %q", b)
	}
	req, _ := http.NewRequest(http.MethodGet, "http://"+addrs[1].String()+"/.env", nil)
	req.Header.Set("User-Agent", "unit-scanner/1.0")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	hup <- os.Interrupt // any signal will do: the log is opened again
	res, err = http.Get("http://" + addrs[4].String() + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if !strings.Contains(string(b), "honeypot_events_total") {
		t.Fatalf("metrics: %s", b)
	}
	c, err := net.Dial("tcp", addrs[0].String()) // open while it stops
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	stop()

	for _, f := range []string{identityFile, statsFile} {
		if i, err := os.Stat(filepath.Join(dir, f)); err != nil || i.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v", f, err)
		}
	}
	before, _ := os.ReadFile(filepath.Join(dir, identityFile))

	out, err := call(t, "report", "-state", dir, "-since", "1h")
	if err != nil || !strings.Contains(out, "/.env") || !strings.Contains(out, "unit-scanner/1.0") {
		t.Fatalf("report: %v\n%s", err, out)
	}
	out, err = call(t, "sessions", "-state", dir)
	id := regexp.MustCompile(`(?m)^([0-9a-f]{16}) .* http `).FindStringSubmatch(out)
	if err != nil || id == nil {
		t.Fatalf("sessions: %v\n%s", err, out)
	}
	if out, err = call(t, "sessions", "-state", dir, id[1]); err != nil || !strings.Contains(out, "http.request") || !strings.Contains(out, "conn.close") {
		t.Fatalf("session: %v\n%s", err, out)
	}
	if out, err = call(t, "sessions", id[1], "-state", dir, "-json"); err != nil || !strings.Contains(out, `"sensor":"unit"`) {
		t.Fatalf("flags after the argument: %v\n%s", err, out)
	}

	_, stop = start(t, cfg, nil)
	stop()
	if after, _ := os.ReadFile(filepath.Join(dir, identityFile)); !bytes.Equal(before, after) || len(before) == 0 {
		t.Fatalf("%s became %s", before, after)
	}
	if out, _ := call(t, "report", "-state", dir); !strings.Contains(out, "/.env") {
		t.Fatal("the restart lost the log")
	}
}

func TestEverythingWrongIsReportedAtOnce(t *testing.T) {
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	cfg := parse(t, `
state_dir: `+t.TempDir()+`
listeners:
  - {service: ssh, addr: "127.0.0.1:0"}
  - {service: http, addr: "`+taken.Addr().String()+`"}
  - {service: ssh, addr: "127.0.0.1:0", proto: udp}
  - {service: ssh, addr: "nowhere"}
  - {service: ssh, addr: "127.0.0.1:0", options: {no_such_option: "1"}}
`)
	for name, err := range map[string]error{"run": run(t.Context(), cfg, slog.New(slog.DiscardHandler), nil, nil), "check": checked(cfg)} {
		if err == nil {
			t.Fatalf("%s: no error", name)
		}
		for _, want := range []string{taken.Addr().String(), "udp", "nowhere", "no_such_option"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("%s does not mention %s: %v", name, want, err)
			}
		}
	}
}

func checked(cfg *config.Config) error { _, err := check(cfg, true); return err }

func TestAPublicDashboardNeedsAToken(t *testing.T) {
	cfg := parse(t, "state_dir: "+filepath.Join(t.TempDir(), "s")+"\nadmin: {addr: ':0'}\nlisteners: [{service: ssh, addr: '127.0.0.1:0'}]")
	if err := run(t.Context(), cfg, slog.New(slog.DiscardHandler), nil, nil); err == nil || !strings.Contains(err.Error(), "token") {
		t.Fatal(err)
	}
	if _, err := os.Stat(cfg.StateDir); err == nil {
		t.Fatal("something was written before the configuration was refused")
	}
}

func TestADamagedIdentityIsNotReplaced(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, identityFile)
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadIdentity(dir, ""); err == nil {
		t.Fatal("no error")
	}
	if b, _ := os.ReadFile(path); string(b) != "{" {
		t.Fatalf("it became %q", b)
	}
}

// profile is what init writes for one.
func profile(t *testing.T, name string) *config.Config {
	t.Helper()
	text, err := deploy.Config(name)
	if err != nil {
		t.Fatal(err)
	}
	return parse(t, text)
}

// ports are what a configuration listens on, as a firewall names it.
func ports(cfg *config.Config) (out []string) {
	for _, l := range cfg.Listeners {
		p := strings.TrimPrefix(l.Addr, ":")
		if l.Proto != "udp" {
			out = append(out, p)
		}
		if l.Proto != "tcp" {
			out = append(out, p+"/udp")
		}
	}
	slices.Sort(out)
	return out
}

func services(cfg *config.Config) map[string]bool {
	out := map[string]bool{}
	for _, l := range cfg.Listeners {
		out[l.Service] = true
	}
	return out
}

func TestProfiles(t *testing.T) {
	cfg := profile(t, deploy.Everything)
	cfg.StateDir = t.TempDir()
	if _, err := check(cfg, false); err != nil { // which finds a port that two of them want
		t.Fatal(err)
	}
	if used := services(cfg); cfg.Bait != "all" || len(used) != len(svc.Names()) {
		t.Errorf("bait %q, and %d of %d services", cfg.Bait, len(used), len(svc.Names()))
	}
	def := profile(t, deploy.Default)
	if n := len(def.Listeners); n < 12 || n > 15 || def.Bait != "seeded" {
		t.Errorf("the default has %d listeners and bait %q", n, def.Bait)
	}
	for _, never := range []string{"smb", "rdp", "s7comm", "modbus", "rtsp", "adb", "winbox", "sip", "gopher", "finger", "whois", "irc", "minecraft", "bgp", "telnet"} {
		if services(def)[never] {
			t.Errorf("the default is not one machine: it has %s", never)
		}
	}
	if example := parse(t, deploy.Example); !slices.Equal(ports(example), ports(def)) {
		t.Error("the example is not the default profile")
	}
	sum := 0
	for _, g := range deploy.Groups() {
		n := len(profile(t, g.Name).Listeners)
		if sum += n; n == 0 {
			t.Errorf("%s is empty", g.Name)
		}
	}
	if sum != len(cfg.Listeners) {
		t.Errorf("the groups have %d listeners, and everything %d", sum, len(cfg.Listeners))
	}
	two := profile(t, deploy.Default+", windows")
	if s := services(two); !s["rdp"] || !s["ollama"] || s["mysql"] {
		t.Errorf("%v", s)
	}
	for _, bad := range []string{"", ",", "nonsense", "windows,nonsense"} {
		if _, err := deploy.Config(bad); err == nil {
			t.Errorf("%q is a profile", bad)
		}
	}
}

// What make run starts is the default profile, with nothing open to anybody else.
func TestTheTrialIsTheDefaultProfile(t *testing.T) {
	b, err := os.ReadFile("../../deploy/try.yaml")
	if err != nil {
		t.Fatal(err)
	}
	cfg := parse(t, string(b))
	if want := services(profile(t, deploy.Default)); !maps.Equal(services(cfg), want) {
		t.Errorf("%v, want %v", services(cfg), want)
	}
	for _, l := range cfg.Listeners {
		if !strings.HasPrefix(l.Addr, "127.0.0.1:") {
			t.Errorf("%s is on %s", l.Service, l.Addr)
		}
	}
}

func TestTheComposeFilePublishesTheExamplesPorts(t *testing.T) {
	b, err := os.ReadFile("../../deploy/compose.yaml")
	if err != nil {
		t.Fatal(err)
	}
	published := func(mark string) (out []string) {
		for _, m := range regexp.MustCompile(`(?m)^      `+mark+`- "([0-9-]+):([0-9-]+(?:/udp)?)"`).FindAllStringSubmatch(string(b), -1) {
			if m[1] != strings.TrimSuffix(m[2], "/udp") {
				t.Errorf("%s leads to %s", m[1], m[2])
			}
			out = append(out, m[2])
		}
		slices.Sort(out)
		return out
	}
	def, all := profile(t, deploy.Default), profile(t, deploy.Everything)
	if got, want := published(""), ports(def); !slices.Equal(got, want) {
		t.Errorf("compose publishes\n%v\nand the example listens on\n%v", got, want)
	}
	got := append(published("# "), published("")...)
	want := append(ports(all), all.PassivePorts)
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("compose shows\n%v\nand there are\n%v", got, want)
	}
}

func TestEveryServiceIsDocumented(t *testing.T) {
	b, err := os.ReadFile("../../docs/services.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range svc.Names() {
		if !strings.Contains(string(b), "`"+n+"`") {
			t.Errorf("docs/services.md does not mention %s", n)
		}
	}
	for _, m := range regexp.MustCompile("(?m)^\\| (`[^|]+`) \\|").FindAllStringSubmatch(string(b), -1) {
		for _, n := range strings.Split(m[1], ", ") {
			if _, ok := svc.Lookup(strings.Trim(n, "`")); !ok {
				t.Errorf("docs/services.md describes %s, which does not exist", n)
			}
		}
	}
}

func TestInitMakesADifferentMachineEachTime(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a.yaml"), filepath.Join(dir, "b.yaml")
	for _, f := range []string{a, b} {
		if out, err := call(t, "init", f); err != nil || !strings.Contains(out, f) {
			t.Fatalf("%v %s", err, out)
		}
		text, _ := os.ReadFile(f)
		mine := strings.Replace(string(text), "state_dir: /var/lib/honeypot", "state_dir: "+dir, 1) // the usual one takes root
		if err := os.WriteFile(f, []byte(mine), 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := call(t, "check", "-bind=false", "-config", f); err != nil {
			t.Fatalf("%v %s", err, out)
		}
	}
	x, _ := config.Load(a)
	y, _ := config.Load(b)
	if len(x.Seed) != 64 || x.Seed == y.Seed {
		t.Fatalf("seeds %q and %q", x.Seed, y.Seed)
	}
	m := identity.New(identity.Seed(x.Seed), "", x.PublicIP, time.Now())
	if text, _ := os.ReadFile(a); !strings.Contains(string(text), "\n#hostname: \""+m.Hostname+"\" ") || !strings.Contains(string(text), "\n#organisation: \""+m.Story.Organisation+"\" ") || x.Hostname != "" {
		t.Errorf("the file does not show the names of %s", m.FQDN())
	}
	if i, _ := os.Stat(a); i.Mode().Perm() != 0o600 {
		t.Errorf("the file with the seed has mode %v", i.Mode())
	}
	if _, err := call(t, "init", a); err == nil {
		t.Error("init wrote over a file")
	}
	out, err := call(t, "init", "-profile", "windows,mail", "-") // where there is no file to write, as in a container
	if err != nil {
		t.Fatal(err)
	}
	if s := services(parse(t, out)); !s["smtp"] || s["ssh"] {
		t.Errorf("%v", s)
	}
}

// check says what run would, and warns of what works and may not be meant.
func TestCheckAndRunAgree(t *testing.T) {
	const ssh = "listeners: [{service: ssh, addr: ':0'}]\n"
	const dns = "listeners: [{service: dns, addr: ':0', proto: both}]\n"
	for name, c := range map[string]struct{ text, wrong, warning string }{
		"nothing":              {"", "no listeners", ""},
		"no address":           {ssh, "", "public_ip is not set"},
		"a private address":    {ssh + "public_ip: 10.0.0.1", "", "10.0.0.1 cannot be reached"},
		"fine":                 {ssh + "public_ip: 203.0.113.10", "", ""},
		"a wildcard of none":   {dns + "public_ip: 203.0.113.10\nacme: {enabled: true, email: a@example.com, wildcard: true}", "wildcard needs a domain", ""},
		"a wildcard, no dns":   {ssh + "public_ip: 203.0.113.10\nzones: [example.com]\nacme: {enabled: true, email: a@example.com, wildcard: true}", "none listens on UDP", ""},
		"certificates of none": {ssh + "public_ip: 203.0.113.10\nacme: {enabled: true, email: a@example.com}", "there are none", ""},
		"a wildcard, off":      {ssh + "public_ip: 203.0.113.10\nacme: {wildcard: true}", "", "does nothing"},
		"zones, no dns":        {ssh + "public_ip: 203.0.113.10\nzones: [example.com]", "", "somebody else must answer"},
		"zones, no address":    {dns + "zones: [example.com]", "no address to answer with", ""},
		"passive over ssh":     {"public_ip: 203.0.113.10\npassive_ports: 2000-3000\nlisteners: [{service: ssh, addr: '127.0.0.1:2222'}]", "2222, on which ssh", ""},
		"ftp, no ports":        {"public_ip: 203.0.113.10\nlisteners: [{service: ftp, addr: ':0'}]", "", "refuses every listing"},
		"one port twice":       {"public_ip: 203.0.113.10\nlisteners: [{service: ssh, addr: ':2222'}, {service: telnet, addr: ':2222'}]", "ssh and telnet are both on", ""},
	} {
		cfg := parse(t, c.text)
		cfg.StateDir = t.TempDir()
		warnings, err := check(cfg, false)
		if (err != nil) != (c.wrong != "") || err != nil && !strings.Contains(err.Error(), c.wrong) {
			t.Errorf("%s: %v", name, err)
		}
		if got := strings.Join(warnings, "\n"); c.wrong == "" && ((got != "") != (c.warning != "") || !strings.Contains(got, c.warning)) {
			t.Errorf("%s warns %q", name, got)
		}
		if c.wrong != "" {
			if err := run(t.Context(), cfg, slog.New(slog.DiscardHandler), nil, nil); err == nil || !strings.Contains(err.Error(), c.wrong) {
				t.Errorf("%s: run says %v", name, err)
			}
		}
	}
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	closed := filepath.Join(t.TempDir(), "closed")
	if err := os.Mkdir(closed, 0o500); err != nil {
		t.Fatal(err)
	}
	for dir, want := range map[string]string{file: "not a directory", filepath.Join(file, "x"): "not a directory", filepath.Join(closed, "a", "b"): "cannot be made", closed: "permission denied"} {
		if err := writable(dir); (err == nil || !strings.Contains(err.Error(), want)) && os.Geteuid() != 0 {
			t.Errorf("%s: %v", dir, err)
		}
	}
	if err := writable(filepath.Join(t.TempDir(), "new", "deep")); err != nil {
		t.Error(err)
	}
}

func TestUsage(t *testing.T) {
	for _, args := range [][]string{nil, {"frobnicate"}, {"report", "extra"}, {"report", "-nope"}} {
		if out, err := call(t, args...); !errors.Is(err, errUsage) || out == "" {
			t.Errorf("%v: %v %q", args, err, out)
		}
	}
	out, err := call(t, "help")
	if err != nil {
		t.Error(err)
	}
	for _, c := range commands {
		if !strings.Contains(out, c.name) {
			t.Errorf("help does not mention %s", c.name)
		}
	}
	if _, err := call(t, "report", "-state", t.TempDir(), "-since", "teatime"); err == nil {
		t.Error("a nonsense time was taken")
	}
	out, _ = call(t, "services")
	names := strings.Fields(out)
	if !slices.Contains(names, "ssh") || !slices.Contains(names, "2222") && !strings.Contains(out, "22, 2222") {
		t.Errorf("services: %s", out)
	}
}
