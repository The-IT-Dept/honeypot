package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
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
	for name, err := range map[string]error{"run": run(t.Context(), cfg, slog.New(slog.DiscardHandler), nil, nil), "check": check(cfg, true)} {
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

func TestTheExampleIsComplete(t *testing.T) {
	cfg := parse(t, deploy.Example)
	if err := check(cfg, false); err != nil {
		t.Fatal(err)
	}
	used, at := map[string]bool{}, map[string]string{}
	for _, l := range cfg.Listeners {
		used[l.Service] = true
		for _, p := range []string{"tcp", "udp"} {
			if l.Proto != p && l.Proto != "both" {
				continue
			}
			if other := at[p+l.Addr]; other != "" {
				t.Errorf("%s and %s are both on %s %s", other, l.Service, p, l.Addr)
			}
			at[p+l.Addr] = l.Service
		}
	}
	for _, n := range svc.Names() {
		if !used[n] {
			t.Errorf("the example does not show the service %s", n)
		}
	}
}

func TestTheComposeFilePublishesTheExamplesPorts(t *testing.T) {
	b, err := os.ReadFile("../../deploy/compose.yaml")
	if err != nil {
		t.Fatal(err)
	}
	cfg := parse(t, deploy.Example)
	want := []string{cfg.PassivePorts}
	for _, l := range cfg.Listeners {
		p := strings.TrimPrefix(l.Addr, ":")
		if l.Proto != "udp" {
			want = append(want, p)
		}
		if l.Proto != "tcp" {
			want = append(want, p+"/udp")
		}
	}
	var got []string
	for _, m := range regexp.MustCompile(`(?m)^      - "([0-9-]+):([0-9-]+(?:/udp)?)"`).FindAllStringSubmatch(string(b), -1) {
		if m[1] != strings.TrimSuffix(m[2], "/udp") {
			t.Errorf("%s leads to %s", m[1], m[2])
		}
		got = append(got, m[2])
	}
	slices.Sort(want)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("compose publishes\n%v\nand the example listens on\n%v", got, want)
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
		if out, err := call(t, "check", "-bind=false", "-config", f); err != nil {
			t.Fatalf("%v %s", err, out)
		}
	}
	x, _ := config.Load(a)
	y, _ := config.Load(b)
	if len(x.Seed) != 64 || x.Seed == y.Seed {
		t.Fatalf("seeds %q and %q", x.Seed, y.Seed)
	}
	if i, _ := os.Stat(a); i.Mode().Perm() != 0o600 {
		t.Errorf("the file with the seed has mode %v", i.Mode())
	}
	if _, err := call(t, "init", a); err == nil {
		t.Error("init wrote over a file")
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
