package sys

import (
	"bufio"
	"context"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

func FuzzGetopt(f *testing.F) {
	f.Add("a,all o:,output n:", "-ao x --output=y -- z")
	f.Add("+x", "-x cmd -y")
	f.Add("n:", "-n")
	f.Fuzz(func(t *testing.T, spec, line string) {
		args := strings.Split(line, " ")
		o, _ := getopt(spec, args)
		if len(o.args) > len(args) || len(o.seq) > len(line)+1 {
			t.Fatalf("%d operands and %d options from %q", len(o.args), len(o.seq), line)
		}
	})
}

// The small parsers must take anything and give back text no longer than makes sense.
func FuzzParsers(f *testing.F) {
	for _, s := range []string{"aux --sort=-%cpu", "-eo pid,cmd:20,%mem --no-headers", "axjf", "nvidia/cuda:13@sha256:0", "{{.Names}}\t{{json .}}", "table {{.ID", "{.items[*].metadata.name}", "{.a[99999999999]}", "requests[x]==2.1;python<4",
		"-A INPUT -s 1.2.3.4/99 -p tcp --dport 1:2 ! -i eth0 -j DROP", "1a:00.0", "10de:", "0000:1a:*.1", "2 hours ago", "2026-12-24 01:00:00", "-1d", "http://[::1]:99999/%zz", "a@b:c@h:1", "0x7f.1", "4294967296", "-9 1", "-SIGKILL x", "-i :22", "kind: a\n  name: b"} {
		f.Add(s)
	}
	now := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	f.Fuzz(func(t *testing.T, s string) {
		args := strings.Fields(s)
		_, _ = parsePS(args)
		_, _, _ = signalArg(args)
		_ = expandLsof(args)
		if rule, _ := ruleText(args); len(rule) > 40*len(s)+200 {
			t.Fatalf("a rule of %d bytes from %d", len(rule), len(s))
		}
		_, _ = box.SplitImage(s)
		if out := formatRow(s, map[string]string{"ID": "x"}); len(out) > 4*len(s)+200 {
			t.Fatalf("%d bytes from a format of %d", len(out), len(s))
		}
		_, _ = jsonPath(map[string]any{"items": []any{map[string]any{"metadata": map[string]any{"name": "x"}}}}, s)
		_, _ = splitRequirement(s)
		_ = matchSlot("0000:1a:00.0", s)
		_ = matchID(world.PCI{ID: "10de:3182", Class: "0302"}, s)
		if at, ok := since(s, now); ok && at.IsZero() {
			t.Fatalf("since(%q) is the zero time", s)
		}
		if n, ok := portOf(s); ok && (n < 0 || n > 65535) {
			t.Fatalf("port %d from %q", n, s)
		}
		if u, port, err := parseURL(s); err == nil && (u == nil || port < 0 || port > 65535) {
			t.Fatalf("%v %d from %q", u, port, s)
		}
		_ = nextVersion(s)
		_ = parseTree(s)
		if c := clip(s, 7); utf8.RuneCountInString(c) > 7 {
			t.Fatalf("clip kept %q", c)
		}
	})
}

// What a restore reads is a file format of its own.
func FuzzRestore(f *testing.F) {
	f.Add("*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -s 203.0.113.1 -j DROP\nCOMMIT\n")
	f.Add("*nat\n:X - [0:0]\n-A X -j DNAT --to-destination 1.2.3.4:5\n")
	f.Add("COMMIT\n*\n:\n-A\n")
	d, _, stop := testkit.Deps()
	f.Cleanup(stop)
	f.Fuzz(func(t *testing.T, s string) {
		_, _, _ = testkit.RunWith(d, "root", "iptables-restore", s)
		if out, _, _ := testkit.RunWith(d, "root", "iptables-save", ""); len(out) > 1<<20 {
			t.Fatalf("%d bytes saved from %d", len(out), len(s))
		}
	})
}

// Names go through the resolver, URLs through curl, and neither may reach a real network or a panic.
func FuzzNamesAndURLs(f *testing.F) {
	for _, s := range []string{"example.com", "..", "203.0.113.1", "::1", "a.b.c.d.e", "http://user:p@localhost:8000/v1/models?x", "http://169.254.169.254/latest/meta-data/iam/security-credentials/x", "ftp://x/%00", "http://ip-api.com/line/?fields=,,"} {
		f.Add(s)
	}
	d, _, stop := testkit.Deps()
	f.Cleanup(stop)
	pause = func(ctx context.Context, _ *shell.Proc, _ time.Duration) bool { return ctx.Err() == nil }
	f.Fuzz(func(t *testing.T, s string) {
		_, _, _ = testkit.RunWith(d, "root", "host", "", s)
		_, _, _ = testkit.RunWith(d, "root", "curl", "", "-si", s)
		if out, _, _ := testkit.RunWith(d, "root", "wget", "", "-O-", s); len(out) > 1<<20 {
			t.Fatalf("%d bytes for %q", len(out), s)
		}
	})
}

// Answers of a database that an attacker runs, and the command lines of servers they start.
func FuzzReplies(f *testing.F) {
	for _, s := range []string{"+OK\r\n", "*2\r\n$3\r\nfoo\r\n:7\r\n", "$-1\r\n", "*9223372036854775807\r\n", "$9223372036854775807\r\nx", "*1\r\n*1\r\n*1\r\n*1\r\n+a\r\n", "python3 -m http.server 99999", "nc -lvnp 4444", "redis-server --port 7000 --bind 0.0.0.0", "/opt/x --listen=[::]:80"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		left := 1000
		if out, _ := resp(bufio.NewReader(strings.NewReader(s)), "", 0, &left); len(out) > 40*1000+16*len(s) {
			t.Fatalf("%d bytes from %d", len(out), len(s))
		}
		for _, a := range listens(shell.Process{Args: s}) {
			if a.Port() == 0 {
				t.Fatalf("port 0 from %q", s)
			}
		}
		for _, from := range []string{"UTF8", "LATIN1", "UTF16", "UTF16BE"} {
			for _, to := range []string{"UTF8", "ASCII", "LATIN1", "UTF16", "UTF16LE"} {
				if out, _ := convert([]byte(s), from, to, true, true); len(out) > 4*len(s)+4 {
					t.Fatalf("%d bytes from %d", len(out), len(s))
				}
			}
		}
	})
}

// The small programs of a plain Ubuntu, with any arguments.
func FuzzPlain(f *testing.F) {
	f.Add(uint16(0), "-o ab: --long foo,bar: -- -a --bar=x -b", "")
	f.Add(uint16(9), "/tmp/x c 1 3", "x")
	f.Add(uint16(30), "--start -b -m -p /p --exec /usr/bin/sleep -- 1", "")
	var names []string
	for n := range basics {
		names = append(names, n)
	}
	slices.Sort(names)
	d, _, stop := testkit.Deps()
	f.Cleanup(stop)
	pause = func(ctx context.Context, _ *shell.Proc, _ time.Duration) bool { return ctx.Err() == nil }
	f.Fuzz(func(t *testing.T, n uint16, line, stdin string) {
		name := names[int(n)%len(names)]
		if out, _, _ := testkit.RunWith(d, "root", name, stdin, strings.Fields(line)...); len(out) > 1<<20 {
			t.Fatalf("%s %s: %d bytes", name, line, len(out))
		}
	})
}
