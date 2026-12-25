// Package conformance runs the pretend shell against answers recorded from a real Ubuntu 24.04 (record.sh). Every
// difference is a way to spot the honeypot, so the list of accepted ones is short and says why.
package conformance

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	_ "github.com/the-it-dept/honeypot/internal/services"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/testkit/raced"
)

//go:embed golden.json
var golden []byte

type result struct {
	File, Name, Script, Stdout, Stderr string
	Status                             int
}

// bytesOf undoes the recording's encoding, where each character stands for one byte.
func bytesOf(s string) string {
	b := make([]byte, 0, len(s))
	for _, r := range s {
		b = append(b, byte(r))
	}
	return string(b)
}

// accepted are the cases that may differ, each with its reason.
var accepted = map[string]string{}

// took are the times that depend on what else the computer does. A busy Ubuntu differs from the recording in them too.
var took = regexp.MustCompile(`(?m)(^(?:real|user|sys) 0\.)\d\d$|( port \d+ after )\d{1,2}( ms: )`)

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuffer) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

func run(t *testing.T, script string) (stdout, stderr string, status int) {
	t.Helper()
	d, _, stop := testkit.Deps()
	defer stop()
	var out, errb lockedBuffer
	sess := svc.NewSession(d.Bus, "ssh", netip.MustParseAddrPort("198.51.100.7:40000"), 22)
	sh := shell.New(shell.Options{Deps: d, Sess: sess, User: "root", Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errb,
		Env: map[string]string{"LANG": "C.UTF-8"}})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	// The recording's computer stands behind no proxy, so no file for the whole machine tells git of one.
	status = sh.Run(ctx, "rm -f /etc/gitconfig; mkdir -p /w; cd /w; "+script)
	return out.String(), errb.String(), status
}

func TestMatchesUbuntu(t *testing.T) {
	if raced.On {
		t.Skip("some of the scripts are long, and end as a visitor's would when their time is up")
	}
	var cases []result
	if err := json.NewDecoder(bytes.NewReader(golden)).Decode(&cases); err != nil && err != io.EOF {
		t.Fatal(err)
	}
	if len(cases) < 200 {
		t.Fatalf("only %d cases", len(cases))
	}
	var mu sync.Mutex
	passed := 0
	t.Run("cases", func(t *testing.T) {
		for _, c := range cases {
			t.Run(strings.TrimSuffix(c.File, ".txt")+"/"+c.Name, func(t *testing.T) {
				t.Parallel()
				out, errb, status := run(t, bytesOf(c.Script))
				diff := differ("stdout", out, bytesOf(c.Stdout)) + differ("stderr", errb, bytesOf(c.Stderr))
				if status != c.Status {
					diff += fmt.Sprintf("status %d, want %d\n", status, c.Status)
				}
				why := accepted[c.Name]
				switch {
				case diff == "" && why != "":
					t.Errorf("now matches: remove it from accepted")
				case diff != "" && why == "":
					t.Errorf("%s", diff)
				}
				if diff == "" {
					mu.Lock()
					passed++
					mu.Unlock()
				}
			})
		}
	})
	t.Logf("%d of %d cases match Ubuntu exactly", passed, len(cases))
	if p := os.Getenv("CONFORMANCE_SCORE"); p != "" {
		_ = os.WriteFile(p, fmt.Appendf(nil, "%d/%d\n", passed, len(cases)), 0o600)
	}
}

// differ shows the first differing line and its neighbours.
func differ(what, got, want string) string {
	got, want = took.ReplaceAllString(got, "${1}${2}0${3}"), took.ReplaceAllString(want, "${1}${2}0${3}")
	if got == want {
		return ""
	}
	g, w := strings.Split(got, "\n"), strings.Split(want, "\n")
	i := 0
	for i < len(g) && i < len(w) && g[i] == w[i] {
		i++
	}
	show := func(l []string) string {
		end := min(len(l), i+4)
		if i >= end {
			return "  (ends)\n"
		}
		var b strings.Builder
		for _, x := range l[i:end] {
			fmt.Fprintf(&b, "  %q\n", x)
		}
		return b.String()
	}
	return fmt.Sprintf("%s differs at line %d\n got:\n%s want:\n%s", what, i+1, show(g), show(w))
}
