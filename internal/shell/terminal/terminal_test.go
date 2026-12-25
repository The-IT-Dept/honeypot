// Package terminal compares what the pretend bash shows on a terminal, byte for byte, with what a real one showed when
// the same keys were typed at it (record.py).
package terminal

import (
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
)

//go:embed golden.json
var golden []byte

type session struct {
	Name  string
	Steps []struct {
		Keys, Shown string // Shown has a character for each byte
		Wait        float64
	}
}

// screen gathers what the shell writes.
type screen struct {
	mu  sync.Mutex
	b   []byte
	at  time.Time // of the last write
	end bool
}

func (s *screen) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.b, s.at = append(s.b, p...), time.Now()
	return len(p), nil
}

// take waits until the screen shows want, or has been still for a while, and clears it.
func (s *screen) take(want string, wait time.Duration) string {
	start := time.Now()
	for {
		s.mu.Lock()
		got := plain(string(s.b))
		still := time.Since(s.at)
		if got == want && still > 30*time.Millisecond || s.end || time.Since(start) > wait && still > 500*time.Millisecond || time.Since(start) > 10*time.Second {
			s.b = nil
			s.mu.Unlock()
			return got
		}
		s.mu.Unlock()
		time.Sleep(5 * time.Millisecond)
	}
}

var pids = regexp.MustCompile(`(\[\d+\][-+]?) +\d+| *\b\d+( (?:Stopped|Running|Killed|Terminated|Done))`)

// The machine has command-not-found, whose message has no prefix.
var missing = regexp.MustCompile(`-bash: (\S+: command not found)`)

// plain hides process numbers, and that the kernel of the recording did not write core files.
func plain(s string) string {
	return missing.ReplaceAllString(strings.ReplaceAll(pids.ReplaceAllString(s, "$1 N$2"), " (core dumped)", ""), "$1")
}

func bytesOf(s string) string {
	b := make([]byte, 0, len(s))
	for _, r := range s {
		b = append(b, byte(r))
	}
	return string(b)
}

// played types the keys of a session at our shell and says what came out differently.
func played(c session) (wrong []string) {
	d, _, stop := testkit.Deps()
	defer stop()
	in, keys := io.Pipe()
	out := &screen{}
	sess := svc.NewSession(d.Bus, "ssh", netip.MustParseAddrPort("198.51.100.7:40000"), 22)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	sh := shell.New(shell.Options{Deps: d, Sess: sess, User: "root", TTY: true, Cols: 80, Rows: 24, Stdin: in, Stdout: out,
		Env: map[string]string{"TERM": "xterm-256color", "LANG": "C.UTF-8", "HISTFILE": "/tmp/none"}})
	go func() {
		sh.Interactive(ctx)
		out.mu.Lock()
		out.end = true
		out.mu.Unlock()
		_ = in.Close()
	}()
	out.take("\x00", 300*time.Millisecond)
	for i, s := range c.Steps {
		_, _ = io.WriteString(keys, s.Keys)
		want := plain(bytesOf(s.Shown))
		if s.Wait > 1 {
			time.Sleep(time.Duration(s.Wait * float64(time.Second)))
		}
		if got := out.take(want, time.Duration(s.Wait*float64(time.Second))); got != want && i > 0 { // the first sets the prompt
			wrong = append(wrong, fmt.Sprintf("step %d, %q\n got %q\nwant %q", i+1, s.Keys, got, want))
		}
	}
	_ = keys.Close()
	return wrong
}

func TestTerminalMatchesBash(t *testing.T) {
	data := golden
	if p := os.Getenv("TERMINAL_GOLDEN"); p != "" {
		data, _ = os.ReadFile(p)
	}
	var all []session
	if err := json.Unmarshal(data, &all); err != nil {
		t.Fatal(err)
	}
	for _, c := range all {
		t.Run(c.Name, func(t *testing.T) {
			t.Parallel()
			var wrong []string
			for range 3 { // on a busy machine the word that a job ended can come a line early or late, as it does in bash
				if wrong = played(c); len(wrong) == 0 {
					return
				}
			}
			t.Error(strings.Join(wrong, "\n"))
		})
	}
	if len(all) == 0 {
		t.Fatal("no sessions")
	}
}
