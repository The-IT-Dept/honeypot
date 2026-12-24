package shell_test

import (
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
)

// Everything here would hang or exhaust a real machine. It must end soon, in words a real shell might use, and leave
// the login usable.
func TestRunawayScriptsEnd(t *testing.T) {
	for name, src := range map[string]string{
		"fork bomb":            `:(){ :|:& };:`,
		"fork bomb, no pipe":   `f() { f & f & }; f`,
		"fork bomb, subshells": `f() { (f) | (f); }; f`,
		"endless loop":         `while true; do :; done`,
		"endless empty loop":   `while :; do continue; done`,
		"endless until":        `until false; do x=1; done`,
		"endless for":          `for ((;;)); do :; done`,
		"endless arithmetic":   `while ((1)); do ((i++)); done`,
		"endless output":       `while :; do echo aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa; done`,
		"endless pipe":         `while :; do echo y; done | while read x; do :; done`,
		"endless device":       `cat /dev/zero`,
		"device to file":       `cat /dev/urandom > /tmp/big`,
		"device to variable":   `x=$(cat /dev/zero | cat); echo ${#x}`,
		"doubling variable":    `a=a; while :; do a=$a$a; done`,
		"doubling by expansion": `a=aaaaaaaaaa; a=${a//a/$a}; a=${a//a/$a}; a=${a//a/$a}; a=${a//a/$a}; a=${a//a/$a}; a=${a//a/$a}; ` +
			`a=${a//a/$a}; a=${a//a/$a}`,
		"growing array":        `while :; do a+=(xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx); done`,
		"sparse array":         `a[2000000000]=1; a[99999999999]=1; echo ${#a[@]}`,
		"many functions":       `i=0; while :; do eval "f$((i++))() { echo aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa; }"; done`,
		"recursion":            `f() { f; }; f`,
		"recursion in subst":   `f() { x=$(f); }; f`,
		"recursive eval":       `x='eval "$x"'; eval "$x"`,
		"recursive source":     `echo '. /tmp/s' > /tmp/s; . /tmp/s`,
		"recursive script":     `echo 'sh /tmp/r' > /tmp/r; sh /tmp/r`,
		"recursive shebang":    `echo '#!/tmp/q' > /tmp/q; chmod +x /tmp/q; /tmp/q`,
		"recursive trap":       `trap 'kill -INT $$' INT; kill -INT $$; trap 'false' ERR; false`,
		"recursive alias":      `alias a='b'; alias b='a'; a`,
		"recursive arithmetic": `x='x+1'; echo $((x)); y='z'; z='y'; echo $((y))`,
		"recursive prompt":     `PS4='$(PS4=$PS4; echo +)'; set -x; echo a`,
		"braces":               `echo {1..999999999} | wc`,
		"nested braces":        `echo {a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b} | wc`,
		"wide printf":          `printf '%999999999d' 1 | wc; printf '%.999999999f' 1 | wc; printf '%*s' 2147483647 x | wc`,
		"endless read":         `cat /dev/zero | read x; echo ${#x}`,
		"glob storm":           `while :; do echo /*/*/* > /dev/null; done`,
		"pattern storm":        `x=$(printf 'a%.0s' {1..5000}); [[ $x == *a*a*a*a*a*a*a*a*b ]]; echo ${x//*a*a*a*a*b/}; [[ $x =~ (a*)*b ]]; echo done`,
		"many jobs":            `i=0; while [ $i -lt 5000 ]; do sleep 60 & i=$((i+1)); done; wait`,
		"many descriptors":     `for i in {3..5000}; do eval "exec $i</dev/null"; done; echo x`,
		"process substitution": `f() { cat <(f); }; f`,
		"here-string":          `x=$(cat /dev/zero | cat); while :; do cat <<< "$x$x" > /dev/null; done`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHost(t)
			var out buffer
			o := h.options("root", &out, &out)
			s := shell.New(o)
			ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
			defer cancel()
			start := time.Now()
			st := s.Run(ctx, src)
			if ctx.Err() != nil {
				t.Fatal("did not finish")
			}
			if vars, n, _ := s.Spent(); vars > shell.MaxVars || n > shell.MaxOutput+1<<20 {
				t.Errorf("%d bytes of variables, %d of output", vars, n)
			}
			said := out.String()
			t.Logf("%v, status %d, %d bytes: %.300q", time.Since(start).Round(time.Millisecond), st, len(said), said)
			if name == "endless output" || name == "endless device" {
				return // these may use up the login's output
			}
			before := len(out.String())
			s.Run(ctx, "unalias -a; set +x; trap - INT ERR; echo fine")
			if got := out.String()[before:]; !strings.HasSuffix(got, "fine\n") {
				t.Errorf("afterwards: %q", got)
			}
			if ev := h.events(event.Internal); len(ev) > 0 {
				t.Errorf("panic: %v", ev[0].Data)
			}
		})
	}
}

func TestDeepNesting(t *testing.T) {
	h := newHost(t)
	for _, src := range []string{
		strings.Repeat("(", 5000) + "echo a" + strings.Repeat(")", 5000),
		strings.Repeat("{ ", 5000) + "echo a" + strings.Repeat("; }", 5000),
		strings.Repeat("$(echo ", 3000) + "a" + strings.Repeat(")", 3000),
		"echo " + strings.Repeat("\"$(echo ", 1000) + "a" + strings.Repeat(")\"", 1000),
		"echo $((" + strings.Repeat("(", 9000) + "1" + strings.Repeat(")", 9000) + "))",
		"echo " + strings.Repeat("${x:-", 3000) + "a" + strings.Repeat("}", 3000),
		"x='" + strings.Repeat("(", 9000) + "y'; y=$x; z=$x; echo $((x))",
		strings.Repeat("if true; then ", 3000) + "echo a" + strings.Repeat("; fi", 3000),
		"echo " + strings.Repeat("{a,", 3000) + strings.Repeat("}", 3000),
		strings.Repeat("! ", 9000) + "true",
		strings.Repeat("a && ", 20000) + "b",
		strings.Repeat("echo a | ", 3000) + "cat",
		strings.Repeat("echo `", 9000),
		"[[ " + strings.Repeat("( ", 5000) + "a" + strings.Repeat(" )", 5000) + " ]]",
		strings.Repeat("a=1 ", 100000) + "true",
		strings.Repeat("x", 3<<20),
	} {
		for _, wrap := range []bool{false, true} {
			if wrap {
				src = "sh <<'END'\n" + src + "\nEND"
			}
			start := time.Now()
			h.run(src)
			if d := time.Since(start); d > 30*time.Second {
				t.Errorf("%.40q took %v", src, d)
			}
		}
	}
	h.want("echo fine", "fine\n", 0)
	if ev := h.events(event.Internal); len(ev) > 0 {
		t.Errorf("panic: %v", ev[0].Data)
	}
}

func TestADisconnectEndsEverything(t *testing.T) {
	h := newHost(t)
	for _, src := range []string{"sleep 60", "cat", "sleep 60 | cat", "while :; do sleep 1; done", "x=$(sleep 60)", "sleep 60 & wait", "read x", "echo > >(sleep 60)"} {
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
		o := h.options("root", io.Discard, io.Discard)
		r, w := io.Pipe()
		o.Stdin = r
		start := time.Now()
		shell.New(o).Run(ctx, src)
		if d := time.Since(start); d > 2*time.Second {
			t.Errorf("%s ran on for %v", src, d)
		}
		cancel()
		_ = w.Close()
	}
}

func TestSleepIsRealButCapped(t *testing.T) {
	h := newHost(t)
	start := time.Now()
	h.want("sleep 0.2; sleep x; sleep", "sleep: invalid time interval ‘x’\nTry 'sleep --help' for more information.\n"+
		"sleep: missing operand\nTry 'sleep --help' for more information.\n", 1)
	if d := time.Since(start); d < 200*time.Millisecond || d > 5*time.Second {
		t.Errorf("took %v", d)
	}
}
