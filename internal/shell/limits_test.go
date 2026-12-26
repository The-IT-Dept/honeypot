package shell_test

import (
	"context"
	"io"
	"net/netip"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/testkit/raced"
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
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute) // what uses all its running time has half of the processor for most of it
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

// TestLongPatternsAreCheap has pieces of a pattern that begin something and never end it, so that each one looks at all
// the rest. No script's turn is taken from it while it matches.
func TestLongPatternsAreCheap(t *testing.T) {
	for _, piece := range []string{"[", "[:", "[[:", "[a]", "@(", "@([", "[[:alpha:]", "\\(", "{", "*[", "+(a|"} {
		for _, test := range []string{`[[ $x =~ $x ]]`, `[[ $x == $x ]]`, `[[ $x == @($x) ]]`, `: ${x//$x/}`, `: ${x%$x}`, `case $x in $x) ;; esac`} {
			h := newHost(t)
			ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
			var out buffer
			o := h.options("root", &out, &out)
			start := time.Now()
			shell.New(o).Run(ctx, "shopt -s extglob; x='"+piece+"'; while ((${#x} < 500000)); do x=$x$x; done\n"+test+"\necho end")
			cancel()
			if d := time.Since(start); d > raced.Limit(5*time.Second) {
				t.Errorf("%s of %q: %v", test, piece, d)
			}
			if !strings.HasSuffix(out.String(), "end\n") {
				t.Errorf("%s of %q: %.200q", test, piece, out.String())
			}
		}
	}
}

// TestALoginGivesItsMemoryBack: what a login held is free again when it is over, or its source has less each time.
func TestALoginGivesItsMemoryBack(t *testing.T) {
	src := netip.MustParseAddr("203.0.113.77")
	h := newHost(t)
	h.src = src.String() + ":4000"
	fill := "x=0123456789; for i in 1 2 3 4 5 6 7 8 9 10; do x=$x$x; done; f() { echo a; }; f\n"
	for _, tty := range []bool{false, true} {
		var out buffer
		o := h.options("root", &out, &out)
		if o.TTY = tty; tty {
			o.Stdin = strings.NewReader(fill + "exit\n")
			shell.New(o).Interactive(t.Context())
		} else {
			shell.New(o).Run(t.Context(), fill)
		}
		for i := 0; ; i++ {
			n, _ := h.deps.Budget.Used(src)
			if n == 0 {
				break
			}
			if i == 100 {
				t.Errorf("terminal %v: %d bytes are still counted", tty, n)
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
}

// TestSyntaxIsBounded: a script of many tiny pieces must not become a tree a hundred times its size.
func TestSyntaxIsBounded(t *testing.T) {
	for _, piece := range []string{"$$", "$a.", "'a'", "\\a", "\"$a\"", "a ", "a;"} {
		h := newHost(t)
		var out buffer
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		shell.New(h.options("root", &out, &out)).Run(t.Context(), "{ "+strings.Repeat(piece, 4_000_000/len(piece))+"; }")
		runtime.ReadMemStats(&after)
		if n := (after.TotalAlloc - before.TotalAlloc) >> 20; n > 200 {
			t.Errorf("%q: %d MB", piece, n)
		}
		if !strings.Contains(out.String(), "Segmentation fault") {
			t.Errorf("%q: %.200q", piece, out.String())
		}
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
			if d := time.Since(start); d > raced.Limit(30*time.Second) {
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
		if d := time.Since(start); d > raced.Limit(2*time.Second) {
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
	if d := time.Since(start); d < 200*time.Millisecond || d > raced.Limit(5*time.Second) {
		t.Errorf("took %v", d)
	}
}

// TestALoginLeavesNoPlaceTaken: a shell at a terminal that kept its turn after its end made those that came next wait,
// from the same address most of all.
func TestALoginLeavesNoPlaceTaken(t *testing.T) {
	h := newHost(t)
	h.src = "203.0.113.78:4000"
	for range 3 {
		var out buffer
		o := h.options("root", &out, &out)
		o.TTY, o.Stdin = true, strings.NewReader("true\nbash -i\ntrue\nexit\nexit\n")
		shell.New(o).Interactive(t.Context())
	}
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond) // a place is taken back after a second
	defer cancel()
	for range 2 {
		r := h.deps.Budget.Turns().Runner(netip.MustParseAddr("203.0.113.78"))
		r.Enter(ctx)
		defer r.Leave()
	}
	if ctx.Err() != nil {
		t.Error("those who left still have the processor")
	}
}

// Children of a program outlive it, and start others while the shell opens and closes files. When both looked at the
// shell's own table, Go ended the honeypot for it, which no recover can stop.
func TestForksWhileFilesOpenAndClose(t *testing.T) {
	h := newHost(t)
	times := "1500"
	if raced.On { // a line may work for half a minute, which this uses up on a slow machine
		times = "400"
	}
	out, status := h.run(`for k in 1 2 3; do leave-forking x 3</dev/null; for ((i=0;i<` + times + `;i++)); do exec 3</dev/null 4<&3; exec 3<&- 4<&-; done; done; echo done`)
	if out != "done\n" || status != 0 {
		t.Errorf("%d, %q", status, out)
	}
}

// A shell that cannot start a process says so as it does itself, and does not go on: the first of these commands, which
// a shell that did would print.
func TestNoRoomForAProcess(t *testing.T) {
	many := strings.Repeat("sleep 20 | ", 70) + "cat; echo went on"
	tries := strings.Repeat("%s: fork: retry: Resource temporarily unavailable\n", 4) + "%s: fork: Resource temporarily unavailable\n"
	for _, x := range []struct {
		line, want string
		status     int
	}{
		{many, strings.ReplaceAll(tries, "%s", "bash"), 254},
		{"sh -c '" + many + "'; echo $?", "sh: 0: Cannot fork\n2\n", 0},
		{"echo '" + many + "' > /tmp/x; bash /tmp/x; echo $?", strings.ReplaceAll(tries, "%s", "/tmp/x") + "254\n", 0},
		{"echo '" + many + "' > /tmp/x; sh /tmp/x || echo $?", "/tmp/x: 0: Cannot fork\n2\n", 0},
	} {
		t.Run("", func(t *testing.T) {
			h := newHost(t)
			var out buffer
			start := time.Now()
			st := shell.New(h.options("root", &out, &out)).Run(t.Context(), x.line)
			if st != x.status || out.String() != x.want {
				t.Errorf("%.60s: %d, %q", x.line, st, out.String())
			}
			if d := time.Since(start); d > raced.Limit(5*time.Second) {
				t.Errorf("%.60s: the other processes stayed for %v", x.line, d)
			}
		})
	}
}
