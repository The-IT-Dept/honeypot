package core

import (
	"bytes"
	"fmt"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/testkit/raced"
)

// TestRepeatedTokens gives each program that reads a language a megabyte of one token. None may take a deep stack (a
// stack overflow ends the whole process, whatever recovers) or much memory for it.
func TestRepeatedTokens(t *testing.T) {
	if raced.On {
		t.Skip("it measures time and memory, which the race detector multiplies")
	}
	defer debug.SetMaxStack(debug.SetMaxStack(64 << 20))
	tokens := []string{"-", "+", "~", "!", "(", "[", "{", "not", "a.", "a+", "a,", "a;", "a\n", "1-", "f(", "a[", "a?", "if(a):\n", "lambda:", "$a.", "$a,", "$$", "\\", "/a/", "\"", "'", "`", "@", "*", "a||",
		"{\"a\":", "[1,", "a|", "a&", "$(", "\\(", "(?:", "a*", "1- 1", "a. a", "a+ 1", "a, 1", "a; a", "a* 1", "1? 1:1", "-- 1", "[ ]", "{ }", "( )", "$a. $a", "1|| 1", "[1, 1]", "x=1\nx=", "p;"}
	for name, run := range map[string]string{
		"python":    "python3 /tmp/x",
		"perl":      "perl /tmp/x",
		"awk":       "awk -f /tmp/x /etc/passwd",
		"bc":        "bc < /tmp/x",
		"sed":       "sed -f /tmp/x /etc/passwd",
		"grep":      "grep -E -f /tmp/x /etc/passwd",
		"json.tool": "python3 -m json.tool < /tmp/x",
		"json":      `python3 -c 'import json,sys; json.load(open("/tmp/x"))'`,
		"find":      "head -c 200000 /tmp/x | xargs find / ",
		"expr":      "head -c 200000 /tmp/x | xargs expr",
		"make":      "make -f /tmp/x",
		"bash":      "bash /tmp/x",
		"dash":      "sh /tmp/x",
		"test":      "x=$(head -c 900000 /tmp/x); [[ $x =~ $x ]]; [[ $x == $x ]]; ((x)); let \"$x\"; eval \"[[ $x ]]\"",
	} {
		t.Run(name, func(t *testing.T) {
			b := newBox(t)
			for _, tok := range tokens {
				tok, end, _ := strings.Cut(tok, " ") // which makes it something that can be run
				if n := 1 << 20 / len(tok); strings.ContainsAny(end, "]})") {
					end = strings.Repeat(end, n)
				}
				_ = b.sys().FS.WriteFile("/tmp/x", []byte(strings.Repeat(tok, 1<<20/len(tok))+end), 0o644)
				stop, most := make(chan struct{}), make(chan uint64)
				base := heap()
				limit := debug.SetMemoryLimit(int64(base) + 100<<20) // so that what goes over is held, not yet to be swept up
				go func() {
					top := uint64(0)
					for {
						select {
						case <-stop:
							most <- top
							return
						case <-time.After(10 * time.Millisecond):
							top = max(top, heap())
						}
					}
				}()
				start := time.Now()
				b.as("root", run+" > /dev/null 2>&1")
				close(stop)
				if n := <-most; n > base+120<<20 {
					t.Errorf("%q: %d MB", tok, (n-base)>>20)
				}
				if d := time.Since(start); d > raced.Limit(30*time.Second) { // half a million commands take five on a fast machine
					t.Errorf("%q: %v", tok, d)
				}
				debug.SetMemoryLimit(limit)
			}
		})
	}
}

// TestMemoryIsCharged has a source take more than it may, in the ways that commands hold what they read.
func TestMemoryIsCharged(t *testing.T) {
	holes := func() string { // a tar with a file of a terabyte that is all hole
		block := func(name, body string, kind byte, size int) string {
			h := make([]byte, 512)
			copy(h, name)
			copy(h[100:], "0000644\x000000000\x000000000\x00")
			copy(h[124:], fmt.Sprintf("%011o\x0000000000000\x00        ", size))
			h[156] = kind
			copy(h[257:], "ustar\x0000")
			sum := 0
			for _, c := range h {
				sum += int(c)
			}
			copy(h[148:], fmt.Sprintf("%06o\x00 ", sum))
			return string(h) + body + strings.Repeat("\x00", (512-len(body)%512)%512)
		}
		ext := ""
		for _, kv := range []string{"GNU.sparse.major=0", "GNU.sparse.minor=1", "GNU.sparse.name=big", "GNU.sparse.size=1099511627776", "GNU.sparse.numblocks=1", "GNU.sparse.map=0,0"} {
			ext += fmt.Sprintf("%d %s\n", len(kv)+4, kv)
		}
		return block("x", ext, 'x', len(ext)) + block("big", "", '0', 0)
	}()
	for _, c := range []struct{ script, want string }{
		{`{ tac < /tmp/lines > /dev/null; } 2>&1 | grep -o Killed; { tac /tmp/lines > /dev/null; echo $?; } 2> /dev/null`, "Killed\n137\n"},
		{`{ sort /tmp/lines > /dev/null; echo $?; } 2> /dev/null`, "137\n"},
		{`sort /tmp/small | tail -1`, "99999\n"},
		{`tac /tmp/small | sort -n | head -1`, "1\n"},
		{`cp /tmp/holes.tar /tmp/h.tar; tar --delete -f /tmp/h.tar nothing 2> /dev/null; echo $?`, "2\n"},
		{`printf '[%.0s' {1..990} > /tmp/j; printf ']%.0s' {1..990} >> /tmp/j; python3 -m json.tool /tmp/j | wc -l`, "1979\n"},
		{`head -c 9000000 /dev/zero | tr '\0' '[' | python3 -m json.tool 2>&1 | tail -1`, "RecursionError: maximum recursion depth exceeded while decoding a JSON array from a unicode string\n"},
	} {
		b := newBox(t)
		ufs := b.sys().FS
		ok(t, ufs.WriteFile("/tmp/lines", bytes.Repeat([]byte("\n"), 15<<20), 0o644))
		ok(t, ufs.WriteFile("/tmp/holes.tar", []byte(holes), 0o644))
		var small strings.Builder
		for i := range 100_000 {
			fmt.Fprintln(&small, i+1)
		}
		ok(t, ufs.WriteFile("/tmp/small", []byte(small.String()), 0o644))
		base := heap()
		b.want(c.script, c.want)
		if n := heap(); n > base+200<<20 {
			t.Errorf("%s: %d MB", c.script, (n-base)>>20)
		}
	}
}

func ok(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func heap() uint64 {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapInuse + m.StackInuse
}
