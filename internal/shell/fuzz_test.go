package shell_test

import (
	"context"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/testkit/raced"
)

func seeds(f *testing.F) []string {
	b, err := os.ReadFile("testdata/attackers.txt")
	if err != nil {
		f.Fatal(err)
	}
	return append(strings.Split(string(b), "\n"), ":(){ :|:& };:", "while :; do a=$a$a; done", "x=(1 2); x[9]=${x[@]:1}; echo ${x[*]//1/2} ${!x[@]} ${x@Q}",
		"cat <<A <<-'B'\n$(echo a)\nA\n\tb\nB", "select x in a b; do echo $x; done <<< 1", "trap 'echo $?' EXIT ERR; (false); [[ a =~ (a) && ! b ]]", "printf '%*.*f|%q|%(%F)T' 5 2 1.5 'a b' 0",
		"f() { local -i n=$1; ((n--)) && f $n; }; f 5; declare -p n; declare -f f", "exec 3<>/tmp/x 4>&3-; read -rn1 -u3 y; echo {a..c}{1..3} >&4", "getopts ab: o -b; case $o in [a-z]) ;;& *) ;; esac")
}

// Any script must end within its limits, without a panic, and with a status a process can have.
func FuzzRun(f *testing.F) {
	for i, s := range seeds(f) {
		f.Add(s, i%3 == 0)
	}
	f.Fuzz(func(t *testing.T, src string, dash bool) {
		if len(src) > 16<<10 {
			return
		}
		h := newHost(t)
		if dash {
			src = "sh <<'END OF INPUT'\n" + src + "\nEND OF INPUT"
		}
		ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
		defer cancel()
		o := h.options("root", io.Discard, io.Discard)
		start := time.Now()
		st := shell.New(o).Run(ctx, src)
		if d := time.Since(start); d > raced.Limit(5*time.Second) {
			t.Errorf("took %v", d)
		}
		if st < 0 || st > 255 {
			t.Errorf("status %d", st)
		}
		if ev := h.events(event.Internal); len(ev) > 0 {
			t.Errorf("%v", ev[0].Data)
		}
	})
}

// The same through a terminal: every byte is a key press.
func FuzzInteractive(f *testing.F) {
	for _, s := range seeds(f) {
		f.Add([]byte(s + "\r"))
	}
	f.Add([]byte("echo 00000000000$(l)\r"))
	f.Add([]byte("sh\recho \x03\x1a\x04sleep 9\r\x1afg\r\x03cat\rx\x04\x04bash\r\x12e\r"))
	f.Fuzz(func(t *testing.T, keys []byte) {
		if len(keys) > 16<<10 {
			return
		}
		h := newHost(t)
		ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
		defer cancel()
		o := h.options("ubuntu", io.Discard, io.Discard)
		o.TTY, o.Cols, o.Rows, o.Stdin = true, 40, 10, strings.NewReader(string(keys))
		start := time.Now()
		shell.New(o).Interactive(ctx)
		if d := time.Since(start); d > raced.Limit(5*time.Second) {
			t.Errorf("took %v", d)
		}
		if ev := h.events(event.Internal); len(ev) > 0 {
			t.Errorf("%v", ev[0].Data)
		}
	})
}

// Whatever the parser objects to is put in a shell's words.
func FuzzSyntaxError(f *testing.F) {
	for _, s := range []string{"if [ a ]; then;", "a=(1 ; 2)", "echo ${a", "[[ a b ]]", "[[ -z ]]", "$((1+))", "for ((", "echo `a", "case x in", "f( {", "export 1a=2", "cat <<", "${a:0:1} ${b", "a &>b", "\xff("} {
		f.Add(s, true)
		f.Add(s, false)
	}
	h := newHost(f)
	f.Fuzz(func(t *testing.T, src string, dash bool) {
		var out buffer
		shell.New(h.options("root", &out, &out)).SyntaxError(src, dash)
		if s := out.String(); s != "" && (!strings.HasSuffix(s, "\n") || !strings.HasPrefix(s, "bash: ")) {
			t.Errorf("%q: %q", src, s)
		}
	})
}

// The hand-written parsers inside builtins.
func FuzzPieces(f *testing.F) {
	for _, s := range []string{`a\x41\u00e9\0101\cz`, "%Y-%j%s%", "u=rwx,go-w", "SIGKILL", "\x1b]0;x\a\x1b[1m", "日本\xff", "${a{b}'}'}", "echo a\necho b\n", "\x9e"} {
		f.Add(s, "%5.3d%s%b%c%q%(%T)T%*d")
	}
	f.Fuzz(func(t *testing.T, a, b string) {
		shell.Pieces(a, b)
		shell.Bang(a, b, a+b)
		h := newHost(t)
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		o := h.options("root", io.Discard, io.Discard)
		o.Env = map[string]string{"A": a, "B": b}
		shell.New(o).Run(ctx, `printf "$B" "$A" "$A" 3; printf "$A" "$B"; IFS="$B" read x y <<< "$A"; IFS=$A read -a z <<< "$B"; [ "$A" "$B" ]; test $A $B;
			echo -e "$A"; ulimit "$A"; umask "$A"; kill -s "$A" 1; set "$A" "$B"; cd "$A"; getopts "$A" o "$B"; [[ $A =~ $B ]]; [[ $A == $B ]]; trap "$A" "$B"; read -t "$A" -n "$B" q`)
		if ev := h.events(event.Internal); len(ev) > 0 {
			t.Errorf("%v", ev[0].Data)
		}
	})
}
