package core

import (
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/testkit/raced"
)

type cmdTest struct {
	name  string
	stdin string
	args  []string
	want  string
}

func a(s ...string) []string { return s }

// check runs commands that must succeed quietly with exactly this output.
func check(t *testing.T, tests []cmdTest) {
	t.Helper()
	d, _, stop := testkit.Deps()
	defer stop()
	for _, c := range tests {
		out, errs, st := testkit.RunWith(d, "root", c.name, c.stdin, c.args...)
		if out != c.want || errs != "" || st != 0 {
			t.Errorf("%s %q\n got %q (stderr %q, status %d)\nwant %q", c.name, c.args, out, errs, st, c.want)
		}
	}
}

func TestSed(t *testing.T) {
	const abc = "a\nb\nc\nd\n"
	check(t, []cmdTest{
		{"sed", "  x  \n", a(`s/^ *//;s/ *$//`), "x\n"},
		{"sed", "aaa\n", a(`s/a/b/`), "baa\n"},
		{"sed", "aaa\n", a(`s/a/b/2`), "aba\n"},
		{"sed", "aaa\n", a(`s/a/b/2g`), "abb\n"},
		{"sed", "hello world\n", a(`s/\(\w*\) \(\w*\)/\2 \1/`), "world hello\n"},
		{"sed", "hello world\n", a("-E", `s/(\w+) (\w+)/\2 [&]/`), "world [hello world]\n"},
		{"sed", "hello world\n", a("-r", `s/\b(.)/\u\1/g`), "Hello World\n"},
		{"sed", "/usr/bin\n", a(`s|/usr|/opt|`), "/opt/bin\n"},
		{"sed", "/usr/bin\n", a(`s/\/usr\/bin/x/`), "x\n"},
		{"sed", "a/b\n", a(`s/[/]/-/`), "a-b\n"},
		{"sed", "abc\n", a(`s/x*/-/g`), "-a-b-c-\n"},
		{"sed", "FOO\n", a(`s/foo/bar/I`), "bar\n"},
		{"sed", abc, a("-n", "2p"), "b\n"},
		{"sed", abc, a("-n", "$p"), "d\n"},
		{"sed", abc, a("-n", "2,3p"), "b\nc\n"},
		{"sed", abc, a("2,$d"), "a\n"},
		{"sed", abc, a("/b/,/c/d"), "a\nd\n"},
		{"sed", abc, a("/b/!d"), "b\n"},
		{"sed", abc, a("-n", "1~2p"), "a\nc\n"},
		{"sed", abc, a("-n", "/b/,+1p"), "b\nc\n"},
		{"sed", abc, a("2q"), "a\nb\n"},
		{"sed", abc, a("2a\\\nnew"), "a\nb\nnew\nc\nd\n"},
		{"sed", abc, a("2a new"), "a\nb\nnew\nc\nd\n"},
		{"sed", abc, a("1i top"), "top\na\nb\nc\nd\n"},
		{"sed", abc, a("/b/c\\gone"), "a\ngone\nc\nd\n"},
		{"sed", abc, a("2,3c x"), "a\nx\nd\n"},
		{"sed", abc, a("y/abc/xyz/"), "x\ny\nz\nd\n"},
		{"sed", abc, a("N;s/\\n/,/"), "a,b\nc,d\n"},
		{"sed", abc, a(":a;N;$!ba;s/\\n/ /g"), "a b c d\n"},
		{"sed", abc, a("-n", "$="), "4\n"},
		{"sed", abc, a("-n", "H;${x;s/\\n/,/g;p}"), ",a,b,c,d\n"},
		{"sed", abc, a("1!G;h;$!d"), "d\nc\nb\na\n"},
		{"sed", abc, a("-e", "1d", "-e", "2d"), "c\nd\n"},
		{"sed", abc, a("n;d"), "a\nc\n"},
		{"sed", "no newline", a("s/no/a/"), "a newline"},
		{"sed", "k=v # c\n#x\n", a("-e", "s/#.*//", "-e", "/^$/d"), "k=v \n"},
		{"sed", "a\tb\n", a("-n", "l"), "a\\tb$\n"},
		{"sed", "x1y22\n", a(`s/[0-9]\+/<&>/g`), "x<1>y<22>\n"},
		{"sed", "PermitRootLogin no\n", a(`s/^#\?PermitRootLogin.*/PermitRootLogin yes/`), "PermitRootLogin yes\n"},
	})
}

func TestSedInPlace(t *testing.T) {
	d, mem, stop := testkit.Deps()
	testkit.RunWith(d, "root", "mkdir", "", "-p", "/etc/ssh")
	testkit.RunWith(d, "root", "tee", "#Port 22\nPermitRootLogin no\n", "/etc/ssh/sshd_config")
	_, errs, st := testkit.RunWith(d, "root", "sed", "", "-i.bak", "s/^#Port 22/Port 2222/", "/etc/ssh/sshd_config")
	if errs != "" || st != 0 {
		t.Fatalf("%q %d", errs, st)
	}
	out, _, _ := testkit.RunWith(d, "root", "cat", "", "/etc/ssh/sshd_config", "/etc/ssh/sshd_config.bak")
	if want := "Port 2222\nPermitRootLogin no\n#Port 22\nPermitRootLogin no\n"; out != want {
		t.Errorf("%q, want %q", out, want)
	}
	stop()
	if n := len(mem.Events(PersistFile)); n == 0 {
		t.Error("a change to sshd_config was not recorded")
	}
}

func TestSedErrors(t *testing.T) {
	for script, want := range map[string]string{
		"s/a/b":     "sed: -e expression #1, char 5: unterminated `s' command\n",
		"s/a/b/k":   "sed: -e expression #1, char 7: unknown option to `s'\n",
		"k":         "sed: -e expression #1, char 1: unknown command: `k'\n",
		`s/a/\1/`:   "sed: -e expression #1, char 7: invalid reference \\1 on `s' command's RHS\n",
		"b nowhere": "sed: can't find label for jump to `nowhere'\n",
	} {
		_, errs, st := testkit.Run("sed", "a\n", script)
		if st != map[bool]int{true: 4, false: 1}[script == "b nowhere"] || !strings.HasSuffix(errs, strings.TrimPrefix(want, "sed: ")) {
			t.Errorf("%q: %q (%d), want %q", script, errs, st, want)
		}
	}
}

func TestSedEndlessLoopEnds(t *testing.T) {
	start := time.Now()
	for _, s := range []string{":a;ba", ":a;s/^/x/;ta", ":a;G;H;ba"} {
		if _, _, st := testkit.Run("sed", "a\n", s); st == 0 {
			t.Errorf("%q ended well", s)
		}
	}
	if d := time.Since(start); d > raced.Limit(15*time.Second) {
		t.Errorf("took %v", d)
	}
}

func FuzzSed(f *testing.F) {
	for _, s := range []string{`s/\(a\)b/\1&/2gp`, "/x/,/y/{N;P;D}", "y/abc/\\n\\\\d/", ":a;$!{N;ba};s/\\n//g", "1~2!{x;G;l}", "0,/a/c\\\nfoo", "2,+3{=;s//x/}", "s,[[:space:]],\\U&,I"} {
		f.Add(s, "a b\nx\ny abc\n")
	}
	d, _, stop := testkit.Deps()
	f.Cleanup(stop)
	f.Fuzz(func(t *testing.T, script, in string) {
		if len(script) > 200 || len(in) > 500 {
			return
		}
		testkit.RunWith(d, "root", "sed", in, "-n", "-E", script)
		testkit.RunWith(d, "root", "sed", in, script)
	})
}
