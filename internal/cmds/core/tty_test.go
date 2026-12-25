package core

import (
	"bytes"
	"context"
	"io"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/testkit/raced"
)

// typed gives a login a command line and then keys for it, and returns what the terminal was sent.
func (b *box) typed(script, keys string) string {
	b.t.Helper()
	return b.keyed(strings.NewReader(script + "\r" + keys + "exit\r"))
}

// wait is a pause of whoever types.
type wait time.Duration

func (w *wait) Read([]byte) (int, error) {
	time.Sleep(time.Duration(*w))
	return 0, io.EOF
}

func (b *box) keyed(keys io.Reader) string {
	b.t.Helper()
	var out bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), raced.Limit(10*time.Second))
	defer cancel()
	s := shell.New(shell.Options{Deps: b.d, Sess: svc.NewSession(b.d.Bus, "ssh", netip.MustParseAddrPort("198.51.100.7:40000"), 22), User: "root",
		TTY: true, Cols: 80, Rows: 24, Stdin: keys, Stdout: &out, Stderr: &out})
	s.Interactive(ctx)
	if ctx.Err() != nil {
		b.t.Errorf("the session did not end after %q", out.String())
	}
	return out.String()
}

func TestEditors(t *testing.T) {
	b := newBox(t)
	defer b.stop()
	b.want("cd /tmp; printf 'one\\ntwo\\nthree\\n' > f", "")
	for _, c := range []struct{ cmd, keys, file, want string }{
		{"vim /tmp/v1", "ihello\x1b:wq\r", "/tmp/v1", "hello\n"},
		{"vi /tmp/v1", "A there\ryou\x1bZZ", "/tmp/v1", "hello there\nyou\n"},
		{"vim /tmp/f", "ddp:wq\r", "/tmp/f", "two\none\nthree\n"},
		{"vim /tmp/f", "Gdd:q!\r", "/tmp/f", "two\none\nthree\n"},
		{"vim /tmp/f", "xu:x\r", "/tmp/f", "two\none\nthree\n"},
		{"vim /tmp/f", "/thr\rcwfour\x1b:w\r:q\r", "/tmp/f", "two\none\nfour\n"},
		{"vim /tmp/f", ":%s/o/0/g\r:wq\r", "/tmp/f", "tw0\n0ne\nf0ur\n"},
		{"seq 5 > /tmp/n; vim /tmp/n", ":2,3s/^/x/\r:$s/5/&&/\r:4s/\\(4\\)/<\\1>/\r:wq\r", "/tmp/n", "1\nx2\nx3\n<4>\n55\n"},
		{"seq 5 > /tmp/n; vim /tmp/n", ":2,4s/./z/gc\rnyq:wq\r", "/tmp/n", "1\n2\nz\n4\n5\n"},
		{"seq 9 > /tmp/n; vim /tmp/n", ":2,8d\r:2r !echo in\r:1,2!tr 1 7\r:wq\r", "/tmp/n", "7\n9\nin\n"},
		{"seq 9 > /tmp/n; vim /tmp/n", ":g/[3-7]/d\r:v/[12]/s/$/!/\r:$-1,$w /tmp/m\r:x\r", "/tmp/n", "1\n2\n8!\n9!\n"},
		{"cat /tmp/n", "", "/tmp/m", "8!\n9!\n"},
		{"vim /tmp/n", ":w !tee /tmp/m >/dev/null\r\r:q\r", "/tmp/m", "1\n2\n8!\n9!\n"},
		{"vim /tmp/f", "ix\x1b[Cy\x1b[Bz\x1b:wq\r", "/tmp/f", "xtyw0\n0nez\nf0ur\n"}, // cursor keys do not leave insert mode
		{"vim /tmp/f", ":1\r:q\r", "/tmp/f", "xtyw0\n0nez\nf0ur\n"},
		{"nano /tmp/n1", "a line\rtwo\x18y\r", "/tmp/n1", "a line\ntwo\n"},
		{"nano /tmp/n1", "\x0b\x18n", "/tmp/n1", "a line\ntwo\n"},
		{"nano /tmp/n1", "\x0b\x0f\r\x18", "/tmp/n1", "two\n"},
	} {
		b.typed(c.cmd, c.keys)
		if got, _ := b.as("root", "cat "+c.file); got != c.want {
			t.Errorf("%s with %q left %q, want %q", c.cmd, c.keys, got, c.want)
		}
	}
	if out := b.typed("vim /tmp/f", "x:q\r:q!\r"); !strings.Contains(out, "E37: No write since last change") {
		t.Error("vim let changes go without a word")
	}
	if out := b.typed("vim /tmp/f", "ZZ"); !strings.Contains(out, `"/tmp/f" 3L, 16B`) || !strings.Contains(out, "\x1b[?1049l\x1b[23;0;0t") {
		t.Errorf("vim drew %q", out)
	}
	b.want("chattr +i /tmp/f", "")
	if out := b.typed("vim /tmp/f", "x:w!\r:q!\r"); !strings.Contains(out, "E212: Can't open file for writing") {
		t.Error("vim wrote over a file with chattr +i")
	}
	b.want("cat /tmp/f", "xtyw0\n0nez\nf0ur\n")
}

func TestPagers(t *testing.T) {
	b := newBox(t)
	defer b.stop()
	b.want("seq 100 > /tmp/n", "")
	out := b.typed("less /tmp/n; echo bye", " /77\rGq")
	for _, want := range []string{"/tmp/n", "\x1b[1;1H1\x1b", "\x1b[1;1H24\x1b", "\x1b[1;1H77\x1b", "(END)", "bye"} {
		if !strings.Contains(out, want) {
			t.Errorf("less did not show %q", want)
		}
	}
	out = b.typed("more /tmp/n; echo bye", " \rq")
	if !strings.Contains(out, "--More--(") || !strings.Contains(out, "47\r") && !strings.Contains(out, "47\n") || strings.Contains(out, "\n48\r") {
		t.Errorf("more showed %q", out)
	}
	b.want("less /tmp/n | tail -1; echo x | more", "100\nx\n")
}

func TestPasswordsAreNotEchoed(t *testing.T) {
	b := newBox(t)
	out := b.typed("passwd", "s3cret\rs3cret\r")
	if _, after, ok := strings.Cut(out, "New password: "); !ok || strings.Contains(after, "s3cret") {
		t.Errorf("echoed: %q", out)
	}
	if !strings.Contains(out, "passwd: password updated successfully") {
		t.Errorf("got %q", out)
	}
	e := b.events(PersistAccount)
	if len(e) != 1 || e[0].User != "root" || e[0].Password != "s3cret" || e[0].Data["changed"] != true {
		t.Errorf("recorded %+v", e)
	}
}

// What vim shows after a colon, as the real one did in a window of 60 by 9.
func TestVimSaysWhatVimSays(t *testing.T) {
	b := newBox(t)
	b.as("root", "cd /tmp; printf 'one\\ntwo\\nthree\\nfour\\n' > f")
	for keys, want := range map[string]string{
		":set nu\r":           "\x1b[33m  4 \x1b[mfour",
		":set nu|set nu?\r":   "  number   ",
		":set foo\r":          "E518: Unknown option: foo",
		":1,99s/x/y/\r":       "E16: Invalid range",
		":s/zz/a/\r":          "E486: Pattern not found: zz",
		":%s/o/0/g\r":         "3 substitutions on 3 lines",
		":1,3d\r":             "3 fewer lines",
		":1,3!tr a-z A-Z\r":   "3 lines filtered",
		":vsp g\r":            "\"g\" [New]",
		":sp\r":               "\x1b[7mf ",
		":!id -un; false\r\r": "root\r\n\r\nshell returned 1\r\n\r\nPress ENTER or type command to continue",
		":bogus\r":            "E492: Not an editor command: bogus",
		":3,1s/o/0/\ry":       "Backwards range given, OK to swap (y/n)?",
		":s/o/0/c\ry":         "replace with 0 (y/n/a/q/l/^E/^Y)?",
	} {
		pause := wait(100 * time.Millisecond) // vim draws nothing while there are keys to read
		if got := b.keyed(io.MultiReader(strings.NewReader("cd /tmp; vim f\r"+keys), &pause, strings.NewReader("\x1b:qa!\rexit\r"))); !strings.Contains(got, want) {
			t.Errorf("%q shows no %q but %q", keys, want, got[strings.Index(got, "vim f"):])
		}
	}
	pause := wait(time.Second) // Ctrl-W is the terminal's until vim has it
	b.keyed(io.MultiReader(strings.NewReader("cd /tmp; cp f f2; cp f f3; vim f2\r"), &pause, strings.NewReader(":2\r:sp f3\rdd:w\r\x17jdd:wqa\rexit\r")))
	b.want("cat /tmp/f2 /tmp/f3", "one\nthree\nfour\ntwo\nthree\nfour\n")
	b.as("root", "cd /tmp; vim -es -c ':!echo $((6*7)) > /tmp/from-vim' -c 'set shell=/bin/bash|shell' -c q f")
	b.want("cat /tmp/from-vim", "42\n")
	seen := false
	for _, e := range b.events(ScriptRun) {
		seen = seen || e.Command == "id -un; false" && e.Data["interpreter"] == "vim"
	}
	if !seen {
		t.Error("a command from vim was not recorded")
	}
}

func FuzzEditors(f *testing.F) {
	f.Add("ihello\x1b[A\x1b:wq\r", true)
	f.Add("dGp5pu:%s/a*/b/g\r:e /etc/passwd\r999G$x:q!\r", true)
	f.Add(":vsp x\r:sp\r\x17j:2,/n/-1s/\\(o\\)*/\\1&/gc\rya:g/./norm x\r:set nu rnu\r\x17c:%d\r:$,1y\ryu", true)
	f.Add("abc\x0b\x15\x15\x17a\r\x18n", false)
	b := newBox(f)
	f.Cleanup(b.stop)
	f.Fuzz(func(_ *testing.T, keys string, vi bool) {
		if len(keys) > 2000 {
			return
		}
		testkit.RunWith(b.d, "root", "tee", "a\xff\tb\n\nlong line\n", "/tmp/f")
		if vi {
			testkit.RunWith(b.d, "root", "vim", strings.ReplaceAll(keys, "!", ""), "/tmp/f")
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		s := shell.New(shell.Options{Deps: b.d, Sess: svc.NewSession(b.d.Bus, "ssh", netip.MustParseAddrPort("198.51.100.7:40000"), 22), User: "root",
			TTY: true, Cols: 80, Rows: 24, Stdin: strings.NewReader("exec nano /tmp/f\r" + keys), Stdout: io.Discard, Stderr: io.Discard})
		s.Interactive(ctx)
	})
}

// What GNU ls writes to a terminal of 80 columns, recorded from one.
func TestLsOnATerminal(t *testing.T) {
	b := newBox(t)
	out := b.typed(`mkdir -p /tmp/q; cd /tmp/q; mkdir d ow st; touch a.txt b.tar.gz X.TAR 'sp ace' c~ z.bak ex $'x\n\ty' $'\nq'; ln -s gone broken; ln -s a.txt link; ln -s d dl; chmod 777 ow; chmod 1777 st; chmod +x ex; unalias ls; clear
export LC_ALL=C.UTF-8 TERM=xterm; eval "$(dircolors)"; ls --color=auto; echo; ls; echo; ls -N d ex; echo; ls -1; echo; ls -m`, "")
	want := "''$'\\n''q'   a.txt      \x1b[0m\x1b[40;31;01mbroken\x1b[0m   \x1b[01;34md\x1b[0m    \x1b[01;32mex\x1b[0m     \x1b[34;42mow\x1b[0m        \x1b[30;42mst\x1b[0m             \x1b[00;90mz.bak\x1b[0m\r\n" +
		" \x1b[01;31mX.TAR\x1b[0m       \x1b[01;31mb.tar.gz\x1b[0m   \x1b[00;90mc~\x1b[0m       \x1b[01;36mdl\x1b[0m   \x1b[01;36mlink\x1b[0m  'sp ace'  'x'$'\\n\\t''y'\r\n" +
		"\r\n" +
		"''$'\\n''q'   a.txt      broken\t d    ex     ow        st\t      z.bak\r\n" +
		" X.TAR\t     b.tar.gz   c~\t dl   link  'sp ace'  'x'$'\\n\\t''y'\r\n" +
		"\r\n" +
		"ex\r\n" +
		"\r\n" +
		"d:\r\n" +
		"\r\n" +
		"''$'\\n''q'\r\n" +
		"X.TAR\r\n" +
		"a.txt\r\n" +
		"b.tar.gz\r\n" +
		"broken\r\n" +
		"c~\r\n" +
		"d\r\n" +
		"dl\r\n" +
		"ex\r\n" +
		"link\r\n" +
		"ow\r\n" +
		"'sp ace'\r\n" +
		"st\r\n" +
		"'x'$'\\n\\t''y'\r\n" +
		"z.bak\r\n" +
		"\r\n" +
		"''$'\\n''q', X.TAR, a.txt, b.tar.gz, broken, c~, d, dl, ex, link, ow, 'sp ace',\r\n" +
		"st, 'x'$'\\n\\t''y', z.bak\r\n"
	if !strings.Contains(out, want) {
		t.Errorf("got %q\nwant %q", out, want)
	}
}
