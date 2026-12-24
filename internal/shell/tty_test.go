package shell_test

import (
	"context"
	"io"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/testkit/raced"
)

// terminal is enough of an xterm to see what the line editor's output looks like.
type terminal struct {
	cols     int
	rows     [][]rune // 0 is the second half of a wide character
	row, col int
	wrap     bool // the last column is filled, and the next character goes on the next row
}

func (s *terminal) at(row int) []rune {
	for len(s.rows) <= row {
		r := make([]rune, s.cols)
		for i := range r {
			r[i] = ' '
		}
		s.rows = append(s.rows, r)
	}
	return s.rows[row]
}

func (s *terminal) Write(p []byte) (int, error) {
	for t := string(p); t != ""; {
		c, n := utf8.DecodeRuneInString(t)
		t = t[n:]
		switch {
		case c == 27 && strings.HasPrefix(t, "]"):
			_, t, _ = strings.Cut(t, "\a")
		case c == 27 && strings.HasPrefix(t, "["):
			i := 1
			for t[i] < 0x40 {
				i++
			}
			n, _ := strconv.Atoi(t[1:i])
			s.csi(t[i], max(n, 1))
			t = t[i+1:]
		case c == '\r':
			s.col, s.wrap = 0, false
		case c == '\n':
			s.row, s.wrap = s.row+1, false
		case c == '\b':
			s.col, s.wrap = max(0, s.col-1), false
		case c < 32:
		default:
			w := shell.CellWidth(c)
			if w == 0 {
				continue
			}
			if s.wrap || s.col+w > s.cols {
				s.row, s.col, s.wrap = s.row+1, 0, false
			}
			r := s.at(s.row)
			r[s.col] = c
			if w == 2 {
				r[s.col+1] = 0
			}
			if s.col += w; s.col == s.cols {
				s.col, s.wrap = s.cols-1, true
			}
		}
	}
	return len(p), nil
}

func (s *terminal) csi(c byte, n int) {
	blank := func(r []rune) {
		for i := range r {
			r[i] = ' '
		}
	}
	switch c {
	case 'A':
		s.row = max(0, s.row-n)
	case 'B':
		s.row += n
	case 'C':
		s.col = min(s.cols-1, s.col+n)
	case 'D':
		s.col = max(0, s.col-n)
	case 'H':
		s.row, s.col = 0, 0
	case '@', 'P':
		r := s.at(s.row)[s.col:]
		n = min(n, len(r))
		if c == '@' {
			copy(r[n:], r)
			blank(r[:n])
		} else {
			copy(r, r[n:])
			blank(r[len(r)-n:])
		}
	case 'm':
		return
	case 'K':
		blank(s.at(s.row)[s.col:])
	case 'J':
		from := s.row + 1
		if s.row == 0 && s.col == 0 {
			from = 0
		}
		blank(s.at(s.row)[s.col:])
		for i := from; i < len(s.rows); i++ {
			blank(s.rows[i])
		}
	default:
		return
	}
	s.wrap = false
}

func (s *terminal) text(row int) string {
	if row < 0 || row >= len(s.rows) {
		return ""
	}
	return strings.TrimRight(string(s.rows[row]), " ")
}

// checkEdit types keys, and compares the screen with one the final line is drawn on afresh.
func checkEdit(t *testing.T, h *host, keys string, cols int) {
	t.Helper()
	a, b := &terminal{cols: cols}, &terminal{cols: cols}
	var out io.Writer = a
	o := h.options("root", writer(func(p []byte) (int, error) { return out.Write(p) }), io.Discard)
	o.TTY, o.Cols, o.Rows = true, cols, 10000
	redraw, ok := shell.Edit(t.Context(), shell.New(o), "\x01\x1b]0;title\a\x02root@host:~# ", keys)
	if !ok {
		return
	}
	out = b
	redraw()
	if a.col != b.col {
		t.Errorf("%q at %d columns: cursor in column %d, want %d", keys, cols, a.col, b.col)
	}
	for i := range max(len(a.rows), len(b.rows)) {
		if got, want := a.text(a.row-b.row+i), b.text(i); got != want {
			t.Fatalf("%q at %d columns: row %d shows %q, want %q", keys, cols, i, got, want)
		}
	}
}

type writer func([]byte) (int, error)

func (w writer) Write(p []byte) (int, error) { return w(p) }

var edits = []string{"echo hello\x1b[D\x1b[D\x1b[DXY\x01Z\x05!", "abc def\x17\x17ghi", "日本語テキスト\x1b[D\x1b[Dあ\x7f", "\x1b[A\x1b[A\x1b[Bx\x1b[A", "e\u0301a\x1b[D\x7f",
	"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\x01b\x1b[1;5C\x15", "\x1b[200~line one\rline two\x1b[201~\x01x\x1b[3~\x0b\x19\x19",
	"\x12first\x1b[C", "abc\x12f\x03", "ab\x16\x03cd\x16\x03\x16\x03\x01\x0b", "\x12f\x1b>C", "a\x16\x03\xff\xfe\x14", "ec\t\t\t", "/usr/b\t\t", "echo \"/et\t", "\x1bbx\x1b.\x1b.\x1bd", "one two\x1b[1;5D\x1b[1;5D\x0c", "\x1b[99999999999999999999999999999999999999A",
	"0\xe6", "0000考00\x0100\x04", "\x12\x1b", "0123456789\x01\x0301\x1b[A", "a b c\x1bb\x1bu\x1f\x1f\x1by\x1bt", "\x1b[200~日本\x1b[201~\x1b3x", "\x12wo\x12\x12\x7f\x7f\x7f\x05"}

func TestTheScreenShowsTheLine(t *testing.T) {
	h := newHost(t)
	for _, k := range edits {
		for _, cols := range []int{4, 5, 12, 13, 14, 26, 31, 40, 80} {
			checkEdit(t, h, k, cols)
		}
	}
}

func FuzzEditor(f *testing.F) {
	for i, k := range edits {
		f.Add(k, uint8(10+i*5))
	}
	f.Fuzz(func(t *testing.T, keys string, cols uint8) {
		if len(keys) > 4096 {
			return
		}
		checkEdit(t, newHost(t), keys, max(int(cols), 4))
	})
}

// person is somebody at a terminal: it types, and waits for what it expects to see.
type person struct {
	t    *testing.T
	in   *io.PipeWriter
	out  buffer
	seen int
	done chan int
}

func (h *host) sit(user string) *person {
	p := &person{t: h.t.(*testing.T), done: make(chan int, 1)}
	r, w := io.Pipe()
	p.in = w
	o := h.options(user, &p.out, io.Discard)
	o.TTY, o.Cols, o.Rows, o.Stdin = true, 80, 24, r
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	p.t.Cleanup(func() { cancel(); _ = w.Close() })
	go func() { p.done <- shell.New(o).Interactive(ctx) }()
	return p
}

// expect waits for text after what was seen before, and returns what came before it.
func (p *person) expect(want string) string {
	p.t.Helper()
	for range 2000 {
		s := p.out.String()[p.seen:]
		if i := strings.Index(s, want); i >= 0 {
			p.seen += i + len(want)
			return s[:i]
		}
		time.Sleep(5 * time.Millisecond)
	}
	p.t.Fatalf("no %q in %q", want, p.out.String()[p.seen:])
	return ""
}

// says types keys and checks how what appears before the next prompt ends.
func (p *person) says(keys, want string) {
	p.t.Helper()
	_, _ = io.WriteString(p.in, keys)
	got := p.expect("\x1b[?2004h\x1b]0;")
	p.expect("\a")
	if got = tidy(got); !strings.HasSuffix(got, want) {
		p.t.Errorf("%q: got %q, want %q", keys, got, want)
	}
	time.Sleep(5 * time.Millisecond) // for the prompt, so that the next keys go to the editor
}

func tidy(s string) string {
	return strings.NewReplacer("\x1b[?2004h", "", "\x1b[?2004l\r", "", "\r\n", "\n").Replace(s)
}

func (p *person) leaves(want int) {
	p.t.Helper()
	select {
	case st := <-p.done:
		if st != want {
			p.t.Errorf("status %d, want %d", st, want)
		}
	case <-time.After(10 * time.Second):
		p.t.Fatal("still there")
	}
}

func TestALoginLooksLikeUbuntu(t *testing.T) {
	h := newHost(t)
	p := h.sit("root")
	host := h.deps.Machine.Hostname
	banner := p.expect("\x1b[?2004h\x1b]0;root@" + host + ": ~\aroot@" + host + ":~# ")
	if !strings.Contains(banner, "Last login: ") || !strings.Contains(banner, " from ") || strings.Contains(strings.ReplaceAll(banner, "\r\n", ""), "\n") {
		t.Errorf("banner %q", banner)
	}
	_, _ = io.WriteString(p.in, "echo a; cd /etc\r")
	p.expect("echo a; cd /etc\r\n\x1b[?2004l\ra\r\n\x1b[?2004h\x1b]0;root@" + host + ": /etc\aroot@" + host + ":/etc# ")
	_, _ = io.WriteString(p.in, "\x04")
	p.expect("\x1b[?2004l\r\r\nlogout\r\n")
	p.leaves(0)

	again := h.sit("root")
	if b := again.expect("\x1b[?2004h"); !strings.Contains(b, " from 198.51.100.7\r") {
		t.Errorf("the second login does not show the first: %q", b)
	}
	user := h.sit("ubuntu")
	user.expect("ubuntu@" + host + ":~$ ")
}

func TestTypingAtAPrompt(t *testing.T) {
	h := newHost(t)
	p := h.sit("root")
	p.says("", "")
	for _, c := range [][2]string{
		{"ecko hi\x1b[D\x1b[D\x1b[D\x1b[D\x7fh\x05 there\r", "\nhi there\n"},
		{"!!\r", "\necho hi there\nhi there\n"},
		{"echo !$ '!$'\r", "\nthere !$\n"},
		{"^there^again^\r", "\necho again '!$'\nagain !$\n"},
		{"!nosuch\r", "\n-bash: !nosuch: event not found\n"},
		{"\x1b[A\x1b[A\x15echo up\r", "\nup\n"},
		{"for i in 1 2\rdo echo $i\rdone\r", "for i in 1 2\n> do echo $i\n> done\n1\n2\n"},
		{"cat <<A\rx\rA\r", "> x\n> A\nx\n"},
		{"echo \"a\rb\"\r", "> b\"\na\nb\n"},
		{"\x1b[200~echo p1\recho p2\x1b[201~\r", "echo p1\n\recho p2\np1\np2\n"},
		{"echo junk\x03", "^C\n"}, // the kernel throws away what was not read yet,
		{"echo $?\r", "\n130\n"},
		{"sleep 60\r\x03", "\n"},
		{"echo /etc/hostna\t\r", "\n/etc/hostname\n"},
		{"if\r)\r", "-bash: syntax error near unexpected token `)'\n"},
		{"echo ok; fi\r", "-bash: syntax error near unexpected token `fi'\n"},
		{"nosuch\r", "nosuch: command not found\n"},
		{"echo 日本\x7f\x7f語\r", "\n語\n"},
		{"alias hey='echo hey'; hey\r", "\nhey: command not found\n"}, // the line was read before the alias was made
		{"hey you\r", "\nhey you\n"},
	} {
		p.says(c[0], c[1])
	}
	_, _ = io.WriteString(p.in, "\x12hi th")
	p.expect("\x1b[7mhi th\x1b[27mere")
	_, _ = io.WriteString(p.in, "\r")
	p.expect("\x1b[?2004l\rhi there\r\n")
	p.says("", "")
	_, _ = io.WriteString(p.in, "exit 7\r")
	p.leaves(7)
	h.want("cat .bash_history | while read -r l; do case $l in *'do echo'*) echo \"$l\";; 'exit 7') echo $l;; esac; done",
		"for i in 1 2; do echo $i; done\nexit 7\n", 0)
	n := 0
	for _, e := range h.events(event.Command) {
		if e.Command == "cat <<A\nx\nA" || e.Command == "echo hi there" {
			n++
		}
	}
	if n != 4 {
		t.Errorf("%d of 4 commands recorded", n)
	}
}

func TestJobsAndSignalsAtAPrompt(t *testing.T) {
	p := newHost(t).sit("root")
	p.says("", "")
	_, _ = io.WriteString(p.in, "sleep 50\r")
	p.expect("\x1b[?2004l\r")
	time.Sleep(100 * time.Millisecond) // for it to have the terminal
	p.says("\x1a", "^Z\n[1]+  Stopped                 sleep 50\n")
	p.says("kill %1\r", "kill %1\n")
	p.says("jobs\r", "[1]+  Terminated              sleep 50\n")
	_, _ = io.WriteString(p.in, "sleep 0.05 &\r")
	p.expect("[1] ")
	p.says("", "")
	p.says("wait\r", "\n")
	p.says("kill -TERM $$; echo alive\r", "\nalive\n")
	_, _ = io.WriteString(p.in, "kill -9 $$\r")
	p.leaves(137)
}

func TestProgramsReadTheTerminal(t *testing.T) {
	p := newHost(t).sit("root")
	p.says("", "")
	_, _ = io.WriteString(p.in, "cat\r")
	p.expect("\x1b[?2004l\r")
	_, _ = io.WriteString(p.in, "typp\x7fed\r")
	p.expect("typp\b \bed\r\ntyped\r\n")
	p.says("\x04", "")
	_, _ = io.WriteString(p.in, "read -s -p 'pass: ' x; echo \"[$x]\"\r")
	p.expect("pass: ")
	p.says("secret\r", "[secret]\n")
	// All in one packet, the way a bot sends it.
	p.says("cat > /tmp/f\rone\rtwo\r\x04cat /tmp/f\r", "")
	p.expect("one\r\ntwo\r\n")
}

func TestShellsInsideShells(t *testing.T) {
	h := newHost(t)
	p := h.sit("ubuntu")
	p.says("", "")
	p.says("sudo -i\r", "\n")
	p.expect("# ")
	p.says("whoami; echo $SHLVL\r", "\nroot\n2\n")
	_, _ = io.WriteString(p.in, "sh\r")
	p.expect("\x1b[?2004l\r# ")
	_, _ = io.WriteString(p.in, "nosuch; whoami\r")
	p.expect("nosuch; whoami\r\nsh: 1: nosuch: not found\r\nroot\r\n# ")
	p.says("exit\r", "exit\n")
	_, _ = io.WriteString(p.in, "exit\r")
	p.expect("logout\r\n")
	p.expect("~$ ")
	p.says("whoami\r", "\nubuntu\n")
	users := map[string]string{}
	for _, e := range h.events(event.Command) {
		users[e.Command] = e.User
	}
	if users["nosuch; whoami"] != "root" || users["whoami"] != "ubuntu" {
		t.Errorf("nested commands were not recorded: %v", users)
	}
}

func TestAClientThatFloods(t *testing.T) {
	h := newHost(t)
	for _, chunk := range []string{"x", "\x1b[A", "\t", "echo hi\r", "\x12a", "'\r", "\x1b[200~", "(", "cat <<E\r", "\x01x", "!!\r", "\x03", "\x04"} {
		var out buffer
		o := h.options("root", &out, &out)
		o.TTY, o.Cols, o.Rows = true, 80, 24
		o.Stdin = strings.NewReader(strings.Repeat(chunk, (1<<20)/len(chunk)))
		ctx, cancel := context.WithTimeout(t.Context(), 600*time.Millisecond)
		start := time.Now()
		shell.New(o).Interactive(ctx)
		cancel()
		if d := time.Since(start); d > raced.Limit(4*time.Second) {
			t.Errorf("%q kept it busy for %v after the client had gone", chunk, d)
		}
	}
}

func TestHistoryReferences(t *testing.T) {
	h := []string{"ls -l /tmp", "echo a b", "cat x"}
	for in, want := range map[string]string{
		"!!": "cat x", "sudo !!": "sudo cat x", "!1": "ls -l /tmp", "!-2": "echo a b", "!ec": "echo a b", "!?tmp?": "ls -l /tmp",
		"cat !$ !^": "cat x x", "echo !*": "echo x", "echo '!!'": "", "echo hi!": "", "a != b": "", `echo \!x`: "", `echo "$!"`: "", "^x^y": "cat y",
		"!": "",
	} {
		got, changed, bad := shell.Bang(in, h...)
		if want == "" {
			want = in
		}
		if got != want || bad != "" || changed != (want != in) {
			t.Errorf("%s: %q %v %q", in, got, changed, bad)
		}
	}
	if _, _, bad := shell.Bang("!99"); bad != "!99: event not found" {
		t.Errorf("bad %q", bad)
	}
}
