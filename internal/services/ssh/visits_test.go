package ssh

import (
	"io"
	"regexp"
	"strconv"
	"strings"
	"testing"

	gossh "golang.org/x/crypto/ssh"

	"github.com/the-it-dept/honeypot/internal/access"
	"github.com/the-it-dept/honeypot/internal/event"
)

// typist is a terminal session whose prompt has been seen.
type typist struct {
	t      *testing.T
	in     io.Writer
	out    io.Reader
	prompt string
	banner string
}

func (y *typist) run(line string) string {
	y.t.Helper()
	_, _ = io.WriteString(y.in, line+"\r")
	_, s, _ := strings.Cut(until(y.t, y.out, y.prompt), "\r\n")
	s, _, _ = strings.Cut(s, y.prompt)
	s, _, _ = strings.Cut(s, "\x1b]0;")
	return strings.NewReplacer("\r\n", "\n", "\x1b[?2004l\r", "", "\x1b[?2004h", "").Replace(s)
}

func sit(t *testing.T, cl *gossh.Client, prompt string) *typist {
	t.Helper()
	s, err := cl.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	y := &typist{t: t, prompt: prompt}
	y.in, _ = s.StdinPipe()
	y.out, _ = s.StdoutPipe()
	if err := s.RequestPty("xterm", 50, 200, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.Shell(); err != nil {
		t.Fatal(err)
	}
	y.banner = until(t, y.out, prompt)
	return y
}

// TestOwnLogin follows a visitor who looks for themselves in everything that tells of logins.
func TestOwnLogin(t *testing.T) {
	d := deps(t)
	prompt := "root@" + d.Machine.Hostname + ":~# "
	c, log, done := serve(t, d, nil)
	cl := dial(t, c, "root")
	y := sit(t, cl, prompt)
	from := strings.Fields(y.run("echo $SSH_CONNECTION"))[0]
	port := strings.Fields(y.run("echo $SSH_CONNECTION"))[1]
	id := strings.TrimSpace(y.run("echo $XDG_SESSION_ID"))
	pid := strings.TrimSpace(y.run("ps -o ppid= -p $$"))
	want := func(line, re string, n int) string {
		t.Helper()
		s := y.run(line)
		if got := len(regexp.MustCompile("(?m)"+re).FindAllString(s, -1)); got != n {
			t.Errorf("%s: %d of %s, want %d, in\n%s", line, got, re, n, s)
		}
		return s
	}
	q := regexp.QuoteMeta(from)
	want("w", `^root +pts/0 +`+q+` +\d\d:\d\d +0\.00s .* w$`, 1)
	want("w", ` 1 user, `, 1)
	want("uptime", ` 1 user, `, 1)
	want("who", `^root +pts/0 .*\(`+q+`\)$`, 1)
	want("last -n 5", `^root +pts/0 +`+q+` .*still logged in$`, 1)
	want("lastlog", `^root +pts/0 +`+q+` `, 1)
	want("loginctl", `^ *`+id+` +0 root .*pts/0 +active`, 1)
	for _, f := range []string{"cat /var/log/auth.log", "journalctl -u ssh --no-pager", "tail -n 20 /var/log/auth.log"} {
		want(f, `sshd\[`+pid+`\]: Accepted password for root from `+q+` port `+port+` ssh2$`, 1)
		want(f, `sshd\[`+pid+`\]: pam_unix\(sshd:session\): session opened for user root\(uid=0\) by root\(uid=0\)$`, 1)
	}
	// Its process is one of now: neither older nor newer by much than what cron starts.
	if cron := regexp.MustCompile(`CRON\[(\d+)\]`).FindAllStringSubmatch(y.run("journalctl -u cron -n 1 --no-pager"), 1); len(cron) == 1 {
		a, _ := strconv.Atoi(cron[0][1])
		if b, _ := strconv.Atoi(pid); b < a-300 && b > 5000 || b > a+3000 {
			t.Errorf("cron's process is %d, sshd's %d", a, b)
		}
	}
	want("grep logind /var/log/auth.log", `New session `+id+` of user root\.$`, 1)

	// The login that the banner told of is in the logs too.
	m := regexp.MustCompile(`Last login: \w+ (\w+ +\d+ \d+:\d\d):\d\d \d+ from (\S+)`).FindStringSubmatch(y.banner)
	if m == nil {
		t.Fatalf("banner %q", y.banner)
	}
	want("last root", `^root +pts/0 +`+regexp.QuoteMeta(m[2])+` `, 1)

	// A second connection gets a terminal of its own, and both see each other.
	c2, _, done2 := serve(t, d, nil)
	y2 := sit(t, dial(t, c2, "root"), prompt)
	if s := y2.run("tty; w -h"); strings.Count(s, from) != 2 || !strings.HasPrefix(s, "/dev/pts/1\n") {
		t.Errorf("the second terminal: %s", s)
	}
	done2()
	want("last -n 9", `^root +pts/1 +`+q+` .* - \d\d:\d\d  \(00:00\)$`, 1)
	want("w -h", `pts/`, 1)

	// Wiping the log works, and what comes later is added.
	y.run("echo > /var/log/auth.log")
	c3, _, done3 := serve(t, d, nil)
	cl3 := dial(t, c3, "root")
	if o, _, _ := run(t, cl3, "cat /var/log/auth.log; w -h", ""); strings.Count(o, "Accepted password") != 1 || strings.Contains(o, "pts/1") {
		t.Errorf("after wiping: %s", o)
	}
	done3()
	done()
	for _, e := range log.Events(event.FileUpload) {
		if e.File == "/var/log/auth.log" && e.Size > 1 {
			t.Errorf("the machine's own log was kept as if the visitor had made it: %+v", e)
		}
	}
}

func TestFailedLoginIsInTheLogs(t *testing.T) {
	d := deps(t)
	d.Access = access.New(access.Options{RejectFirst: 1})
	c, _, done := serve(t, d, nil)
	cl, err := clientLogin(c, "root", gossh.RetryableAuthMethod(gossh.PasswordCallback(func() (string, error) { return "x", nil }), 3))
	if err != nil {
		t.Fatal(err)
	}
	o, _, _ := run(t, cl, "lastb | head -1; grep Failed /var/log/auth.log | tail -1", "")
	if l := strings.Split(o, "\n"); !strings.HasPrefix(l[0], "root     ssh:notty ") || !strings.Contains(l[1], "Failed password for root from ") {
		t.Errorf("%s", o)
	}
	done()
}
