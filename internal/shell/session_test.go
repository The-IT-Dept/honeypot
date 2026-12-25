package shell_test

import (
	"context"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
)

// checker is a survey that has gone round since December 2026: it sends the same few commands in several forms, with
// markers and numbers of its own, and leaves where a shell that only knows commands answers.
func checker(m, how string) (src, want string) {
	line := func(kind string) string {
		if how == "printf" {
			return `printf '\n%s|%s\n' '` + m + "_small_" + kind + `' `
		}
		return `echo '` + m + "_small_" + kind + `|'`
	}
	n := "\n"
	if how == "printf" {
		n = "\n\n"
	}
	src = "echo '" + m + "_small_control|" + m + "'\n" +
		line("math") + `"$((712*177+50))"` + "\n" +
		line("pid") + `"$$"` + "\n" +
		"set -- '" + m + "_arg1' '" + m + "_arg2'; " + line("positional") + `"$#|$1|$2"` + "\n" +
		"f_" + m + "() { " + line("function") + `"$1|$#"; }; f_` + m + " '" + m + "_function_value'\n" +
		"echo '" + m + "_small_done'"
	want = m + "_small_control|" + m + n + m + "_small_math|126074" + n + m + "_small_pid|PID" + n + m + "_small_positional|2|" + m + "_arg1|" + m +
		"_arg2" + n + m + "_small_function|" + m + "_function_value|1\n" + m + "_small_done\n"
	return src, want
}

var pidLine = regexp.MustCompile(`_pid\|\d{3,7}`)

func TestTheDecemberChecker(t *testing.T) {
	h := newHost(t)
	pids := map[string]bool{}
	check := func(form, got, want string) {
		t.Helper()
		pid := pidLine.FindString(got)
		if pids[pid] {
			t.Errorf("%s: the shell has the PID of one before it: %s", form, pid)
		}
		pids[pid] = true
		if got = pidLine.ReplaceAllString(got, "_pid|PID"); got != want {
			t.Errorf("%s\ngot  %q\nwant %q", form, got, want)
		}
	}
	for i, how := range []string{"echo", "printf"} {
		m := fmt.Sprintf("Qx%d7z", i)
		src, want := checker(m, how)
		got, _ := h.run(src)
		check("exec "+how, got, want)
		oneLine := strings.ReplaceAll(src, "\n", "; ")
		got, _ = h.run(oneLine)
		check("exec on one line "+how, got, want)
		for _, sh := range []string{"sh", "bash", "/bin/sh"} {
			got, _ = h.run(sh + " -c '" + strings.ReplaceAll(oneLine, "'", `'\''`) + "'")
			check(sh+" -c "+how, got, want)
			got, _ = h.run("cat <<'EOF' | " + sh + "\n" + src + "\nEOF")
			check("piped to "+sh+" "+how, got, want)
		}
		var out buffer
		o := h.options("root", &out, &out)
		o.Stdin = strings.NewReader(src + "\n")
		shell.New(o).Interactive(t.Context())
		check("piped stdin "+how, out.String()[strings.Index(out.String(), m):], want)

		p := h.sit("root")
		p.says("", "")
		lines, answers := strings.Split(src, "\n"), strings.SplitAfter(want, "\n")
		got = ""
		for _, l := range lines {
			_, _ = io.WriteString(p.in, l+"\r")
			p.expect("\x1b[?2004l\r")
			got += tidy(p.expect("\x1b[?2004h\x1b]0;"))
			p.expect("\a")
			time.Sleep(5 * time.Millisecond)
		}
		check("terminal "+how, got, strings.Join(answers, ""))
	}
}

// with runs a login's one command on a terminal, as ssh -t does.
func (h *host) with(cmd string) *person {
	p := &person{t: h.t.(*testing.T), done: make(chan int, 1)}
	r, w := io.Pipe()
	p.in = w
	o := h.options("root", &p.out, io.Discard)
	o.TTY, o.Cols, o.Rows, o.Stdin = true, 80, 24, r
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	p.t.Cleanup(func() { cancel(); _ = w.Close() })
	go func() { p.done <- shell.New(o).Run(ctx, cmd) }()
	return p
}

func TestOneCommandOnATerminal(t *testing.T) {
	h := newHost(t)
	p := h.with("read -p 'name: ' x; echo \"[$x]\"; cat; echo $?")
	p.expect("name: ")
	_, _ = io.WriteString(p.in, "eve\r")
	p.expect("eve\r\n[eve]\r\n")
	_, _ = io.WriteString(p.in, "a\r")
	p.expect("a\r\na\r\n")
	_, _ = io.WriteString(p.in, "\x04")
	p.expect("0\r\n")
	p.leaves(0)

	p = h.with("sleep 60; echo no")
	time.Sleep(50 * time.Millisecond)
	_, _ = io.WriteString(p.in, "\x03")
	p.expect("^C")
	p.leaves(130)

	// The keys that make signals are only keys to a program that asked for all of them.
	p = h.with("raw-keys")
	p.expect("ready")
	_, _ = io.WriteString(p.in, "a\x03\x1a\x04\x1cq")
	p.expect(`"a\x03\x1a\x04\x1cq"`)
	p.leaves(0)

	// The terminal is there though standard input is something else.
	p = h.with("echo piped | { read a; read b < /dev/tty; echo \"$a $b\" > /dev/tty; }")
	time.Sleep(20 * time.Millisecond)
	_, _ = io.WriteString(p.in, "typed\r")
	p.expect("typed\r\npiped typed\r\n")
	p.leaves(0)
	h.want("echo x > /dev/tty", "bash: line 1: /dev/tty: No such device or address\n", 1)
}

func TestKillingTheShellEndsTheLogin(t *testing.T) {
	h := newHost(t)
	for _, c := range []struct {
		cmd    string
		status int
	}{{"kill -9 $$", 137}, {"kill -9 $PPID", 255}, {"exec sh -c 'exit 5'", 5}} {
		p := h.sit("root")
		p.says("", "")
		_, _ = io.WriteString(p.in, c.cmd+"\r")
		p.expect("\x1b[?2004l\r")
		select {
		case st := <-p.done:
			if st != c.status && c.status != 255 {
				t.Errorf("%s: status %d, want %d", c.cmd, st, c.status)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: still there", c.cmd)
		}
		if s := p.out.String()[p.seen:]; s != "" {
			t.Errorf("%s: %q was printed after it", c.cmd, s)
		}
	}
	if got, st := h.run("echo a; kill -9 $$; echo b"); got != "a\n" || st != 137 {
		t.Errorf("exec: %q %d", got, st)
	}
}

func TestWhatWasKilledStaysDead(t *testing.T) {
	h := newHost(t)
	find := func(name string) int {
		for _, p := range shell.New(h.options("root", io.Discard, io.Discard)).Sys().Procs.List() {
			if strings.Contains(p.Args, name) {
				return p.PID
			}
		}
		return 0
	}
	pid := find("cron")
	if pid == 0 {
		t.Skip("this machine has no cron")
	}
	h.want(fmt.Sprintf("kill -0 %d && kill %[1]d; kill -0 %[1]d; echo $?; cd /proc; [ -d %[1]d ]; echo $? %[1]d*", pid),
		fmt.Sprintf("bash: line 1: kill: (%d) - No such process\n1\n1 %[1]d*\n", pid), 0)
	if find("cron") != 0 {
		t.Error("it is back at the next login")
	}
	if h.src = "198.51.100.99:5"; find("cron") != pid {
		t.Error("somebody else's machine lost it too")
	}
	h.want("i=0; while [ $i -lt 300 ]; do (:); i=$((i+1)); done; sh -c 'echo $$' | { read n; [ $n -le 4194304 ] && echo ok; }", "ok\n", 0)
}

func TestAPersonasOwnCommands(t *testing.T) {
	h := newHost(t)
	var out buffer
	o := h.options("root", &out, &out)
	o.Commands = map[string]shell.Command{
		"uname": func(_ context.Context, p *shell.Proc) int {
			_, _ = fmt.Fprintln(p.Stdout, "Persona", strings.Join(p.Args, " "))
			return 0
		},
		"enable": func(_ context.Context, p *shell.Proc) int { _, _ = fmt.Fprintln(p.Stdout, "enabled"); return 0 },
	}
	s := shell.New(o)
	s.Run(t.Context(), `uname -a; x=$(uname -r); echo "$x"; printf '#!/bin/sh\nuname -s\nenable\n' > /tmp/s; chmod +x /tmp/s; /tmp/s; sh /tmp/s | cat
/bin/uname -m; nohup uname -n; enable; env uname -v; type uname | cat; sh -c 'uname -o; echo $(uname -p)'; echo uname -i | bash`)
	want := "Persona -a\nPersona -r\nPersona -s\nenabled\nPersona -s\nenabled\nPersona -m\nPersona -n\nenabled\nPersona -v\nuname is a shell builtin\nPersona -o\nPersona -p\nPersona -i\n"
	if got := out.String(); got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

func TestWritesAreTold(t *testing.T) {
	var mu sync.Mutex
	var told []string
	shell.OnWrite = func(s *shell.Sys, p string) {
		b, _ := s.FS.ReadFile(p)
		mu.Lock()
		defer mu.Unlock()
		told = append(told, p+" "+s.User.Name+" "+string(b))
	}
	defer func() { shell.OnWrite = nil }()
	h := newHost(t)
	h.want("mkdir -p /root/.ssh; echo key > /root/.ssh/authorized_keys; { echo a; echo b; } > /tmp/f; echo c | write-file /tmp/g; echo d 1<> /tmp/h; echo > /dev/null; cat < /tmp/f > /dev/null",
		"", 0)
	mu.Lock()
	defer mu.Unlock()
	told = slices.DeleteFunc(told, func(s string) bool { return strings.Contains(s, "history") })
	if want := []string{"/root/.ssh/authorized_keys root key\n", "/tmp/f root a\nb\n", "/tmp/g root c\n", "/tmp/h root d\n"}; !slices.Equal(told, want) {
		t.Errorf("told %q", told)
	}
}

func TestProcesses(t *testing.T) {
	h := newHost(t)
	for _, c := range [][2]string{
		{"cat /proc/self/cmdline | wc", "0\n"},
		{"read -r l < /proc/self/comm; echo $l; read -r l < /proc/$$/comm; echo $l", "bash\nbash\n"},
		{"cat /proc/self/comm", "cat\n"},
		{"A=7 cat /proc/self/environ | while read -rd '' l; do case $l in A=*) echo $l;; HOME=*) echo home;; esac; done", "A=7\nhome\n"},
		{"cd /etc; [ /proc/self/cwd -ef /etc ] && echo there; [ /proc/$$/cwd -ef /etc ] && echo there", "there\nthere\n"},
		{"sleep 9 & sleep 0.1; read -r l < /proc/$!/comm; echo $l; kill $!; wait $! 2>/dev/null; [ -d /proc/$! ]; echo $?", "sleep\n1\n"},
		{"while read -r k v; do case $k in PPid:) [ $v = $$ ] && echo child;; esac; done < <(cat /proc/self/status)", "child\n"},
		{"echo a > >(cat /dev/fd/0); echo b | write-file /dev/stdout; echo c | write-file /dev/fd/63 63> /tmp/x; cat /tmp/x", "a\nb\nc\n"},
	} {
		h.want(c[0], c[1], 0)
	}
}
