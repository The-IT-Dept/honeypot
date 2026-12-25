package core

import (
	"context"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/testkit/raced"
)

func TestDue(t *testing.T) {
	at := time.Date(2026, 1, 4, 3, 10, 0, 0, time.UTC) // a Sunday
	for _, c := range []struct {
		when string
		want bool
	}{
		{"* * * * *", true}, {"*/5 * * * *", true}, {"*/7 * * * *", false}, {"10 3 * * *", true}, {"10 4 * * *", false}, {"5-15/5 * * * *", true}, {"* * * jan sun", true},
		{"* * * * 7", true}, {"* * 5 * 0", true}, {"* * 5 * 1", false}, {"* * 5 * *", false}, {"@hourly", false}, {"@reboot", false}, {"0,10 * * * *", true},
	} {
		if got := due(strings.Fields(c.when+" x"), at); got != c.want {
			t.Errorf("%s at %s: %v", c.when, at, got)
		}
	}
	if d := cronDelay([]string{"*/5", "*", "*", "*", "*"}, at.Add(30*time.Second)); d != 4*time.Minute+31*time.Second {
		t.Errorf("the next fifth minute is %s away", d)
	}
}

// What a cron table asks for is run once, as cron would run it.
func TestCronRuns(t *testing.T) {
	b := newBox(t)
	defer b.stop()
	runCron := func(user, command string, env []string) {
		over, _, _ := (&shell.Proc{Sys: b.sys(), Name: "cron", Dir: "/"}).Apart(0, func(ctx context.Context, p *shell.Proc) { runCron(ctx, p, user, command, env) })
		<-over
	}
	runCron("root", `echo "$PWD $HOME $X $USER"; cat%in\%put%two`, []string{"X=1"})
	runCron("root", `(cat; id -un) > /tmp/ran%one%two \% three`, nil)
	runCron("nosuch", "touch /tmp/never", nil)
	runCron("nobody", "touch /tmp/nobodys", nil)
	b.want(`cat /tmp/ran; ls /tmp/never /tmp/nobodys; stat -c %U /tmp/nobodys`, "one\ntwo % threeroot\nls: cannot access '/tmp/never': No such file or directory\n/tmp/nobodys\nnobody\n")
	n := 0
	for _, e := range b.events(ScriptRun) {
		if e.Data["interpreter"] == "cron" {
			n++
		}
	}
	if n != 3 {
		t.Errorf("%d jobs recorded", n)
	}
}

func TestAtJobs(t *testing.T) {
	b := newBox(t)
	today := time.Now().UTC().Format("Mon Jan _2 15:04")
	if out, _ := b.as("root", "cd /tmp; X=7 at now <<< 'echo $X $PWD > ran; sleep 0.1; echo x > later &'"); !strings.HasPrefix(out, "warning: commands will be executed using /bin/sh\njob 1 at "+today) {
		t.Errorf("%q, and it is %s", out, today)
	}
	b.comes("/tmp/ran", "7 /tmp\n")
	b.comes("/tmp/later", "x\n")
	b.want("atq; echo x | at 10:00 yesterday", "at: refusing to create job destined in the past\n")
	out, _ := b.as("root", "echo x | at now + 3 days; atq; at -c 2 | tail -5; atrm 2; atq")
	when := time.Now().UTC().AddDate(0, 0, 3).Format("Mon Jan _2 ")
	if !strings.Contains(out, "job 2 at "+when) || !strings.Contains(out, "\n2\t"+when) || !strings.HasSuffix(out, " a root\ncd /root || {\n\t echo 'Execution directory inaccessible' >&2\n\t exit 1\n}\nx\n") {
		t.Errorf("%q", out)
	}
	if n := len(b.events(ScriptRun)); n < 1 {
		t.Error("no job was recorded")
	}
}

// A job that queues itself twice came to thousands within minutes, and never ended.
func TestAtJobsThatQueueThemselves(t *testing.T) {
	b := newBox(t)
	b.as("root", "cd /tmp; echo 'echo x >> ran; at now -f /tmp/j; at now -f /tmp/j; echo x > done' > j; at now -f j")
	b.comes("/tmp/done", "x\n")
	time.Sleep(200 * time.Millisecond)
	b.want("cat /tmp/ran; atq | wc -l", "x\n2\n")
	out, _ := b.as("root", "for i in {1001..1198}; do : > /var/spool/cron/atjobs/a0${i}02000000; done; at now -f /tmp/j 2>&1; atq | wc -l")
	if !strings.Contains(out, "Cannot create atjob file /var/spool/cron/atjobs/a") || !strings.HasSuffix(out, "\n200\n") {
		t.Errorf("%q", out)
	}
}

// comes waits for a file with some content.
func (b *box) comes(file, want string) {
	b.t.Helper()
	got := ""
	for end := time.Now().Add(raced.Limit(5 * time.Second)); got != want && time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		c, _ := b.d.Homes.For("198.51.100.7").As(0, 0).ReadFile(file)
		got = string(c)
	}
	if got != want {
		b.t.Errorf("%s has %q, not %q", file, got, want)
	}
}

func TestInitScriptsRunAtBoot(t *testing.T) {
	b := newBox(t)
	b.want(`mkdir -p /etc/init.d /etc/rc5.d; printf '#!/bin/sh\necho "$0 $1" > /tmp/booted\n' > /etc/init.d/xor; chmod +x /etc/init.d/xor; ln -s ../init.d/xor /etc/rc5.d/S90xor`, "")
	atBoot(b.sys(), true)
	b.comes("/tmp/booted", "/etc/init.d/xor start\n")
}

func TestCrontabIsOfItsGroup(t *testing.T) {
	newBox(t).want("stat -c '%A %U %G' /usr/bin/crontab /var/spool/cron/crontabs", "-rwxr-sr-x root crontab\ndrwx-wx--T root crontab\n")
}

func TestLinksThatStartThingsAreRecorded(t *testing.T) {
	b := newBox(t)
	b.want("ln -s /opt/x /etc/rc3.d/S99x; mkdir -p /etc/systemd/system/multi-user.target.wants; ln -s /opt/x.service /etc/systemd/system/multi-user.target.wants/; ln -s /opt/x /opt/y", "")
	var got []string
	for _, e := range b.events(PersistFile) {
		got = append(got, fmt.Sprint(e.File, " ", e.Data["link"]))
	}
	if want := "[/etc/rc3.d/S99x /opt/x /etc/systemd/system/multi-user.target.wants/x.service /opt/x.service]"; fmt.Sprint(got) != want {
		t.Errorf("%v", got)
	}
}

// Whoever left a job looks in the log for it, and its parent is cron.
func TestCronIsLogged(t *testing.T) {
	b := newBox(t)
	s := b.sys()
	x := shell.Proc{Sys: s, Name: "cron", Dir: "/", Stdin: strings.NewReader(""), Stdout: io.Discard, Stderr: io.Discard}
	u, _ := x.LookupUser("root")
	runCron(context.Background(), x.As(u), "root", "tr '\\0' ' ' < /proc/$PPID/cmdline > /tmp/ps", nil)
	b.want(`cat /tmp/ps; echo; grep -c 'CMD (tr' /var/log/syslog;  echo 'x y' | crontab - 2>/dev/null; echo '* * * * * true' | crontab -; crontab -l > /dev/null; crontab -r; grep -o ' crontab.*' /var/log/syslog | sed 's/[0-9]*]/]/'; logger -t me hello; tail -n1 /var/log/syslog | cut -d' ' -f3-`,
		"/usr/sbin/CRON -f -P \n1\n crontab[]: (root) REPLACE (root)\n crontab[]: (root) LIST (root)\n crontab[]: (root) DELETE (root)\nme: hello\n")
}
