package core

import (
	"strings"
	"testing"
	"time"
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
	s := b.sys()
	runCron(s, "root", `echo "$PWD $HOME $X $USER"; cat%in\%put%two`, []string{"X=1"})
	runCron(s, "root", `(cat; id -un) > /tmp/ran%one%two \% three`, nil)
	runCron(s, "nosuch", "touch /tmp/never", nil)
	runCron(s, "nobody", "touch /tmp/nobodys", nil)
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
