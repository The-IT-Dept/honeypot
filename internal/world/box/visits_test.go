package box

import (
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/testkit/raced"
	"github.com/the-it-dept/honeypot/internal/world"
)

func TestVisits(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	m, now := d.Machine, testkit.Now
	o, other := d.Homes.For("198.51.100.7"), d.Homes.For("198.51.100.8")
	in := func(user string, at time.Time) Visit {
		return Arrive(m, o, Visit{User: user, From: "198.51.100.7", Port: 40000, Method: "password", In: at})
	}
	a, b, c := in("root", now), in("ops", now), in("root", now)
	if a.ID >= b.ID || b.ID >= c.ID {
		t.Errorf("sessions %d %d %d", a.ID, b.ID, c.ID)
	}
	if x, y, z := Sit(m, o, a.ID), Sit(m, o, b.ID), Sit(m, o, a.ID); x != "pts/0" || y != "pts/1" || z != "pts/2" {
		t.Errorf("terminals %s %s %s", x, y, z)
	}
	Depart(o, a.ID, now.Add(time.Minute))
	if x := Sit(m, o, c.ID); x != "pts/0" {
		t.Errorf("the first terminal is free, and the next has %s", x)
	}
	var said strings.Builder
	for _, l := range Journal(m, o, now.Add(-time.Hour), now.Add(2*time.Minute)) {
		if l.Unit == "ssh" {
			said.WriteString(l.Text + "\n")
		}
	}
	if s := said.String(); strings.Count(s, "Accepted password for root from 198.51.100.7 port 40000 ssh2\n") != 2 || strings.Count(s, "session closed for user root\n") != 1 {
		t.Errorf("%s", s)
	}
	for _, l := range Journal(m, other, now.Add(-time.Hour), now.Add(time.Hour)) {
		if strings.Contains(l.Text, "198.51.100.7") {
			t.Errorf("another source reads %q", l.Text)
		}
	}
	// The times in the history only ever go back, and nobody else is in it who came after a "Last login" said otherwise.
	h := History(m, o, now.Add(time.Hour))
	for i := 1; i < len(h); i++ {
		if h[i].In.After(h[i-1].In) {
			t.Fatalf("%v follows %v", h[i], h[i-1])
		}
	}
	for i := range 3 * maxVisits {
		in("root", now.Add(time.Duration(i)*time.Second))
	}
	if n := len(Visits(o)); n > maxVisits {
		t.Errorf("%d visits are kept", n)
	}
	Authlog(d, o, now.Add(time.Hour), true)
	f := o.As(0, 0)
	was, _ := f.ReadFile(AuthLog)
	if !WroteAuthlog(o, was) || WroteAuthlog(o, []byte("x")) {
		t.Error("it does not know its own")
	}
	if err := f.WriteFile(AuthLog, nil, 0o640); err != nil {
		t.Fatal(err)
	}
	in("late", now.Add(61*time.Minute))
	Authlog(d, o, now.Add(62*time.Minute), false)
	if b, _ := f.ReadFile(AuthLog); !strings.Contains(string(b), "Accepted password for late ") || strings.Contains(string(b), "for root from") {
		t.Errorf("after it was emptied: %s", b)
	}
	_ = f.Remove(AuthLog)
	Authlog(d, o, now.Add(70*time.Minute), true)
	if _, err := f.Stat(AuthLog); err == nil {
		t.Error("a log that was removed came back")
	}
	if len(world.Slips(m, now.Add(400*24*time.Hour))) == 0 {
		t.Error("nobody ever mistypes")
	}
}

// Each command asks for the log to be brought up to date. When that made the whole day's log, for all visitors one after
// another, three hundred who came at once kept the next one waiting for twenty seconds.
func TestNobodyWaitsForTheLogsOfOthers(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	now := testkit.Now.UTC().Truncate(24 * time.Hour).Add(23 * time.Hour)
	start := time.Now()
	for i := range 300 {
		Authlog(d, d.Homes.For(strconv.Itoa(i)), now, false)
	}
	if took := time.Since(start); took > raced.Limit(200*time.Millisecond) {
		t.Error(took)
	}
}

// A flood of logins had each of them go through all processes once for every login before it.
func TestSettle(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	o, now := d.Homes.For("a"), testkit.Now
	var all []shell.Process
	for i := range 20_000 {
		all = append(all, shell.Process{PID: 100 + i, Args: "x", Start: now})
	}
	all[5].Args, all[9].Args = "sshd: root@notty", "sshd: root@notty"
	procs := shell.NewProcs(all)
	for range maxVisits {
		Arrive(d.Machine, o, Visit{User: "root", In: now})
	}
	start := time.Now()
	Settle(o, procs)
	if took := time.Since(start); took > raced.Limit(100*time.Millisecond) {
		t.Error(took)
	}
	if l := Visits(o); l[0].PID != 105 || l[1].PID != 109 || !l[1].Seen || l[2].Seen {
		t.Errorf("%+v", l[:3]) // each has a process of its own
	}
}

// A source that caused a line has a syslog of its own, which goes on with the machine's lines.
func TestNote(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	now := d.Machine.First.Add(30 * time.Hour).Truncate(24 * time.Hour).Add(5 * time.Hour)
	o, f := d.Homes.For("a"), d.Homes.For("a").As(0, 0)
	lines := func() []string {
		b, _ := f.ReadFile(Syslog)
		return strings.Split(strings.TrimSpace(string(b)), "\n")
	}
	Note(d, o, world.LogLine{At: now, Unit: "user", Prog: "me", PID: 7, Text: "one\ttwo"}, world.LogLine{At: now, Unit: "cron", Prog: "CRON", PID: 8, Text: "pam_unix(cron:session): x"})
	l := lines()
	if n := len(l); n < 50 || !strings.HasSuffix(l[n-1], " me[7]: one#011two") {
		t.Fatalf("%d lines, the last %q", n, l[n-1])
	}
	Authlog(d, o, now.Add(time.Hour), true)
	if m := lines(); len(m) < len(l)+10 || !slices.Equal(m[:len(l)], l) {
		t.Errorf("an hour later it has %d lines after %d", len(m), len(l))
	}
	if b, _ := f.ReadFile(AuthLog); strings.Count(string(b), " CRON[8]: pam_unix(cron:session): x\n") != 1 {
		t.Error("auth.log does not have its line once")
	}
	for range 3 * maxNoted {
		Note(d, o, world.LogLine{At: now, Text: strings.Repeat("x", 3*maxNote)})
	}
	Note(d, o, world.LogLine{At: now, Text: "last"})
	if x := noted(o, now, now); len(x) < 20 || len(x) > maxNoted || len(x[0].Text) != maxNote || x[len(x)-1].Text != "last" {
		t.Errorf("%d lines are kept", len(x))
	}
	if x := noted(d.Homes.For("b"), now, now); len(x) != 0 {
		t.Errorf("another source has %v", x)
	}
	if err := f.WriteFile(Syslog, make([]byte, maxLogged+1), 0o640); err != nil {
		t.Fatal(err)
	}
	Note(d, o, world.LogLine{At: now.Add(2 * time.Hour), Text: "more"})
	if i, err := f.Stat(Syslog); err != nil || len(i.Data) != maxLogged+1 {
		t.Errorf("it grew to %d (%v)", len(i.Data), err)
	}
}

// Who only runs a command is in before he is out.
func TestInBeforeOut(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	o, now := d.Homes.For("a"), testkit.Now
	v := Arrive(d.Machine, o, Visit{User: "root", From: "198.51.100.7", Port: 40000, Method: "password", In: now})
	Depart(o, v.ID, now.Add(time.Millisecond))
	var said []string
	for _, l := range Journal(d.Machine, o, now.Add(-time.Minute), now.Add(time.Minute)) {
		if strings.Contains(l.Text, "ession "+strconv.Itoa(v.ID)) {
			said = append(said, l.Text[:3])
		}
	}
	if len(said) < 2 || said[0] != "New" || said[len(said)-1] != "Rem" {
		t.Errorf("%q", said)
	}
}
