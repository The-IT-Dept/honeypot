package sys_test

import (
	"bytes"
	"io"
	"net/netip"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
)

// Who only ran a command has no process table a while later, and finds the same processes and later numbers. Who left
// something running, or ended what was, keeps his.
func TestATableThatNobodyNeedsGoes(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	run := func(who, line string) string {
		s := svc.NewSession(d.Bus, "ssh", netip.MustParseAddrPort(who+":40000"), 22)
		defer s.End()
		var out bytes.Buffer
		shell.New(shell.Options{Deps: d, Sess: s, User: "root", Stdin: strings.NewReader(""), Stdout: &out, Stderr: io.Discard}).Run(t.Context(), line)
		return strings.TrimSpace(out.String())
	}
	const machines = `ps -eo pid,args | awk '$1 < 100000' | grep -v 'ps -eo\|awk\|grep\|bash\|sshd: root'`
	const idle, killer, busy = "198.51.100.7", "198.51.100.9", "198.51.100.11"
	all, first := run(idle, machines), run(idle, "echo $$")
	if len(all) < 1000 {
		t.Fatalf("the machine runs only this:\n%s", all)
	}
	run(killer, "systemctl stop cron") // which systemd would start again after a kill
	run(busy, "nohup sleep 300 >/dev/null 2>&1 &")
	there := func(who string) bool { return shell.ProcsOf(d.Homes, who) != nil }
	if !there(idle) || !there(killer) || !there(busy) {
		t.Fatal("there are no tables")
	}
	shell.Rest(0)
	runtime.GC()
	if there(idle) || !there(killer) || !there(busy) {
		t.Errorf("is there a table: %v for who did nothing, %v for who ended a process, %v for whose runs", there(idle), there(killer), there(busy))
	}
	if again := run(idle, machines); again != all {
		t.Errorf("the machine has other processes afterwards:\n%s\n---\n%s", all, again)
	}
	a, _ := strconv.Atoi(first)
	if b, _ := strconv.Atoi(run(idle, "echo $$")); a == 0 || b <= a {
		t.Errorf("process %d comes after %d", b, a)
	}
	if s := run(busy, "pgrep -x sleep"); s == "" {
		t.Error("what was running is not any more")
	}
	if s := run(killer, "pgrep -x cron"); s != "" {
		t.Errorf("what was ended runs again as %s", s)
	}
}
