package sys

import (
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
)

// Intruders kill cron to be rid of their rivals' jobs, and look whether it is there again for their own.
func TestAKilledServiceComesBackIfUbuntuHasItSo(t *testing.T) {
	b := newSeat(t)
	old := b.run("pidof cron")
	b.run("pkill -9 cron")
	b.comes("systemctl is-active cron", "active\n")
	if now := b.run("pidof cron"); now == old || strings.TrimSpace(now) == "" {
		t.Errorf("cron was %q and is %q", old, now)
	}
	b.has("journalctl -u cron -n 5 | cat", "cron.service: Main process exited, code=killed, status=9/KILL\n", "cron.service: Failed with result 'signal'.\n", "Scheduled restart job, restart counter is at 1.\n", "Started cron.service - ")
	for range 5 {
		b.comes("pkill -9 cron && echo gone", "gone")
	}
	b.comes("journalctl -u cron | cat", "cron.service: Start request repeated too quickly.")
	b.has("systemctl is-active cron; systemctl --failed", "failed\n", "● cron.service loaded failed failed ")

	b.run("pkill -9 irqbalance") // is not restarted there
	b.has("systemctl status irqbalance", "× irqbalance.service", "Active: failed (Result: signal)", "(code=killed, signal=KILL)")
	b.has("systemctl is-system-running", "degraded\n")
	b.has("systemctl restart irqbalance cron; systemctl is-active irqbalance cron; systemctl is-system-running", "active\nactive\nrunning\n")
	b.has("tail -n 20 /var/log/syslog", "systemd[1]: Started irqbalance.service - ")
	b.has("systemctl stop cron; systemctl status cron", "○ cron.service", "Duration: ", "(code=killed, signal=TERM)", "Stopped cron.service - ")
	b.has("systemctl stop nosuch 2>&1; echo $?; systemctl kill nosuch 2>&1; echo $?", "Failed to stop nosuch.service: Unit nosuch.service not loaded.\n5\nFailed to kill unit nosuch.service: Unit nosuch.service not loaded.\n1\n")
	b.has("systemctl stop docker; systemctl status docker", "(code=exited, status=0/SUCCESS)")
}

func TestTookText(t *testing.T) {
	for ms, want := range map[int64]string{0: "1ms", 999: "999ms", 5000: "5s", 641155: "10min 41.155s", 3600000: "1h", 90061007: "1d 1h 1min 1.007s", 2629800000: "1month"} {
		if got := tookText(ms); got != want {
			t.Errorf("%d: %q, not %q", ms, got, want)
		}
	}
}

// What a client of MySQL does to it looks to systemd as if it had ended by itself, or failed with RESTART.
func TestBounce(t *testing.T) {
	t.Cleanup(world.Expose(world.Ports{TCP: map[uint16]string{3306: "mysql"}}))
	for _, x := range []struct {
		code int
		want string
	}{
		{0, "mysql.service: Deactivated successfully.\n"},
		{16, "mysql.service: Main process exited, code=exited, status=16/n/a\n"},
	} {
		b := newSeat(t)
		old := strings.TrimSpace(b.run("pidof mysqld"))
		up := make(chan int, 1)
		bounce(b.d, svc.NewSession(b.d.Bus, "mysql", netip.MustParseAddrPort("198.51.100.7:40001"), 3306), "mysql", x.code, 200*time.Millisecond, func(pid int) { up <- pid })
		b.has("systemctl is-active mysql; pidof mysqld || echo none", "activating\nnone\n")
		if pid := strconv.Itoa(<-up); pid == old || pid == "0" {
			t.Errorf("it was %s and is %s", old, pid)
		}
		b.comes("systemctl is-active mysql", "active\n")
		if l := b.run("journalctl -u mysql | cat"); !strings.Contains(l, x.want) || strings.Contains(l, "Stopping") || !strings.Contains(l, "Starting mysql.service - ") {
			t.Errorf("%d: %s", x.code, l)
		}
		if l := b.run("systemctl status mysql"); !strings.Contains(l, "    Drop-In: /etc/systemd/system/mysql.service.d\n             └─") || !strings.Contains(l, ", restart.conf\n     Active: active") || strings.Contains(l, x.want) || !strings.Contains(l, "Scheduled restart job, restart counter is at 1.") {
			t.Errorf("%d: %s", x.code, l)
		}
		b.has("systemctl cat mysql", "\n\n# /etc/systemd/system/mysql.service.d/restart.conf\n[Service]\nRestart=always\n")
	}
}

func TestStartLimit(t *testing.T) {
	var s unitState
	for i := range int64(20) { // MySQL that is told to end whenever it is up again
		if !s.may(1000 + 4*i) {
			t.Fatalf("start %d was refused", i)
		}
	}
	for i := range int64(6) {
		if got := s.may(2000 + i); got != (i < 5) {
			t.Errorf("start %d in a row: %v", i, got)
		}
	}
}
