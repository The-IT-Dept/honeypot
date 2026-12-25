package sys

import (
	"strings"
	"testing"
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
	b.has("systemctl stop docker; systemctl status docker", "(code=exited, status=0/SUCCESS)")
}

func TestTookText(t *testing.T) {
	for ms, want := range map[int64]string{0: "1ms", 999: "999ms", 5000: "5s", 641155: "10min 41.155s", 3600000: "1h", 90061007: "1d 1h 1min 1.007s", 2629800000: "1month"} {
		if got := tookText(ms); got != want {
			t.Errorf("%d: %q, not %q", ms, got, want)
		}
	}
}
