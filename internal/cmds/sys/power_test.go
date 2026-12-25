package sys

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	_ "github.com/the-it-dept/honeypot/internal/cmds/core"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

// What is on the disk and starts by itself survives a restart, and nothing else does.
func TestRestart(t *testing.T) {
	b := newSeat(t)
	src := netip.MustParseAddr("198.51.100.7")
	was := b.run("uptime -s; cat /proc/sys/kernel/random/boot_id")
	b.run("date > /tmp/before; date > /dev/shm/x; printf '#!/bin/sh\\nsleep 600\\n' > /root/kept.sh; cp /root/kept.sh /root/lost.sh; chmod +x /root/*.sh; mount -t tmpfs none /mnt; (sleep 900 &)")
	b.run("printf '[Unit]\\nDescription=x\\n[Service]\\nExecStart=/root/kept.sh --pool\\n[Install]\\nWantedBy=multi-user.target\\n' > /etc/systemd/system/kept.service; systemctl enable --now kept")
	b.run("printf '[Service]\\nExecStart=/root/lost.sh\\n' > /etc/systemd/system/lost.service; systemctl start lost")
	b.run("(crontab -l; echo '@reboot echo ran > /root/ran') | crontab -; docker run -d --name keep --restart always redis; docker run -d --name drop redis; docker stop dcgm-exporter")
	if b.d.Away(src) {
		t.Fatal("away before it was told to be")
	}
	b.run("reboot")
	if !b.d.Away(src) || b.d.Away(netip.MustParseAddr("198.51.100.8")) {
		t.Fatal("the machine is there for the one who restarted it, or away for another")
	}
	now := time.Now()
	box.Restart(b.d, src, now.Add(-100*time.Second), now.Add(-80*time.Second), "mounts") // the time has passed

	b.has("uptime", "up 1 min")
	if s := b.run("uptime -s; cat /proc/sys/kernel/random/boot_id"); strings.Split(s, "\n")[0] == strings.Split(was, "\n")[0] || strings.Split(s, "\n")[1] == strings.Split(was, "\n")[1] {
		t.Errorf("the same boot: %s", s)
	}
	up := first(t, `(?m)^(\d+)`, b.run("cat /proc/uptime"))
	if len(up) > 2 || up < "80" {
		t.Errorf("/proc/uptime %s", up)
	}
	b.has("ls /tmp /dev/shm /root; mount", "kept.sh\n")
	if s := b.run("ls /tmp /dev/shm; mount; ps aux; systemctl is-active lost"); strings.Contains(s, "before") || strings.Contains(s, " /mnt ") || strings.Contains(s, "sleep 900") || strings.Contains(s, "/root/lost.sh") || !strings.Contains(s, "inactive") {
		t.Errorf("not everything ended:\n%s", s)
	}
	b.has("ps aux; systemctl is-active kept", "/root/kept.sh --pool", "\nactive")
	b.has("last reboot", "still running", " - ", "(")
	b.has("journalctl --list-boots", " -1 ", "  0 ")
	b.has("who -b", now.Add(-80*time.Second).UTC().Format("2006-01-02 15:04"))
	b.has("systemctl status ssh | grep Active", "min")
	b.has("journalctl -n 400 | cat", "Reached target reboot.target", "Running @reboot jobs")
	b.has("docker ps", "keep", "vllm")
	if s := b.run("docker ps"); strings.Contains(s, "drop") || strings.Contains(s, "dcgm") || strings.Contains(s, "months") && !strings.Contains(s, "minute") && !strings.Contains(s, "seconds") {
		t.Errorf("containers do not follow their policy:\n%s", s)
	}
	b.has("docker ps -a", "drop", "Exited")
	for range 50 {
		if s := b.run("cat /root/ran"); s == "ran\n" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	b.wants("cat /root/ran; rm -f /root/ran", "ran\n")
	b.wants("cat /root/ran 2>/dev/null; systemctl is-active kept", "active\n")
	for _, k := range []event.Kind{Power, Service} {
		if s := fmt.Sprint(b.events(k)); !strings.Contains(s, "/root/kept.sh --pool") {
			t.Errorf("%s: %s", k, s)
		}
	}
}

func TestShutdownLater(t *testing.T) {
	b := newSeat(t)
	src := netip.MustParseAddr("198.51.100.7")
	b.has("shutdown -r +1; shutdown -c", "Reboot scheduled for ")
	planned.Lock()
	n := len(planned.m)
	planned.Unlock()
	if n != 0 || b.d.Away(src) {
		t.Errorf("%d plans are left", n)
	}
	b.has("shutdown -h 99:99", "Failed to parse time specification: 99:99")
}

// Whoever tries each program with --version still has a machine afterwards. The words are those of systemd 255.
func TestPowerReadsItsOptions(t *testing.T) {
	b := newSeat(t)
	for _, c := range [][2]string{
		{"halt --version", "halt: unrecognized option '--version'\n1\n"}, {"reboot -Z", "reboot: invalid option -- 'Z'\n1\n"}, {"poweroff a b", "Too many arguments.\n1\n"},
		{"shutdown --version", "shutdown: unrecognized option '--version'\n1\n"}, {"init --version", "init: unrecognized option '--version'\n1\n"}, {"init 0 --nosuch", "init: unrecognized option '--nosuch'\n1\n"},
		{"telinit x", "Unknown command 'x'.\n1\n"}, {"init 1 2", "Too many arguments.\n1\n"}, {"telinit", "telinit: required argument missing.\n1\n"}, {"runlevel", "N 5\n0\n"}, {"halt -w", "0\n"}, {"shutdown -k now", "0\n"},
	} {
		if got := b.run("(" + c[0] + "; echo $?) 2>&1"); got != c[1] {
			t.Errorf("%s: %q, want %q", c[0], got, c[1])
		}
	}
	b.has("for i in halt reboot poweroff shutdown init telinit runlevel; do $i --help; done", "usage: halt ", "usage: runlevel ")
	if l := b.events(Power); len(l) != 0 {
		t.Errorf("the machine went down: %+v", l)
	}
}
