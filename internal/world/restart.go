package world

import (
	"fmt"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
)

// RestartTook is how long before the kernel of a restarted machine begins its last one stopped.
const RestartTook = 20 * time.Second

// restarts has the files that tell when the machine was started tell it right for a visitor who had it restarted.
func (b *builder) restarts() {
	m := b.m
	again := func(p string, f func(m *identity.Machine, now time.Time) []byte) {
		b.t.Again(p, func(boot, now time.Time) []byte { return f(m.StartedAgain(boot), now) })
	}
	again("/proc/stat", procStat)
	again("/proc/uptime", procUptime)
	again("/proc/self/net/dev", procNetDev)
	again("/proc/sys/kernel/random/boot_id", func(m *identity.Machine, _ time.Time) []byte {
		return []byte(Sysctls(m)["kernel.random.boot_id"] + "\n")
	})
	again("/var/log/wtmp", wtmp)
	again("/run/utmp", func(m *identity.Machine, _ time.Time) []byte { return b.utmpNow(m) })
	again("/var/log/dmesg", func(m *identity.Machine, _ time.Time) []byte { return dmesgLog(m) })
	again("/var/log/kern.log", func(n *identity.Machine, _ time.Time) []byte { return append(kernLog(m), kernLog(n)...) })
	again("/var/log/syslog", func(m *identity.Machine, now time.Time) []byte { return logText(m, midnight(now), now, false) })
	again("/var/log/auth.log", func(m *identity.Machine, now time.Time) []byte { return logText(m, midnight(now), now, true) })
}

// logText is what rsyslog wrote from from to to.
func logText(m *identity.Machine, from, to time.Time, auth bool) []byte {
	var o strings.Builder
	for _, l := range Journal(m, from, to) {
		if Auth(l) == auth {
			o.WriteString(l.Syslog(m.Hostname))
		}
	}
	return []byte(o.String())
}

func kernLog(m *identity.Machine) []byte {
	var o strings.Builder
	for _, l := range Dmesg(m) {
		o.WriteString(l.logged(m).Syslog(m.Hostname))
	}
	return []byte(o.String())
}

func (l KernelLine) logged(m *identity.Machine) LogLine {
	return LogLine{At: m.Boot.Add(time.Duration(l.At * float64(time.Second))), Unit: "kernel", Prog: "kernel", Text: fmt.Sprintf("[%12.6f] %s", l.At, l.Text)}
}

func dmesgLog(m *identity.Machine) []byte {
	var o strings.Builder
	for _, l := range Dmesg(m) {
		fmt.Fprintf(&o, "[%12.6f] kernel: %s\n", l.At, l.Text)
	}
	return []byte(o.String())
}

// restarted is what systemd and the daemons say when the machine goes down and comes up again.
func restarted(m *identity.Machine) (l []LogLine) {
	at := func(after time.Duration, unit, prog string, pid int, s string) {
		l = append(l, LogLine{At: m.Boot.Add(after), Unit: unit, Prog: prog, PID: pid, Text: s})
	}
	const ms = time.Millisecond
	down := -RestartTook
	for i, u := range []string{"cron.service - Regular background program processing daemon", "docker.service - Docker Application Container Engine", "ssh.service - OpenBSD Secure Shell server"} {
		at(down+time.Duration(i*40)*ms, "init", "systemd", 1, "Stopping "+u+"...")
	}
	at(down+130*ms, "ssh", "sshd", lookup(m, "ssh"), "Received signal 15; terminating.")
	at(down+900*ms, "init", "systemd", 1, "Reached target shutdown.target - System Shutdown.")
	at(down+940*ms, "init", "systemd", 1, "Reached target final.target - Late Shutdown Services.")
	at(down+980*ms, "init", "systemd", 1, "Reached target reboot.target - System Reboot.")
	at(down+1010*ms, "init", "systemd", 1, "Shutting down.")
	for _, k := range Dmesg(m) {
		if k.At < 60 {
			l = append(l, k.logged(m))
		}
	}
	at(9200*ms, "init", "systemd", 1, "Reached target sysinit.target - System Initialization.")
	at(9900*ms, "systemd-logind", "systemd-logind", lookup(m, "systemd-logind"), "New seat seat0.")
	at(11*time.Second, "cron", "cron", lookup(m, "cron"), "(CRON) INFO (Running @reboot jobs)")
	at(11300*ms, "ssh", "sshd", lookup(m, "ssh"), "Server listening on 0.0.0.0 port 22.")
	at(11301*ms, "ssh", "sshd", lookup(m, "ssh"), "Server listening on :: port 22.")
	at(48*time.Second, "init", "systemd", 1, "Reached target graphical.target - Graphical Interface.")
	return l
}

// lookup is the process ID of a unit.
func lookup(m *identity.Machine, unit string) int {
	for _, u := range Units(m) {
		if u.Name == unit {
			return u.PID
		}
	}
	return 0
}

func procUptime(m *identity.Machine, now time.Time) []byte {
	up, idle := ProcUptime(m, now)
	return fmt.Appendf(nil, "%.2f %.2f\n", up, idle)
}

// StartedAt is when the machine that ran at t had been started.
func StartedAt(m *identity.Machine, t time.Time) time.Time {
	if t.Before(m.Boot) {
		return m.First
	}
	return m.Boot
}
