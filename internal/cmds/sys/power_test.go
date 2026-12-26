package sys

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"testing"
	"time"

	_ "github.com/the-it-dept/honeypot/internal/cmds/core"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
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

// Another machine of the site goes down alone, and the cluster tells of it.
func TestRestartOfANode(t *testing.T) {
	b := newSeat(t)
	src := netip.MustParseAddr("198.51.100.7")
	m := b.d.Machine
	h, who := world.Peers(m)[2], world.Staff(m)[0]
	on := func(cmd string) string {
		return "ssh -o StrictHostKeyChecking=no -i /home/" + who + "/.ssh/id_ed25519 " + who + "@" + h.Name + " '" + cmd + "'"
	}
	pod := strings.Fields(b.run("kubectl get pods -A -o wide | grep ' " + h.Name + " ' | grep nvidia-device-plugin | awk '{print $1, $2}'"))
	b.run(on("sudo reboot") + " 2>&1")
	n := world.NodeOf(m, h.Name)
	if b.d.Away(src) || !(svc.Deps{Bus: b.d.Bus, Machine: n}).Away(src) {
		t.Fatal("the wrong machine went down")
	}
	b.has("ping -c1 -W1 "+h.Name, "100% packet loss")
	b.has(on("id")+" 2>&1", "No route to host")
	b.has("curl http://"+h.Name+":9400/metrics 2>&1", "Failed to connect")
	b.has("kubectl -n "+pod[0]+" exec "+pod[1]+" -- id 2>&1", "dial tcp "+h.IP.String()+":10250: connect: no route to host")
	b.has("kubectl -n "+pod[0]+" logs "+pod[1]+" 2>&1", "dial tcp "+h.IP.String()+":10250: connect: no route to host")
	b.has("kubectl get nodes | grep "+h.Name, " Ready ")
	b.lacks("sinfo -N | grep "+h.Name, "down") // nor does Slurm yet
}

// The cluster tells of the restart of a node as the node itself does.
func TestTheClusterKnowsOfARestart(t *testing.T) {
	b := newSeat(t)
	src := netip.MustParseAddr("198.51.100.7")
	h, who := world.Peers(b.d.Machine)[2], world.Staff(b.d.Machine)[0]
	node := "kubectl get nodes | grep " + h.Name
	bootID := "kubectl get node " + h.Name + " -o jsonpath={.status.nodeInfo.bootID}"
	was := b.run(bootID)
	at := func(down, boot time.Duration) {
		now := time.Now()
		box.Restart(box.NodeDeps(b.d, h.Name), src, now.Add(-down), now.Add(-boot))
	}
	at(20*time.Second, 0)
	b.has(node, " Ready ")
	at(60*time.Second, 10*time.Second)
	b.has(node, " NotReady ")
	b.has("kubectl describe node "+h.Name, "NodeStatusUnknown", "Kubelet stopped posting node status.")
	at(200*time.Second, 100*time.Second)
	b.has(node, " Ready ")
	b.wants(bootID+"; echo", b.run("ssh -o StrictHostKeyChecking=no -i /home/"+who+"/.ssh/id_ed25519 "+who+"@"+h.Name+" cat /proc/sys/kernel/random/boot_id 2>/dev/null"))
	if b.run(bootID) == was {
		t.Error("the node has the same boot")
	}
	on := "ssh -o StrictHostKeyChecking=no -i /home/" + who + "/.ssh/id_ed25519 " + who + "@" + h.Name + " '%s' 2>/dev/null"
	b.has(fmt.Sprintf(on, "ss -ltnp; curl -s localhost:9400/metrics"), `0.0.0.0:9400`, "DCGM_FI_DEV_GPU_TEMP")
	if s := b.run(fmt.Sprintf(on, "ps -eo etimes,args | grep -v grep | grep -e k8s.io -e /pause -e kubelet")); regexp.MustCompile(`(?m)^ *\d{4,} `).MatchString(s) {
		t.Errorf("some of it is older than the machine:\n%s", s)
	}
	b.has("kubectl get pods -A -o wide | grep ' "+h.Name+" ' | grep nvidia-device-plugin", " 1 (")
}

// A machine that was off for a while has nothing to tell of that time, nor of any before its kernel in the kernel's own log.
func TestNothingIsLoggedWhileItIsOff(t *testing.T) {
	b := newSeat(t)
	src, now := netip.MustParseAddr("198.51.100.7"), time.Now().UTC()
	h, who := world.Peers(b.d.Machine)[2], world.Staff(b.d.Machine)[0]
	d := box.NodeDeps(b.d, h.Name)
	off, on := now.Add(-3*time.Hour).Truncate(time.Second), now.Add(-100*time.Second)
	box.Restart(d, src, off, now.Add(time.Hour))
	box.Restart(d, src, on.Add(-20*time.Second), on)
	run := func(cmd string) string {
		return b.run("ssh -q -o StrictHostKeyChecking=no -i /home/" + who + "/.ssh/id_ed25519 root@" + h.Name + " '" + cmd + "'")
	}
	if s := run("dmesg; cat /var/log/kern.log | tail -5"); strings.Contains(s, "[-") || !strings.Contains(s, "docker0: port") {
		t.Errorf("dmesg:\n%s", first(t, `(?s)(.{0,600})$`, s))
	}
	if s := run("journalctl --list-boots | grep -e \" -1 \""); !strings.Contains(s, off.Add(time.Second).Format("Mon 2006-01-02 15:04:05")) {
		t.Errorf("it went off at %v: %s", off, s)
	}
	since := " --since \"" + off.Add(5*time.Second).Format(time.DateTime) + "\" --until \"" + on.Add(-time.Second).Format(time.DateTime) + "\""
	if s := run("journalctl -q" + since + " | grep -v -e \"No entries\""); s != "" {
		t.Errorf("while it was off:\n%s", clip(s, 900))
	}
	if s := run("journalctl -q | grep -c ."); len(s) < 4 {
		t.Errorf("no journal at all: %s", s)
	}
	if s := run("last -F reboot"); !strings.Contains(s, " - "+off.Format("Mon Jan _2 15:04:05 2006")) {
		t.Errorf("last says %s, not %v", s, off)
	}
}
