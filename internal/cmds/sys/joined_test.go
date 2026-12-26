package sys

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/bmc"
	"github.com/the-it-dept/honeypot/internal/world/box"
	"github.com/the-it-dept/honeypot/internal/world/eos"
)

// A machine that is off through its controller is gone for whoever turned it off, and it alone; the controller stays.
func TestAMachineThatIsOffDoesNotAnswer(t *testing.T) {
	b := newSeat(t)
	m, who := b.d.Machine, world.Staff(b.d.Machine)[0]
	p := world.Peers(m)
	on := func(h world.Host, cmd string) string {
		return b.run("ssh -o StrictHostKeyChecking=no -i /home/" + who + "/.ssh/id_ed25519 " + who + "@" + h.Name + " '" + cmd + "' 2>&1")
	}
	of := func(i int, cmd string) string {
		return b.run("ipmitool -I lanplus -H " + p[i].Name + "-bmc -U admin -P '" + world.Bait(m).IPMI + "' " + cmd + " 2>&1")
	}
	if s := on(p[0], "cat /proc/uptime"); strings.Contains(s, "No route") {
		t.Fatal(s)
	}
	if s := of(0, "chassis power off"); !strings.Contains(s, "Down/Off") {
		t.Fatalf("the password of the inventory does not open it: %s", s)
	}
	if s := on(p[0], "true"); !strings.Contains(s, "port 22: No route to host") {
		t.Errorf("it is off and says %q", s)
	}
	if s := of(0, "chassis power status"); !strings.Contains(s, "is off") {
		t.Errorf("its controller says %s", s)
	}
	if s := of(1, "chassis power status") + on(p[1], "hostname"); !strings.Contains(s, "is on") || !strings.Contains(s, p[1].Name) {
		t.Errorf("another says %s", s)
	}
	b.has("ipmitool chassis power status", "is on")
	of(0, "chassis power on")
	if d := box.Peer(b.d, p[0].IP); !box.Powered(*d, netip.MustParseAddr("198.51.100.7"), time.Now()) {
		t.Error("the button does nothing")
	}
}

// The InfiniBand ports have no network interfaces on purpose, a server without GPUs has the driver of each card and none of
// those that it lacks, and the inventory names what each machine is for.
func TestEachCardHasItsDriver(t *testing.T) {
	b := newSeat(t)
	m, who := b.d.Machine, world.Staff(b.d.Machine)[0]
	if n := strings.Count(b.run("ibstat"), "Link layer: InfiniBand"); n == 0 {
		t.Fatal("no InfiniBand at all")
	}
	// Those ports have no interfaces, and the machine says why.
	b.lacks("ip link; ls /sys/class/net; ibdev2netdev; lsmod", "infiniband", "ibp", "ib_ipoib")
	b.has("cat /etc/modprobe.d/*", "install ib_ipoib /bin/false")
	b.has("sudo modprobe ib_ipoib 2>&1; lsmod | grep -c ipoib", "retcode 1", "Invalid argument", "0\n")
	b.has("lsmod", "nvidia ", "mlx5_core ")
	// What /sys, rdma and Mellanox's own script say of which card has which interface is the same.
	if got, want := b.run(`cd /sys/class/infiniband; for d in $(ls | sort -V); do for n in $d/device/net/*; do [ -e $n ] && echo "$d ${n##*/} $(cat $n/operstate)"; done; done`), strings.NewReplacer(" port 1 ==> ", " ", "(Up)", "up", "(Down)", "down").Replace(b.run("ibdev2netdev")); got != want || got == "" {
		t.Errorf("/sys has %q, and ibdev2netdev %q", got, want)
	}
	b.wants(`rdma link | grep -c "state ACTIVE"; ls -d /sys/bus/pci/devices/*/infiniband/* | wc -l`, b.run("ibstat | grep -c 'State: Active'; ibstat -l | wc -l"))
	b.wants(`for d in /sys/class/infiniband/*; do lspci -s $(basename $(readlink -f $d/device)) | grep -v 'Infiniband\|Ethernet'; done`, "")
	b.lacks("lsmod", "bnxt_en", "tg3")
	inv := b.run("cat /home/" + world.Staff(m)[0] + "/inventory.csv")
	for i, h := range world.Peers(m) {
		want := h.IP.String() + ",gpu,"
		if i >= world.Bastion {
			want = h.IP.String() + "," + world.Neighbour(m, h.IP).Role + ",PowerEdge R660"
		}
		if !strings.Contains(inv, want) {
			t.Errorf("the inventory lacks %s", want)
		}
	}
	for _, i := range []int{world.Head, world.Storage} {
		on := "ssh -o StrictHostKeyChecking=no -i /home/" + who + "/.ssh/id_ed25519 " + who + "@" + world.Peers(m)[i].Name
		b.has(on+" 'lsmod; ls /sys/module' 2>/dev/null", "tg3 ", "bnxt_en ", "mgag200 ")
		b.lacks(on+" 'lsmod; ls /sys/module; cat /proc/modules' 2>/dev/null", "nvidia", "mlx5", "ib_", "ast ")
	}
}

// What ss shows of a connection between two machines is the same on both.
func TestBothEndsOfAConnection(t *testing.T) {
	b := newSeat(t)
	m, who := b.d.Machine, world.Staff(b.d.Machine)[0]
	p, all := world.Peers(m), map[[2]string]string{}
	for _, h := range world.Hosts(m) {
		s := b.run("ssh -q -o StrictHostKeyChecking=no -i /home/" + who + "/.ssh/id_ed25519 " + who + "@" + h.Name + " 'ss -tnH'")
		n := 0
		for l := range strings.Lines(s) {
			if f := strings.Fields(l); len(f) > 4 && !strings.HasSuffix(f[3], ":22") {
				if n++; all[[2]string{f[3], f[4]}] != "" {
					t.Errorf("%s has %s twice", h.Name, l)
				}
				all[[2]string{f[3], f[4]}] = h.Name
			}
		}
		if n == 0 {
			t.Errorf("%s talks to nobody: %s", h.Name, s)
		}
	}
	for c, h := range all {
		if all[[2]string{c[1], c[0]}] == "" {
			t.Errorf("%s talks to %s from %s, which nobody there knows of", h, c[1], c[0])
		}
	}
	// The head tells the time, by the name that the others know.
	b.has("getent hosts ntp."+m.Domain+"; grep ^NTP /etc/systemd/timesyncd.conf; ssh -q -o StrictHostKeyChecking=no -i /home/"+who+"/.ssh/id_ed25519 "+who+"@"+p[world.Head].Name+" 'ss -ulnH; systemctl is-active ntpsec systemd-timesyncd'",
		p[world.Head].IP.String(), "NTP=ntp."+m.Domain, "0.0.0.0:123 ", "active\ninactive\n")
}

// What a pod of a visitor's runs is in the process table of its node, and nowhere else; killed there, it runs again.
func TestANodeShowsWhatPodsRun(t *testing.T) {
	b := newSeat(t)
	m, who := b.d.Machine, world.Staff(b.d.Machine)[0]
	n, other := world.Peers(m)[1].Name, world.Peers(m)[2].Name
	on := func(h string) string {
		return "ssh -q -o StrictHostKeyChecking=no -i /home/" + who + "/.ssh/id_ed25519 " + who + "@" + h + " "
	}
	b.run(`kubectl run t --image=busybox --overrides='{"spec":{"nodeName":"` + n + `"}}' -- sleep 8888`)
	b.has(on(n)+"'ps -eo args= | grep [s]leep; pgrep -cx sleep; ps -ef | grep -c \"[p]ause\"'", "sleep 8888\n1\n")
	for _, c := range []string{on(other), "bash -c "} {
		b.has(c+"'pgrep -c sleep'", "0\n")
	}
	b.has(on(n)+"'A=$(pgrep -x sleep); sudo kill $A; B=$(pgrep -x sleep); test $B -gt $A && echo again'", "again\n")
	b.run("kubectl delete pod t --now")
	b.has(on(n)+"'pgrep -c sleep'", "0\n")
	b.has("ssh -tt "+strings.TrimPrefix(on(n), "ssh ")+"'tty; who' | tr -d '\\r'", "/dev/pts/0\n"+who+" ", " pts/0 ", "("+m.PrivateIP.String()+")")
}

// Somebody who is not root has two processes of sshd, of which the logs name root's; what he does by sudo is in the log of
// that machine; and he has the directory that logind makes, which is mounted.
func TestALoginOnAnotherMachine(t *testing.T) {
	b := newSeat(t)
	m, who := b.d.Machine, world.Staff(b.d.Machine)[0]
	on := "ssh -q -o StrictHostKeyChecking=no -i /home/" + who + "/.ssh/id_ed25519 " + who + "@" + world.Peers(m)[world.Bastion].Name + " '"
	s := strings.Split(b.run(on+`U=$(ps -o ppid= -p $PPID | tr -d " "); echo $U; ps -o user= -o args= -p $U; ps -o user= -o args= -p $PPID; ps -o args= -p $(ps -o ppid= -p $U); sudo grep -o "sshd.[0-9]*.: Accepted publickey for `+who+` from `+m.PrivateIP.String()+`" /var/log/auth.log'`), "\n")
	if len(s) < 5 || s[1] != "root     sshd: "+who+" [priv]" && s[1] != "root sshd: "+who+" [priv]" || !strings.HasSuffix(s[2], "sshd: "+who+"@notty") || !strings.Contains(s[3], "[listener]") || !strings.HasPrefix(s[4], "sshd["+s[0]+"]: Accepted") {
		t.Errorf("%q", s)
	}
	b.has(on+"sudo -u root id; sudo cat /var/log/auth.log' | grep sudo:", who+" : PWD=/home/"+who+" ; USER=root ; COMMAND=/usr/bin/id\n", "session opened for user root(uid=0) by "+who+"(uid=1000)", "session closed for user root")
	b.has(on+"sudo useradd -m eve; echo eve:Example-1 | sudo chpasswd; sudo journalctl -n 20 --no-pager; sudo cat /var/log/auth.log'", ": new user: name=eve, UID=1003, GID=1003, home=/home/eve, shell=/bin/sh, from=none\n", "]: pam_unix(chpasswd:chauthtok): password changed for eve\n")
	b.has(on+"grep -c $XDG_RUNTIME_DIR /proc/mounts /proc/self/mountinfo; mount | grep -c $XDG_RUNTIME_DIR; stat -c \"%a %u\" $XDG_RUNTIME_DIR'", "mounts:1\n", "mountinfo:1\n", "\n1\n700 1000\n")
	// As for what somebody mounts himself.
	b.has("mkdir -p '/tmp/a b' && mount -t tmpfs none '/tmp/a b' && tail -n 1 /proc/mounts && tail -n 1 /proc/1/mounts && umount '/tmp/a b' && grep -c 'a.040b' /proc/mounts", "none /tmp/a\\040b tmpfs rw,relatime 0 0\nnone /tmp/a\\040b tmpfs rw,relatime 0 0\n0\n")
}

// What one of the servers without GPUs says of its hardware is the same wherever it says it, and that of a Dell.
func TestAServerIsOneDell(t *testing.T) {
	b := newSeat(t)
	m, who := b.d.Machine, world.Staff(b.d.Machine)[0]
	h := world.Peers(m)[world.Head]
	n := world.Neighbour(m, h.IP)
	fw, u := world.FirmwareOf(n), bmc.Own(n)
	on := func(cmd string, want ...string) {
		t.Helper()
		b.has("ssh -o StrictHostKeyChecking=no -i /home/"+who+"/.ssh/id_ed25519 "+who+"@"+h.Name+" \"sudo "+cmd+"\" 2>/dev/null", want...)
	}
	on("dmidecode", "Vendor: Dell Inc.", "Version: "+fw.BIOS, "Product Name: PowerEdge R660", "Serial Number: "+n.Serial, "UUID: "+world.SystemUUID(n), "."+n.Serial+"."+world.BoardSerial(n)+".", "Size: 16 GB", "No Module Installed")
	on("cat /sys/class/dmi/id/product_uuid /sys/class/dmi/id/bios_version /sys/class/dmi/id/board_name", world.SystemUUID(n)+"\n"+fw.BIOS+"\n"+world.BoardName(n))
	on("ipmitool fru", "DELL", n.Serial, world.BoardSerial(n))
	on("ipmitool lan print", u.Addr.String(), u.MAC)
	on("ipmitool mc info", "7.20", "Dell Inc.")
	on("ipmitool user set password 2 Example-1", "")
	at := "curl -sk -u root:Example-1 https://" + h.Name + "-bmc/redfish/v1/"
	b.has(at+"Systems/System.Embedded.1", `"PowerEdge R660"`, `"`+n.Serial+`"`, `"`+world.BoardSerial(n)+`"`, `"`+world.SystemUUID(n)+`"`, `"`+fw.BIOS+`"`, `"`+n.CPUModel+`"`)
	b.has(at+"Managers/iDRAC.Embedded.1", `"`+fw.BMC+`"`)
	b.has(at+"Systems/System.Embedded.1/Storage/1/Drives/0", world.Disks(n)[0].Serial)
	if !strings.HasPrefix(world.SystemUUID(n), "4c4c4544-00") {
		t.Errorf("no Dell has the UUID %s", world.SystemUUID(n))
	}
}

// The devices round the machines are there for ssh, whichever way it goes, and for whoever looks what there is.
func TestTheDevicesAnswer(t *testing.T) {
	b := newSeat(t)
	m, who := b.d.Machine, world.Staff(b.d.Machine)[0]
	units, sw := bmc.All(m), eos.All(m)
	seen := map[netip.Addr]string{}
	for _, u := range units {
		if seen[u.Addr] != "" {
			t.Errorf("%s and %s have the address %s", seen[u.Addr], u.Host, u.Addr)
		}
		seen[u.Addr] = u.Host
	}
	for _, w := range sw {
		if seen[w.Addr] != "" {
			t.Errorf("%s and %s have the address %s", seen[w.Addr], w.Name, w.Addr)
		}
	}
	const lax = "-o StrictHostKeyChecking=no "
	pass := " sshpass -p '" + world.Bait(m).IPMI + "' "
	b.run("apt-get install -y sshpass")
	b.has("ssh admin@"+units[1].Host+"-bmc 2>&1", "Host key verification failed.")
	b.has(pass+"ssh "+lax+"admin@"+units[1].Host+"-bmc power status 2>&1", "server power is currently: On")
	b.has("ssh-keygen -F x; cat ~/.ssh/known_hosts", "ssh-ed25519")
	b.has(pass+"ssh -J "+who+"@"+world.Peers(m)[world.Bastion].Name+" "+lax+"admin@"+units[1].Host+"-bmc power status 2>&1", "Permission denied (publickey,password)") // the bastion wants a key
	b.has(pass+"scp "+lax+"/etc/hosts admin@"+units[1].Host+"-bmc:/tmp 2>&1", "subsystem request failed on channel 0", "scp: Connection closed")
	b.has("sshpass -p wrong ssh "+lax+"nobody@"+units[1].Host+"-bmc 2>&1; echo $?", "Permission denied", "5\n")
	n := 0
	for _, e := range b.events(event.Login) {
		if e.Password == "wrong" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("one login is recorded %d times", n)
	}
	b.has("nmap -sV -p22,443,623 "+units[0].Addr.String(), "22/tcp  open   ssh ", "OpenSSH 8.8 (protocol 2.0)", "443/tcp open   ssl/http lighttpd", "623/tcp closed asf-rmcp")
	b.has("nmap -sU -p161,623 "+units[0].Addr.String(), "623/udp open")
	net := netip.PrefixFrom(units[0].Addr, 24).Masked().String()
	all := b.run("nmap -sn " + net)
	for _, u := range units {
		if !strings.Contains(all, u.Host+"-bmc."+m.Domain+" ("+u.Addr.String()+")") {
			t.Errorf("nmap does not find the controller of %s", u.Host)
		}
	}
	b.has("nmap -sn "+m.Gateway.String()+"/24", "for _gateway ("+m.Gateway.String()+")", "Arista Networks")
	l := strings.Split(b.run("nmap -sn "+m.Gateway.String()+"/24"), "Nmap scan report for ")
	if !strings.Contains(l[len(l)-1], "("+m.PrivateIP.String()+")") {
		t.Errorf("the machine itself does not come last: %s", l[len(l)-1])
	}
	zone := b.run("dig @" + world.Peers(m)[world.Head].Name + " axfr " + m.Domain)
	if !slices.ContainsFunc(units, func(u bmc.Unit) bool { return strings.Contains(zone, u.Host+"-bmc."+m.Domain) }) {
		t.Error("the zone does not have the controllers, which its server answers for")
	}
}

// What one place says of a thing, the others say too.
func TestTheSeamsHold(t *testing.T) {
	b := newSeat(t)
	m, who := b.d.Machine, world.Staff(b.d.Machine)[0]
	p := world.Peers(m)
	on := func(i int, cmd string) string {
		return b.run("ssh -q -o StrictHostKeyChecking=no -i /home/" + who + "/.ssh/id_ed25519 " + who + "@" + p[i].Name + " '" + cmd + "' 2>&1")
	}
	up := world.Uplink(m)
	n := strings.Fields(b.run("grep " + up + ": /proc/net/dev; ip -s link show " + up + " | sed -n 4p; netstat -i | grep ^" + up[:min(8, len(up))]))
	if len(n) < 26 || n[1][:6] != n[17][:6] || n[2][:6] != n[18][:6] || n[2][:6] != n[25][:6] {
		t.Errorf("/proc/net/dev, ip and netstat count apart: %q", n)
	}

	is := on(world.Storage, "ls /export/home")
	b.run("mount -t nfs4 " + p[world.Storage].Name + "-stor:/export/home /home")
	if s := b.run("ls /home"); s != is {
		t.Errorf("the mount shows %q of %q", s, is)
	}
	b.run("umount /home")
	b.has("ls -a /home/"+who, ".ssh")

	b.run("ssh -o BatchMode=yes -o StrictHostKeyChecking=no nosuch@" + p[world.Git].Name)
	from := m.PrivateIP.String()
	if s := on(world.Git, "sudo cat /var/log/auth.log"); !strings.Contains(s, "Invalid user nosuch from "+from) || !strings.Contains(s, "Connection closed by invalid user nosuch "+from) {
		t.Errorf("who only asked is not in the log: %s", s)
	}

	proxy := "http://" + p[world.Bastion].Name + ":3128"
	b.run("curl -sx " + proxy + " http://" + p[world.Git].Name + "/seen; curl -sx " + proxy + " http://" + p[world.Git].Name + "/again")
	s := on(world.Bastion, "sudo cat /var/log/squid/access.log")
	if l := strings.Split(strings.TrimSpace(s), "\n"); len(l) < 2 || !strings.Contains(l[len(l)-2], from+" TCP_DENIED/403 ") || !strings.Contains(l[len(l)-1], "/again ") {
		t.Errorf("the proxy did not log it: %s", l[max(0, len(l)-3):])
	}
	if !slices.IsSortedFunc(strings.Split(strings.TrimSpace(s), "\n"), func(a, b string) int { return strings.Compare(a[:14], b[:14]) }) {
		t.Error("the proxy's log is out of order")
	}
}

// Both ends of the site's own connections belong to a program, and an administrator reads what the group adm may.
func TestWhoHoldsAndWhoReads(t *testing.T) {
	b := newSeat(t)
	p, who := world.Peers(b.d.Machine), world.Staff(b.d.Machine)[0]
	on := func(h world.Host, cmd string) string {
		return b.run("ssh -q -o StrictHostKeyChecking=no -i /home/" + who + "/.ssh/id_ed25519 root@" + h.Name + " '" + cmd + "' 2>&1")
	}
	for i, prog := range map[int]string{world.Monitor: "prometheus", world.Head: "kube-apiserver"} {
		if s := on(p[i], "ss -tnp"); !strings.Contains(s, `users:(("`+prog+`",pid=`) {
			t.Errorf("%s does not hold its connections:\n%s", prog, s)
		}
	}
	b.lacks("su - "+who+" -c 'tail -n1 /var/log/auth.log' 2>&1", "denied")
	b.has("su - "+world.Staff(b.d.Machine)[1]+" -c 'tail -n1 /var/log/auth.log' 2>&1", "denied")
}
