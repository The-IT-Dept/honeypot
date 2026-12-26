package sys

import (
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/world"
)

// brought makes a program like those that attackers bring: an x86-64 one, which never runs.
const brought = `printf '\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0\x02\0\x3e\0payload' > %; chmod +x %; `

func dropped(name string) string { return strings.ReplaceAll(brought, "%", name) }

// lone runs a line and returns the only number in what it prints.
func (b *seat) lone(line string) float64 {
	b.t.Helper()
	s := b.run(line)
	f, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if err != nil {
		b.t.Fatalf("%s: %q", line, s)
	}
	return f
}

func TestInstalledToolsSpeak(t *testing.T) {
	b := newSeat(t)
	for names, x := range tools {
		dir := names[:strings.LastIndex(strings.Split(names, ",")[0], "/")+1]
		for _, n := range strings.Split(names[len(dir):], ",") {
			file := dir + n
			has := b.status("command -v "+n) == 0
			spare := true
			for _, s := range standard {
				spare = spare && s != file
			}
			if has == spare && n != "torchrun" { // it came with the torch that the training runs on
				t.Errorf("%s: there %v before it is installed", n, has)
			}
			if !has { // as apt or pip leaves it
				world.InstallAt(b.d.Machine, b.d.Homes.For("198.51.100.7").As(0, 0), file, n)
			}
			if s := b.run(n + " --help"); !strings.Contains(s, "sage: ") {
				t.Errorf("%s --help: %q", n, clip(s, 200))
			}
			if x.version != "" {
				if s := b.run(n + " --version 2>&1"); len(s) < 4 || strings.Contains(s, "sage: ") {
					t.Errorf("%s --version: %q", n, clip(s, 200))
				}
			}
		}
	}
}

func TestInstallers(t *testing.T) {
	b := newSeat(t)
	b.has("masscan; echo $?", "masscan: command not found", "127")
	b.has("apt-get install -y masscan; masscan --version", "Setting up masscan", "Masscan version 1.3.2")
	b.has("pip install vllm; echo $?", "error: externally-managed-environment", "\n1\n")
	b.has("pip install --user requests; echo $?", "error: externally-managed-environment")
	b.has("command -v vllm; echo $?", "1\n")
	b.has("pip install --break-system-packages vllm; command -v vllm; pip show vllm", "Successfully installed vllm-", "/usr/local/bin/vllm", "Name: vllm")
	b.has("pip uninstall -y vllm --break-system-packages; vllm --help; echo $?", "Successfully uninstalled vllm-", "127")

	// A service is in every table that would have it, and gone from them when it is stopped.
	b.run("apt-get install -y nginx")
	b.has("systemctl is-active nginx; systemctl is-enabled nginx; ss -tlnp; ps aux; netstat -tlnp; lsof -i :80; curl -sI localhost", "active\nenabled\n", `users:(("nginx",pid=`, "nginx: master process", "/nginx", "nginx", "Server: nginx/1.24.0 (Ubuntu)")
	pid := first(t, `"nginx",pid=(\d+)`, b.run("ss -tlnp"))
	b.has("systemctl status nginx; ps -o pid= -p "+pid, "Main PID: "+pid+" (nginx)", pid)
	b.has("systemctl restart nginx; ss -tlnp | grep nginx; curl -sI localhost", ":80 ", `"nginx",pid=`, "Server: nginx")
	b.run("systemctl stop nginx")
	if s := b.run("systemctl is-active nginx; ss -tln | grep ':80 '; pgrep -x nginx; curl -s localhost; echo $?"); s != "inactive\n7\n" {
		t.Errorf("after it was stopped: %q", s)
	}
}

func TestMinersShowTheirLoad(t *testing.T) {
	b := newSeat(t)
	cpus := float64(b.d.Machine.CPUs)
	idle := b.lone("top -bn1 | sed -n 's/.* \\([0-9.]*\\) id.*/\\1/p'")
	b.run(dropped("/tmp/xmrig") + "nohup /tmp/xmrig -o pool.example.com:3333 >/dev/null 2>&1 &")
	b.run("sleep 0.5")
	use := b.lone("ps -C xmrig -o %cpu=")
	if use < cpus/4*100 || use > cpus*100 {
		t.Errorf("a miner uses %v%% of %v processors", use, cpus)
	}
	if now := b.lone("top -bn1 | sed -n 's/.* \\([0-9.]*\\) id.*/\\1/p'"); now > idle-20 {
		t.Errorf("idle was %v and is %v", idle, now)
	}
	if s := b.run("top -bn1 | sed -n 8p"); !strings.Contains(s, "xmrig") {
		t.Errorf("top's first line is %q", s)
	}
	if s := b.run("nvidia-smi"); strings.Contains(s, "xmrig") {
		t.Error("a miner for processors is on the GPUs")
	}

	// One for GPUs is on all of them, with memory that adds up.
	before := b.lone("nvidia-smi -i 0 --query-gpu=memory.used --format=csv,noheader,nounits")
	b.run(dropped("/tmp/t-rex") + "screen -dmS w /tmp/t-rex -a kawpow -o stratum+tcp://pool.example.com:3333")
	b.run("sleep 0.5")
	s := b.run("nvidia-smi --query-compute-apps=name,used_memory --format=csv,noheader,nounits | grep t-rex")
	if n := strings.Count(s, "\n"); n != len(b.d.Machine.GPUs) {
		t.Errorf("t-rex is on %d GPUs: %s", n, s)
	}
	mine, _ := strconv.ParseFloat(first(t, `t-rex, (\d+)`, s), 64)
	if after := b.lone("nvidia-smi -i 0 --query-gpu=memory.used --format=csv,noheader,nounits"); after != before+mine {
		t.Errorf("%v MiB used, was %v and the miner has %v", after, before, mine)
	}
	b.run("screen -S w -X quit; pkill xmrig")
	if s := b.run("ps aux; nvidia-smi"); strings.Contains(s, "t-rex") || strings.Contains(s, "/tmp/xmrig") {
		t.Error("they go on after they were killed")
	}
}

func TestDetachedCommandsReturnAndStay(t *testing.T) {
	b := newSeat(t)
	for i, l := range []string{"setsid sleep 3%d1 >/dev/null 2>&1 < /dev/null &", "nohup sleep 3%d1 >/dev/null 2>&1 &", "screen -dmS s%d sleep 3%d1", "tmux new-session -d -s t%d 'sleep 3%d1'"} {
		if s := b.run(strings.ReplaceAll(l, "%d", strconv.Itoa(i)) + "\nsleep 0.2; ps -eo args"); !regexp.MustCompile(`(?m)sleep 3` + strconv.Itoa(i) + `1'?$`).MatchString(s) {
			t.Errorf("%s: it is not there", l)
		}
	}
}

// TestBusyGPUsRefuse compares the numbers of the refusal with nvidia-smi's.
func TestBusyGPUsRefuse(t *testing.T) {
	b := newSeat(t)
	b.run("pip install --break-system-packages vllm")
	free := b.lone("nvidia-smi -i 0 --query-gpu=memory.free --format=csv,noheader,nounits") / 1024
	total := b.lone("nvidia-smi -i 0 --query-gpu=memory.total --format=csv,noheader,nounits") / 1024
	s := b.run("vllm serve some/model --port 8123 2>&1; echo $?")
	m := regexp.MustCompile(`Free memory on device \(([\d.]+)/([\d.]+) GiB\)`).FindStringSubmatch(s)
	if m == nil || !strings.HasSuffix(s, "\n1\n") {
		t.Fatalf("%s", s)
	}
	f, _ := strconv.ParseFloat(m[1], 64)
	n, _ := strconv.ParseFloat(m[2], 64)
	if f < free-1.5 || f > free+1.5 || n < total-1 || n > total+1 {
		t.Errorf("vllm has %v of %v GiB free, nvidia-smi %v of %v", f, n, free, total)
	}
}

func TestContainersHaveTheirPackageManager(t *testing.T) {
	b := newSeat(t)
	b.has("docker run --rm alpine sh -c 'command -v nmap; apk add nmap; command -v nmap; cat /etc/alpine-release'", "Installing nmap", "/usr/bin/nmap", "3.")
	b.has("docker run --rm ubuntu bash -c 'apt-get update >/dev/null; apt-get install -y nmap >/dev/null; command -v nmap apk; which nmap'", "/usr/bin/nmap")
}

func TestTheWindowsMachineIsANeighbour(t *testing.T) {
	b := newSeat(t)
	m := b.d.Machine
	for _, h := range []string{m.WinIP.String(), m.WinHostname, m.WinHostname + "." + m.WinDNSDomain} {
		b.has("ping -c1 "+h, "PING "+h+" ("+m.WinIP.String()+")", "1 received, 0% packet loss")
	}
	b.has("arp -an", m.WinIP.String()+") at "+m.WinMAC)
	b.has("ip neigh", m.WinIP.String()+" dev")
}

func TestPipPutsPackagesElsewhere(t *testing.T) {
	b := newSeat(t)
	b.has(`pip install -q --target /tmp/lib pysqlite3-binary numpy requests --break-system-packages; ls /tmp/lib; PYTHONPATH=/tmp/lib python3 -c "
import pysqlite3, numpy, requests
print(pysqlite3.connect(':memory:').execute('select 6*7').fetchone(), numpy.__file__, numpy.arange(3), requests.__file__)"`,
		"pysqlite3\npysqlite3_binary-0.5.4.dist-info\nrequests\n", "(42,) /tmp/lib/numpy/__init__.py [0 1 2] /tmp/lib/requests/__init__.py")
	b.has("pip install --target /tmp/lib requests 2>&1", "Successfully installed requests-", "WARNING: Target directory /tmp/lib/requests already exists.")
	b.has("pip show pysqlite3-binary 2>&1; pip install --break-system-packages requests", "not found: pysqlite3-binary", "already satisfied: requests in /usr/lib/python3/dist-packages")
}

// What lsof shows of a process is what /proc has of it, and netstat numbers its sockets alike.
func TestLsofReadsProc(t *testing.T) {
	b := newSeat(t)
	b.wants(`P=$(pgrep -f systemd-resolved | head -1); N=$(readlink /proc/$P/fd/14 | tr -dc 0-9); lsof -nP -p $P | awk -v n=$N '$8=="UDP" && /127.0.0.53:53/ {print ($4=="14u"), ($6==n)}'; netstat -lnupe | awk -v n=$N '$NF ~ /systemd-resolve/ && $4=="127.0.0.53:53" {print ($(NF-1)==n)}'; lsof -p $P | grep -c ' /dev/null$\|a_inode'`,
		"1 1\n1\n3\n")
	b.wants(`cd /tmp; sleep 30 > /tmp/open & sleep 0.2; lsof -p $! | awk '{print $4, $NF}' | grep 'cwd\|open'; kill $!`, "cwd /tmp\n1u /tmp/open\n")
}
