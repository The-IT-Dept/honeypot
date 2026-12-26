package sys

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/names"
	"github.com/the-it-dept/honeypot/internal/world"
)

var (
	minersWallet = "4" + strings.Repeat("A", 94)
	greet        = `{"id":1,"jsonrpc":"2.0","method":"login","params":{"login":"` + minersWallet + `.r1","pass":"x","agent":"m/1","algo":["rx/0"]}}`
)

// Who has found a pool's name goes on by whatever is at hand, and by its number, and gets the same server.
func TestAPoolIsThereForEveryTool(t *testing.T) {
	b := newSeat(t)
	b.run("echo '" + greet + "' > /tmp/l; cat > /tmp/s.py <<'E'\nimport socket, ssl, sys\ns = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=5)\nif len(sys.argv) > 3:\n    c = ssl.create_default_context(); c.check_hostname = False; c.verify_mode = ssl.CERT_NONE\n    s = c.wrap_socket(s, server_hostname=sys.argv[1])\ns.sendall(open('/tmp/l').read().encode())\nprint(s.recv(4096).decode())\nE")
	addr := strings.Fields(b.run("getent ahostsv4 xmr-eu.example.org"))[0]
	const job = `"status":"OK"`
	for _, line := range []string{
		"python3 /tmp/s.py xmr-eu.example.org 3333",
		"python3 /tmp/s.py " + addr + " 3333",
		"python3 /tmp/s.py xmr-eu.example.org 443 tls",
		"bash -c 'exec 3<>/dev/tcp/xmr-eu.example.org/3333; cat /tmp/l >&3; head -n1 <&3'",
		"bash -c 'exec 3<>/dev/tcp/" + addr + "/3333; cat /tmp/l >&3; head -n1 <&3'",
		"nc -w2 xmr-eu.example.org 3333 < /tmp/l",
		"(cat /tmp/l; sleep 1) | openssl s_client -quiet -connect xmr-eu.example.org:9000 2>/dev/null",
	} {
		for range 2 { // and it is there the next time
			if got := b.run(line); !strings.Contains(got, job) || !strings.Contains(got, `"seed_hash"`) {
				t.Errorf("%s: %q", line, got)
			}
		}
	}
	b.has("openssl s_client -connect xmr-eu.example.org:443 </dev/null 2>&1", "CONNECTED(00000003)", "CN = xmr-eu.example.org")
	b.has("curl -s -m 5 http://xmr-eu.example.org:3333/", "Mining Pool Online")
	b.has("curl -sk -m 5 https://xmr-eu.example.org:443/", "Mining Pool Online")
	b.has("curl -sv -m 3 telnet://xmr-eu.example.org:3333 </dev/null 2>&1", "Connected to xmr-eu.example.org ("+addr+") port 3333")
	l := b.events(event.Mining)
	if len(l) != 14 {
		t.Fatalf("%d logins", len(l))
	}
	for _, e := range l {
		if e.Data["wallet"] != minersWallet || e.Data["worker"] != "r1" || e.Data["agent"] != "m/1" || !strings.HasPrefix(fmt.Sprint(e.Data["pool"]), "xmr-eu.example.org:") {
			t.Errorf("%v", e.Data)
		}
	}
}

// The proxy on the bastion has the same world in front of it, and says why where that does not answer.
func TestTheProxyGetsWhereTheMachinesGet(t *testing.T) {
	b := newSeat(t)
	at := world.Peers(b.d.Machine)[world.Bastion].IP.String()
	b.run("echo '" + greet + "' > /tmp/l")
	by := func(to string) string {
		return b.run("(printf 'CONNECT " + to + " HTTP/1.1\\r\\nHost: " + to + "\\r\\n\\r\\n'; sleep 1; cat /tmp/l; sleep 1) | nc -w5 " + at + " 3128")
	}
	if got := by("xmr-eu.example.org:3333"); !strings.HasPrefix(got, "HTTP/1.1 200 ") || !strings.Contains(got, `"status":"OK"`) {
		t.Errorf("%q", got)
	}
	for to, want := range map[string]string{"xmr-eu.example.org:3306": "ERR_CONNECT_FAIL 111", "1.1.1.1:81": "ERR_CONNECT_FAIL 110"} {
		if got := by(to); !strings.HasPrefix(got, "HTTP/1.1 503 ") || !strings.Contains(got, want) {
			t.Errorf("%s: %q", to, got)
		}
	}
}

// Without a tunnel it says what the server did as well, be that a pool or one that hangs up.
func TestTheProxyFetches(t *testing.T) {
	b := newSeat(t)
	b.serve(map[int]string{3128: "http-proxy"})
	p := world.Peers(b.d.Machine)
	by := " -m 9 -x http://" + p[world.Bastion].IP.String() + ":3128 "
	b.has("curl -s"+by+"http://xmr-eu.example.org:3333/", "Mining Pool Online")
	b.has("curl -si"+by+"http://rvn-eu.example.org:3333/", "HTTP/1.1 502 Bad Gateway", "ERR_ZERO_SIZE_OBJECT 0", "Zero Sized Reply")
	b.has("curl -s -o /dev/null -w '%{http_code}'"+by+"http://github.com:22/", "502")
	by = " -m 9 -x http://127.0.0.1:3128 "
	b.has("curl -s"+by+"http://xmr-eu.example.org:3333/", "Mining Pool Online")
	b.has("curl -si"+by+"http://rvn-eu.example.org:3333/", "HTTP/1.1 502 Bad Gateway", "X-Squid-Error: ERR_ZERO_SIZE_OBJECT 0")
	// And a neighbour is there by its address as it is by its name.
	for _, to := range []string{p[world.Monitor].Name, p[world.Monitor].IP.String()} {
		b.has("curl -s -o /dev/null -w '%{http_code}'"+by+"http://"+to+":9090/-/healthy", "200")
	}
}

// The neighbours and the containers stand in the same network.
func TestTheWorldIsTheSameFromEveryMachine(t *testing.T) {
	b := newSeat(t)
	who, p := world.Staff(b.d.Machine)[0], world.Peers(b.d.Machine)
	const ask = `for x in xmr-eu.example.org/3333 1.1.1.1/443 1.1.1.1/81 xmr-eu.example.org/3306 github.com/22; do timeout 20 bash -c "exec 3<>/dev/tcp/$x" 2>/dev/null && echo $x open || echo $x shut; done`
	const want = "xmr-eu.example.org/3333 open\n1.1.1.1/443 open\n1.1.1.1/81 shut\nxmr-eu.example.org/3306 shut\ngithub.com/22 open\n"
	b.wants(ask, want)
	b.wants("ssh -q -o StrictHostKeyChecking=no -i /home/"+who+"/.ssh/id_ed25519 "+who+"@"+p[0].Name+" '"+ask+"'", want)
	b.wants("docker run --rm ubuntu:24.04 bash -c '"+ask+"' 2>/dev/null", want)
}

// An SSH server elsewhere greets as they do and lets nobody in, and what it was shown is kept.
func TestSSHElsewhere(t *testing.T) {
	b := newSeat(t)
	a := netip.MustParseAddr("9.9.8.1")
	for names.Decide(b.d, a, 22) != names.Open {
		a = a.Next()
	}
	first := b.has("nc -w2 "+a.String()+" 22 </dev/null", "SSH-2.0-OpenSSH_")
	b.has("bash -c 'exec 3<>/dev/tcp/"+a.String()+"/22; head -n1 <&3'", strings.TrimSpace(first))
	b.has("ssh-keyscan "+a.String()+" 2>/dev/null > /tmp/a; ssh -o StrictHostKeyChecking=no x@"+a.String()+" 2>/dev/null; cut -d' ' -f3 /tmp/a | grep -c -F -f - ~/.ssh/known_hosts", "1\n")
	b.wants("cut -d' ' -f3 /tmp/a | grep -c -F -f - /etc/ssh/*.pub | grep -c :1", "0\n") // a key of this machine
	b.run("apt-get install -y sshpass")
	b.has("sshpass -p Heron-71 ssh -o StrictHostKeyChecking=no deploy@"+a.String()+" id 2>&1", "deploy@"+a.String()+": Permission denied (publickey,password).")
	b.has("nc -w2 github.com 22 </dev/null", "SSH-2.0-")
	b.has("ssh -T -o StrictHostKeyChecking=no git@github.com 2>&1", "git@github.com: Permission denied (publickey).")
	if l := b.events(Connect); !slices.ContainsFunc(l, func(e event.Event) bool {
		return e.User == "deploy" && e.Password == "Heron-71" && e.Host == a.String()
	}) {
		t.Errorf("not kept: %+v", l)
	}
}

// What the owner of a machine has forbidden it does not get through, whichever program tries, and does again after.
func TestTheFirewallHoldsBackWhatGoesOut(t *testing.T) {
	b := newSeat(t)
	const try = "; nc -zv -w1 1.1.1.1 443 2>&1; "
	for _, x := range []struct{ on, off, want string }{
		{"iptables -A OUTPUT -p tcp --dport 443 -j DROP", "iptables -F OUTPUT", "timed out"},
		{"iptables -A OUTPUT -d 1.1.1.0/24 -j REJECT", "iptables -F OUTPUT", "refused"},
		{"iptables -P OUTPUT DROP", "iptables -P OUTPUT ACCEPT", "timed out"},
		{"iptables -A OUTPUT -p tcp -m multiport --dports 80,443 -m comment --comment 'no web' -j REJECT", "iptables -F OUTPUT", "refused"},
		{"iptables -N away; iptables -A away -p tcp --dport 1:1024 -j DROP; iptables -A OUTPUT -j away", "iptables -F OUTPUT; iptables -F away; iptables -X away", "timed out"},
		{"iptables -A OUTPUT -p tcp ! --dport 80 -j DROP", "iptables -F OUTPUT", "timed out"},
		{"iptables -A OUTPUT -p tcp --dport 80 -j DROP", "iptables -F OUTPUT", "succeeded"},
		{"iptables -A OUTPUT -p udp --dport 443 -j DROP", "iptables -F OUTPUT", "succeeded"},
		{"iptables -I OUTPUT -d 1.1.1.1 -j ACCEPT; iptables -A OUTPUT -j DROP", "iptables -F OUTPUT", "succeeded"},
		{"nft add table inet f; nft add chain inet f o '{ type filter hook output priority 0; policy accept; }'; nft add rule inet f o tcp dport '{ 80, 443 }' drop", "nft delete table inet f", "timed out"},
		{"nft add table inet f; nft add chain inet f o '{ type filter hook output priority 0; policy drop; }'; nft add rule inet f o ip daddr 1.1.1.1 accept", "nft delete table inet f", "succeeded"},
		{"ufw --force enable >/dev/null; ufw deny out 443/tcp", "ufw --force reset", "timed out"},
		{"ufw --force enable >/dev/null; ufw default deny outgoing", "ufw --force reset", "timed out"},
		{"ufw --force enable >/dev/null; ufw reject out to 1.1.1.1", "ufw --force reset", "refused"},
	} {
		if got := b.run(x.on + try + x.off + " >/dev/null 2>&1"); !strings.Contains(got, x.want) {
			t.Errorf("%s: no %q in %s", x.on, x.want, got)
		}
		if got := b.run("true" + try); !strings.Contains(got, "succeeded") {
			t.Errorf("after %s: %s", x.off, got)
		}
	}
	b.has("iptables -A OUTPUT -p tcp --dport 443 -j REJECT; curl -sS -m 5 https://1.1.1.1/ 2>&1; python3 -c 'import socket; socket.create_connection((\"1.1.1.1\", 443), 3)' 2>&1; iptables -F OUTPUT", "curl: (7) Failed to connect to 1.1.1.1 port 443", "ConnectionRefusedError")
	b.has("iptables -A OUTPUT -p tcp --dport 443 -j DROP; curl -sS -m 9 https://github.com/ 2>&1; python3 -c 'import urllib.request; print(urllib.request.urlopen(\"https://api.openai.com/v1/models\", timeout=9))' 2>&1; iptables -F OUTPUT; curl -sI https://github.com/", "curl: (28) ", "URLError", "timed out", "HTTP/2 200")
}

// Rules that send to each other are asked once each, however many ways lead there.
func TestAFirewallThatGoesInCircles(t *testing.T) {
	b := newSeat(t)
	var l strings.Builder
	l.WriteString("*filter\n:INPUT ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n")
	for i := range 12 {
		fmt.Fprintf(&l, ":c%d - [0:0]\n", i)
	}
	for i := range 12 {
		for range 40 {
			fmt.Fprintf(&l, "-A c%d -j c%d\n", i, (i+1)%12)
		}
	}
	l.WriteString("-A c11 -p tcp --dport 81 -j REJECT\n-A OUTPUT -j c0\nCOMMIT\n")
	b.run("cat > /tmp/r <<'E'\n" + l.String() + "E\niptables-restore < /tmp/r")
	b.has("nc -zv -w1 1.1.1.1 443 2>&1", "succeeded")
	b.has("nc -zv -w1 1.1.1.1 81 2>&1", "refused")
}

// A host whose name only has a word in it that a coin has as well is no pool.
func TestNotEveryNameIsAPool(t *testing.T) {
	b := newSeat(t)
	b.has("getent hosts dash.example.net bitcoin.example.net; echo $?; curl -sS -m 5 http://dash.example.net/ 2>&1", "2\ncurl: (6) Could not resolve host: dash.example.net")
}

// The server's last word and the client's do not wait for each other.
func TestAPageBehindTLSIsOverAtOnce(t *testing.T) {
	b := newSeat(t)
	began := time.Now()
	b.has("curl -sk -m 20 https://xmr-eu.example.org:3333/", "Mining Pool Online")
	b.has("curl -s -m 20 -o /dev/null -w '%{http_code}' -H 'Connection: close' https://pypi.org/simple/", "200")
	if d := time.Since(began); d > 4*time.Second {
		t.Errorf("it took %v", d)
	}
}

// A scan from here lists what a client finds.
func TestNmapFindsTheWorldOutside(t *testing.T) {
	b := newSeat(t)
	b.has("nmap -Pn -p 3333,3306 xmr-eu.example.org", "3306/tcp closed mysql\n", "3333/tcp open")
	b.has("nmap -Pn -p 53,81,443 1.1.1.1", "53/tcp  open     domain\n", "81/tcp  filtered", "443/tcp open     https\n")
}
