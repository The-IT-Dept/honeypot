package sys

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/testkit/raced"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

// A scan of the network does not make the machines on it, and finds what it would if they were there.
func TestAScanMakesNoMachine(t *testing.T) {
	b := newSeat(t)
	peers := world.Peers(b.d.Machine)
	var l []string
	for _, h := range peers {
		l = append(l, fmt.Sprintf("%q", h.IP.String()))
	}
	scan := `cat > /tmp/scan.py <<'END'
import socket
for h in [` + strings.Join(l, ", ") + `]:
    found = []
    for p in list(range(20, 24)) + [53, 80, 111, 139, 273, 443, 445, 623, 873, 1883, 2049, 2379, 3000, 3128, 3306, 4000, 5000, 5432, 6379, 6443, 6817, 6818, 8000, 8080, 8443, 8888, 9000, 9090, 9093, 9100, 9400, 10249, 10250, 10255, 10256, 10257, 10259, 11434]:
        s = socket.socket()
        s.settimeout(2)
        if (e := s.connect_ex((h, p))) != 111:
            found.append((p, e))
        s.close()
    print(h, found)
END
python3 /tmp/scan.py`
	before := b.run(scan)
	for _, h := range peers {
		if box.Made(b.d, h.IP) {
			t.Errorf("%s was made for a scan", h.Name)
		}
	}
	for _, h := range peers {
		box.Peer(b.d, h.IP)
	}
	if after := b.run(scan); after != before || strings.Count(before, "(22, 0)") != len(peers) {
		t.Errorf("before they were made\n%s\nand after\n%s", before, after)
	}
}

// The version of sshd is there at once, as those who go through a network for it give each machine a second, and it takes no
// machine. What comes after it is as if it had been there all along.
func TestTheVersionOfSSHTakesNoMachine(t *testing.T) {
	b := newSeat(t)
	ask := `cat > /tmp/versions.py <<'END'
import socket, sys
from concurrent.futures import ThreadPoolExecutor
def ask(h):
    with socket.create_connection((h, 22), 0.2) as s:
        l = [s.recv(100)]
        if len(sys.argv) > 1:
            s.settimeout(9)
            s.sendall(sys.argv[1].encode() + b"\r\n")
            l.append(s.makefile("rb").read(30)[:4]) # the length of a packet, or a complaint
        return l
with ThreadPoolExecutor(11) as pool:
    for r in pool.map(ask, ` + siteAddrs(b) + `):
        print(*r)
END
python3 /tmp/versions.py`
	want := strings.Repeat("b'SSH-2.0-"+world.OpenSSH(b.d.Machine)+"\\r\\n'\n", 11)
	if out := b.run(ask); out != want {
		t.Errorf("%s", out)
	}
	peers := world.Peers(b.d.Machine)
	for _, h := range peers {
		if box.Made(b.d, h.IP) {
			t.Errorf("%s was made for its version", h.Name)
		}
	}
	for _, say := range []string{"no-such-thing", "SSH-2.0-Test_1"} {
		box.Forget(b.d)
		before := b.run("python3 /tmp/versions.py " + say)
		if after := b.run("python3 /tmp/versions.py " + say); !box.Made(b.d, peers[0].IP) || before != after || strings.Count(before, "SSH-2.0-") != 11 || strings.Contains(before, "b''") {
			t.Errorf("%s: the first time\n%s\nand the second\n%s", say, before, after)
		}
	}
}

// The rsync daemon begins as well.
func TestTheGreetingOfRsyncTakesNoMachine(t *testing.T) {
	b := newSeat(t)
	a := world.Peers(b.d.Machine)[world.Storage].IP
	b.wants(fmt.Sprintf(`python3 -c "import socket; s = socket.create_connection(('%s', 873), 0.2); print(s.recv(100))"`, a), "b'"+strings.TrimSuffix(world.RsyncGreeting, "\n")+"\\n'\n")
	if box.Made(b.d, a) {
		t.Error("the file server was made for its greeting")
	}
}

// Whoever says something to one gets an answer from it, and so does whoever waits for it to begin.
func TestAMachineIsMadeForWhoeverTalksToIt(t *testing.T) {
	b := newSeat(t)
	peers := world.Peers(b.d.Machine)
	for i, x := range map[int]struct{ line, want string }{
		2:             {"printf 'GET / HTTP/1.0\\r\\n\\r\\n' | nc -w 3 %s 9100", "Node Exporter"},
		0:             {"python3 -c \"import socket; s = socket.create_connection(('%s', 10250), 5); s.sendall(b'GET / HTTP/1.0\\r\\n\\r\\n'); print(s.recv(100))\"", "b'HTTP/1.0 400"},
		1:             {"curl -sk https://%s:10250/healthz", "ok"},
		world.Storage: {"sleep 0.5 | nc -w 1 %s 9000", ""}, // which says nothing, but could
	} {
		a := peers[i].IP
		out := b.run(fmt.Sprintf(x.line, a))
		for end := time.Now().Add(raced.Limit(5 * time.Second)); !box.Made(b.d, a) && time.Now().Before(end); { // one that said nothing has not waited for it
			time.Sleep(10 * time.Millisecond)
		}
		if !strings.Contains(out, x.want) || !box.Made(b.d, a) {
			t.Errorf("%s gave %q, made: %v", x.line, out, box.Made(b.d, a))
		}
	}
}

// What a program had written when it was killed has arrived, and what Python still had in its buffer has not.
func TestWhatAKilledProgramHadWritten(t *testing.T) {
	b := newSeat(t)
	const program = `cat > /tmp/slow.py <<'END'
import os
print("one", flush=True)
os.write(1, b"two\n")
print("three")
while True:
    pass
END
`
	for line, want := range map[string]string{
		"timeout -s KILL 0.5 python3 /tmp/slow.py | cat":                    "one\ntwo\n",
		"timeout -s KILL 0.5 python3 -u /tmp/slow.py | cat":                 "one\ntwo\nthree\n",
		"timeout -s KILL 0.5 python3 /tmp/slow.py > /tmp/out; cat /tmp/out": "one\ntwo\n",
	} {
		if out := b.run(program + line); !strings.HasPrefix(out, want) || strings.Contains(want, "three") != strings.Contains(out, "three") {
			t.Errorf("%s: %q, want %q", line, out, want)
		}
	}
}
