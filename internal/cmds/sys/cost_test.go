package sys

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/certs"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit/raced"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

// spent is the processor time that the process has used.
func spent() time.Duration {
	var u syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &u)
	return time.Duration(u.Utime.Nano() + u.Stime.Nano())
}

// siteAddrs are those of the neighbours and of the file server, as a list in Python.
func siteAddrs(b *seat) string {
	var l []string
	for _, h := range world.Peers(b.d.Machine) {
		l = append(l, fmt.Sprintf("%q", h.IP.String()))
	}
	_, nfs := world.StorageNet(b.d.Machine)
	return "[" + strings.Join(append(l, fmt.Sprintf("%q", nfs.String())), ", ") + "]"
}

// What people run on a machine that they have got into has to finish far within the limit of a line, also on a machine
// with one core that is five to twenty times slower than the one these limits were set on.
func TestOrdinaryProgramsAreCheap(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	sum := time.Duration(0)

	// The machine has searched the keys of its neighbours by the time that somebody comes: see world.Prepare.
	first := newSeat(t)
	for _, h := range world.Peers(first.d.Machine) {
		box.Peer(first.d, h.IP)
		certs.Of(world.Neighbour(first.d.Machine, h.IP), certs.Kubelet).Prepare(func() bool { return true })
	}
	first.stop()
	box.Forget(first.d)

	b := newSeat(t)
	b.run(`head -c 25000000 /dev/urandom > /tmp/lump; printf hidden_word >> /tmp/lump`)
	scan := `
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
hosts = ` + siteAddrs(b) + `
ports = [22, *range(8000, 8010), 5000, 5432, 9100, 9400, 10250, 10256]
def knock(at):
    s = socket.socket()
    s.settimeout(1)
    try:
        return s.connect_ex(at) == 0
    finally:
        s.close()
`
	for _, x := range []struct {
		name  string
		limit time.Duration // about four times what it takes
		src   string
		want  string
	}{
		{"a scan with one pool", 500 * time.Millisecond, scan + `
with ThreadPoolExecutor(64) as pool:
    jobs = {pool.submit(knock, (h, p)): (h, p) for h in hosts for p in ports}
    found = [jobs[j] for j in as_completed(jobs) if j.result()]
print(len(jobs), "asked", len([f for f in found if f[1] == 22]), "with ssh")
`, "187 asked 11 with ssh"},
		{"a scan with a pool for each machine", 400 * time.Millisecond, scan + `
n = 0
for h in hosts:
    with ThreadPoolExecutor(8) as pool:
        n += list(pool.map(lambda p: knock((h, p)), ports))[0]
print(n, "with ssh")
`, "11 with ssh"},
		{"a walk through the logs of kubelets", 2500 * time.Millisecond, `
import re, ssl, urllib.error, urllib.request
trust = ssl.create_default_context()
trust.check_hostname = False
trust.verify_mode = ssl.CERT_NONE
good = names = 0
for h in ` + siteAddrs(b) + `[:6]:
    for d in ["", "pods/", "containers/", "../../etc/", "../../root/", "../../home/"]:
        try:
            r = urllib.request.urlopen("https://%s:10250/logs/%s" % (h, d.replace("../", "..%2f")), timeout=6, context=trust)
            names += len(re.findall(rb'href="([^"]+)"', r.read(20000)))
            good += 1
        except urllib.error.HTTPError as e:
            good += 1
        except OSError as e:
            pass
print(good >= 30, names > 100)
`, "True True"},
		{"a search for streams in a large file", 1600 * time.Millisecond, `
import zlib
second = {b"\x01", b"\x5e", b"\x9c", b"\xda"}
at, base, tail = [], 0, b""
with open("/tmp/lump", "rb") as f:
    while True:
        b = f.read(262144)
        if not b:
            break
        d = tail + b
        near = d.find(b"\x78")
        while near >= 0:
            if d[near + 1:near + 2] in second:
                at.append(base + near)
            near = d.find(b"\x78", near + 1)
        tail = d[-1:]
        base += len(d) - 1
    for o in at:
        f.seek(o)
        z = zlib.decompressobj()
        try:
            z.decompress(f.read(65536))
        except zlib.error:
            pass
print(len(at) > 500)
`, "True"},
		{"a pattern over a large file", 400 * time.Millisecond, `
import re
word = re.compile(rb"hidden_word|BEGIN [A-Z ]*NOTE|refill|QX[0-9A-Za-z_\-]{20,}|ZZIA[0-9A-Z]{16}", re.I)
found = []
with open("/tmp/lump", "rb") as f:
    while True:
        b = f.read(262144)
        if not b:
            break
        found += word.findall(b)
print(found)
`, "[b'hidden_word']"},
		{"a search in the map of a large file", 300 * time.Millisecond, `
import mmap
with open("/tmp/lump", "rb") as f:
    whole = mmap.mmap(f.fileno(), 0, prot=mmap.PROT_READ)
    count, place = 0, whole.find(b"\x9c\x78")
    while place >= 0:
        count, place = count + 1, whole.find(b"\x9c\x78", place + 1)
    print(count > 100, len(whole) - whole.rfind(b"hidden_word"))
`, "True 11"},
	} {
		sum += b.cheap(x.name, "cat > /tmp/t.py <<'END'"+x.src+"END\npython3 /tmp/t.py", x.want, x.limit)
	}
	for _, x := range []struct {
		name  string
		limit time.Duration
		line  string
		want  string
	}{
		{"what thirty processes were given", 100 * time.Millisecond, `for n in $(ls /proc | grep '^[1-9]' | tail -30); do cat /proc/$n/comm; readlink /proc/$n/cwd; tr '\0' '\n' < /proc/$n/environ 2>/dev/null | grep -iE 'word|note|mail|path|home|lang|shell' | cut -c1-200 | head -25; done | grep -c /`, ""},
		{"what every process was given", 300 * time.Millisecond, `cd /proc; for n in [1-9]*; do if tr '\0' '\n' < $n/environ 2>/dev/null | grep -iE 'NOTE|PATH' >/dev/null; then echo "$(cat $n/comm) has one"; fi; done | grep -c sshd`, ""},
		{"a grep through the usual directories", 600 * time.Millisecond, `grep -rIl 'hidden_word\|nologin' /etc /home /opt /root /srv /var/log 2>/dev/null`, "/etc/passwd"},
		{"a find by name", 200 * time.Millisecond, `find / -maxdepth 3 -iname '*PASSWD*' 2>/dev/null`, "/etc/passwd"},
	} {
		sum += b.cheap(x.name, x.line, x.want, x.limit)
	}
	if all := raced.Limit(4 * time.Second); sum > all {
		t.Errorf("all of them took %v of processor time, want under %v", sum, all)
	}
}

// cheap runs a line and returns the processor time that it took.
func (b *seat) cheap(name, line, want string, limit time.Duration) time.Duration {
	b.t.Helper()
	runtime.GC() // what the one before left is not this one's
	at, cpu := time.Now(), spent()
	out, st := b.in(strings.NewReader(""), raced.Limit(time.Minute), line)
	d := spent() - cpu
	b.t.Logf("%s: %v of processor time in %v", name, d.Round(time.Millisecond), time.Since(at).Round(time.Millisecond))
	if limit = raced.Limit(limit); d > limit {
		b.t.Errorf("%s took %v of processor time, want under %v", name, d, limit)
	}
	if st != 0 || !strings.Contains(out, want) {
		b.t.Errorf("%s: status %d and no %q in\n%s", name, st, want, clip(out, 2000))
	}
	return d
}

// A search through many small files does not take a new buffer for each of them.
func TestASearchReusesItsBuffer(t *testing.T) {
	b := newSeat(t)
	b.run(`mkdir /tmp/many; for i in $(seq 400); do echo $i > /tmp/many/$i; done`)
	taken := func(line string) uint64 {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		if out := b.run(line); !strings.Contains(out, "/tmp/many/399") {
			t.Errorf("%s: %s", line, out)
		}
		runtime.ReadMemStats(&after)
		return after.TotalAlloc - before.TotalAlloc
	}
	for _, line := range []string{"grep -r 399 /tmp/many", "head -n 1 /tmp/many/*"} {
		if n := taken(line); n > 50<<20 && !raced.On { // which throws some of what is kept away
			t.Errorf("%s took %d MB for 400 files", line, n>>20)
		}
	}
}

// Threads that take turns keep the place of their program in the line for the processor: else it stands in line at each of
// thousands of turns, and on a busy machine a second becomes a minute.
func TestThreadsGetTheirShareInACrowd(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	b := newSeat(t)
	ctx, stop := context.WithTimeout(context.Background(), raced.Limit(time.Minute))
	var others sync.WaitGroup
	defer others.Wait()
	defer stop()
	as := func(src, line string) string {
		var out bytes.Buffer
		s := shell.New(shell.Options{Deps: b.d, Sess: svc.NewSession(b.d.Bus, "ssh", netip.MustParseAddrPort(src+":4000"), 22), User: "root", Stdin: strings.NewReader(""), Stdout: &out, Stderr: &out})
		s.Run(ctx, line)
		return out.String()
	}
	for i := range 6 {
		others.Go(func() {
			as(fmt.Sprintf("198.51.%d.20", 100+i), "python3 -c 'import hashlib; b = bytes(200000)\nwhile True: hashlib.md5(b)'")
		})
	}
	b.run(`cat > /tmp/turns.py <<'END'
import sys, threading, time
def add():
    n = 0
    for i in range(400000): n += i * i % 7
at = time.time()
if len(sys.argv) > 1:
    l = [threading.Thread(target=add) for _ in range(2)]
    for x in l: x.start()
    for x in l: x.join()
else:
    add()
    add()
print(time.time() - at)
END
`)
	time.Sleep(100 * time.Millisecond)
	took := func(line string) time.Duration {
		at := time.Now()
		if out, st := b.in(strings.NewReader(""), raced.Limit(time.Minute), line); st != 0 {
			t.Errorf("%s: status %d, %s", line, st, out)
		}
		return time.Since(at)
	}
	one, two := took("python3 /tmp/turns.py"), took("python3 /tmp/turns.py threads")
	if t.Log(one, two); two > 4*one+raced.Limit(time.Second) {
		t.Errorf("it takes %v with threads, and %v without", two, one)
	}
}
