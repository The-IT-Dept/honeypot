package core

import (
	"context"
	"io"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
)

// What these programs share, among their threads, with their children or with the programs of other visitors, once raced.
// Some of these were maps, for which Go ends the whole honeypot. They say more under -race.
func TestProgramsShareSafely(t *testing.T) {
	for name, c := range map[string]struct{ file, src, want string }{
		"an epoll, a directory and a stream after fork": {"x.c", `#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <dirent.h>
#include <sys/epoll.h>
#include <sys/wait.h>
int main(void) {
	int e = epoll_create1(0), p[2], i; struct epoll_event v = {EPOLLIN}, l[8];
	DIR *d = opendir("/etc");
	pipe(p);
	int child = fork();
	for (i = 0; i < 1500; i++) {
		int f = dup(p[0]);
		epoll_ctl(e, EPOLL_CTL_ADD, f, &v);
		epoll_wait(e, l, 8, 0);
		epoll_ctl(e, EPOLL_CTL_DEL, f, &v);
		if (!readdir(d)) rewinddir(d);
		arc4random();
		close(f);
	}
	if (!child) return 0;
	wait(0);
	puts("done");
}`, "done\n"},
		"a stream that threads print to": {"x.c", `#include <stdio.h>
#include <pthread.h>
void *f(void *a) { for (int i = 0; i < 400; i++) printf("%d line\n", i); return 0; }
int main(void) {
	pthread_t t[4];
	for (int i = 0; i < 4; i++) pthread_create(t + i, 0, f, 0);
	for (int i = 0; i < 4; i++) pthread_join(t[i], 0);
	return 0;
}`, "13960\n"},
		"what a child has a copy of": {"x.py", `import os, zlib, hashlib, re, mmap, select, ssl, struct, functools, resource, gc, sys
import xml.parsers.expat as X
d = zlib.compress(b"".join(b"%d" % i for i in range(9000)))
z = zlib.decompressobj(); first = z.decompress(d[:3000])
k = zlib.compressobj(); k.compress(b"x" * 100)
h = hashlib.sha256(b"a"); s = hashlib.shake_128(b"a"); j = hashlib.new("md5-sha1", b"a")
p = X.ParserCreate(namespace_separator=" "); p.Parse("<!DOCTYPE a [<!ENTITY e 'v'>]><a xmlns='u'>", False)
sc = re.compile("(a)|b").scanner("ab" * 500)
m = mmap.mmap(-1, 4096); v = memoryview(m)
r, w = os.pipe(); po = select.poll(); po.register(r, 1); ep = select.epoll()
i, o = ssl.MemoryBIO(), ssl.MemoryBIO(); tls = ssl.create_default_context().wrap_bio(i, o, server_hostname="a.example")
try: tls.do_handshake()
except ssl.SSLWantReadError: pass
def order(a, b): order.calls += 1; return a - b
order.calls = 0
key = functools.cmp_to_key(order)
def work(n):
    assert first + z.decompress(d[3000:]) == zlib.decompress(d)
    assert zlib.decompress(k.flush()) == b"x" * 100
    for e in range(60):
        h.update(b"q"); s.update(b"q"); j.update(b"q")
        p.Parse("<b>&e;</b>", False); sc.search()
        m.seek(0); m.write(b"%d" % n); m[8:12] = b"abcd"; v[20:24] = b"wxyz"; bytes(v[:30]); struct.pack_into("<I", m, 40, e)
        q, x = os.pipe(); po.register(q, 1); po.unregister(q); ep.register(q, 1); ep.unregister(q); os.close(q); os.close(x)
        i.write(b"z"); o.read(2); sorted([3, 1, 2], key=key)
        resource.setrlimit(resource.RLIMIT_NOFILE, (500 + e, 1024)); gc.set_threshold(e)
    assert h.digest() == hashlib.sha256(b"a" + b"q" * 60).digest()
    assert order.calls == 240, order.calls
kids = []
for n in range(2):
    c = os.fork()
    if not c:
        try: work(n)
        except BaseException as e: print(repr(e), flush=True); os._exit(1)
        os._exit(0)
    kids.append(c)
work(7)
print([os.waitpid(c, 0)[1] for c in kids])`, "[0, 0]\n"},
		"a file of bzip2 that is half read": {"x.py", `import os, bz2
packed = bz2.compress(b"b" * 5000); y = bz2.BZ2Decompressor(); y.decompress(packed[:20])
c = os.fork()
ok = y.decompress(packed[20:]) == b"b" * 5000
if not c: os._exit(ok)
print(ok, os.waitpid(c, 0)[1] >> 8)`, "True 1\n"},
		"arrays after fork": {"x.py", `import os
import numpy as np
one = np.arange(4.0); big = np.zeros((900, 900)); big[1, 1] = 5; late = np.broadcast_to(one[:1], (900, 900)) + big
one[0] = 100
c = os.fork()
for i in range(300):
    one[0] = i; big[i, 0] = i; float(late[5, 5]); float(big[3, 0])
if not c: os._exit(int(late[5, 5]) + int(big[1, 1]))
print(os.waitpid(c, 0)[1] >> 8, float(late[1, 1]))`, "5 5.0\n"},
		"a timer that is due at once": {"x.py", `import signal, time
n = 0
def f(*a):
    global n
    n += 1
signal.signal(signal.SIGALRM, f)
for i in range(150): signal.setitimer(signal.ITIMER_REAL, 1e-9, 1e-3); time.sleep(0.0005)
signal.setitimer(signal.ITIMER_REAL, 0)
print(n > 0)`, "True\n"},
		"threads that unpack while the program ends": {"x.py", `import threading, zlib, time, sys
sys.setswitchinterval(1e-6)
d = zlib.compress(b"".join(b"%d" % i for i in range(60000)))
def f():
    while True:
        o = zlib.decompressobj()
        for i in range(0, len(d), 500): o.decompress(d[i:i + 500])
for i in range(4): threading.Thread(target=f, daemon=True).start()
time.sleep(0.2)
print("done")`, "done\n"},
		"descriptors of threads": {"x.py", `import os, threading, socket, fcntl
a, b = socket.socketpair(); r, w = os.pipe(); u = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(2)]
text = open("/proc/self/status", "rb", 0)
buf = bytearray(b"x" * 100)
def f(n):
    for i in range(200):
        os.set_blocking(r, i % 2 == 0); os.set_blocking(w, False); fcntl.fcntl(r, fcntl.F_GETFL)
        try: os.read(r, 10)
        except BlockingIOError: pass
        try: os.write(w, b"y")
        except BlockingIOError: pass
        buf[i % 100] = n; a.send(buf); b.recv(100)
        u[n % 2].connect(("127.0.0.1", 9)); u[n % 2].send(b"z")
        text.seek(0); text.read(20)
for i in range(9): os.write(w, b"y" * 9)
t = [threading.Thread(target=f, args=(i,)) for i in range(4)]
[x.start() for x in t]; [x.join() for x in t]
print("done")`, "done\n"},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBox(t)
			_ = b.sys().FS.WriteFile("/tmp/"+c.file, []byte(c.src), 0o644)
			run := "python3 x.py"
			if strings.HasSuffix(c.file, ".c") {
				run = "gcc -w -o x x.c -lpthread && ./x"
			}
			if strings.Contains(c.src, "pthread_create") {
				run += " | wc -c"
			}
			if out, _ := b.as("root", "cd /tmp && "+run); out != c.want {
				t.Errorf("%q, want %q", out, c.want)
			}
		})
	}
}

// All programs have the same modules of Go's, but not what a program may change in them.
func TestProgramsShareNoModules(t *testing.T) {
	const src = `import os, unicodedata, _multiprocessing, pyexpat, resource
for i in range(300):
    for d in (os.confstr_names, os.pathconf_names, _multiprocessing.flags, vars(pyexpat.errors), vars(pyexpat.model), vars(unicodedata.ucd_3_2_0)):
        assert "mine" not in d or i, "another's"
        d["mine"] = i; d["n%d" % i] = i
print("ok")`
	var all sync.WaitGroup
	for range 3 {
		b := newBox(t)
		_ = b.sys().FS.WriteFile("/tmp/x.py", []byte(src), 0o644)
		all.Go(func() {
			if out, _ := b.as("root", "python3 /tmp/x.py"); out != "ok\n" {
				t.Errorf("%q", out)
			}
		})
	}
	all.Wait()
}

// The threads that a cell leaves behind are over before the next one goes on in another process, and before anybody
// weighs what the kernel holds.
func TestCellsWaitForTheirThreads(t *testing.T) {
	b := newBox(t)
	k := &Kernel{}
	defer k.Drop()
	sess := svc.NewSession(b.d.Bus, "http", netip.MustParseAddrPort("198.51.100.7:40000"), 80)
	for i, src := range []string{"import threading, os\nl = {}\ndef f():\n    n = 0\n    while True: n += 1; l[n % 500] = [n]; os.getcwd()\nfor i in range(4): threading.Thread(target=f, daemon=True).start()", "len(l) > 0", "import _thread; _thread._count()"} {
		c := &Cell{Src: src, Name: "In[1]"}
		sh := shell.New(shell.Options{Deps: b.d, Sess: sess, User: "root", Stdin: strings.NewReader(""), Stdout: io.Discard, Stderr: io.Discard})
		sh.Run(k.Run(context.Background(), c), KernelLine("x"))
		if c.Bad != nil {
			t.Fatalf("%s: %+v", src, c.Bad)
		}
		if want := []string{"", "True", "0"}[i]; want != "" && (len(c.Value) == 0 || c.Value[0].Data != want) {
			t.Errorf("%s: %+v, want %s", src, c.Value, want)
		}
	}
}

// What a cell raised is told of even where the telling fails, and the kernel goes on.
func TestACellWhoseFaultCannotBeTold(t *testing.T) {
	b := newBox(t)
	k := &Kernel{}
	defer k.Drop()
	sess := svc.NewSession(b.d.Bus, "http", netip.MustParseAddrPort("198.51.100.7:40000"), 80)
	for src, want := range map[string]string{"class K:\n    def __repr__(s): 1 / 0\nraise KeyError(K())": "KeyError", "1 / 0": "ZeroDivisionError"} {
		c := &Cell{Src: src, Name: "In[1]"}
		sh := shell.New(shell.Options{Deps: b.d, Sess: sess, User: "root", Stdin: strings.NewReader(""), Stdout: io.Discard, Stderr: io.Discard})
		if sh.Run(k.Run(context.Background(), c), KernelLine("x")); c.Bad == nil || c.Bad.Name != want {
			t.Errorf("%s: %+v, want %s", src, c.Bad, want)
		}
	}
}

// A child closes its own descriptors, not those of its parent.
func TestAChildKeepsOffItsParent(t *testing.T) {
	b := newBox(t)
	_ = b.sys().FS.WriteFile("/tmp/x.py", []byte(`import os, socket, gc, time
a, b = socket.socketpair()
for i in range(6):
    if not os.fork(): del a, b; time.sleep(0.05); os._exit(0)
for i in range(6): os.wait()
time.sleep(0.5); print("collect", flush=True); time.sleep(0.5)
a.send(b"still here"); print(b.recv(20))`), 0o644)
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			select {
			case <-stop:
				return
			case <-time.After(50 * time.Millisecond):
				runtime.GC()
			}
		}
	}()
	b.want("python3 /tmp/x.py", "collect\nb'still here'\n")
}

// What a program had goes with it, however it ends.
func TestNothingOutlivesAProgram(t *testing.T) {
	b := newBox(t)
	const src = "import zlib, os, signal\nl = [zlib.decompressobj() for i in range(20)]\nfor x in l: x.decompress(zlib.compress(b'abc' * 9000)[:20])\n"
	b.want("python3 -c 'print(1)'", "1\n")
	was := runtime.NumGoroutine()
	for _, end := range []string{"os._exit(0)", "os.kill(os.getpid(), signal.SIGKILL)\nwhile True: pass"} {
		_ = b.sys().FS.WriteFile("/tmp/x.py", []byte(src+end), 0o644)
		b.as("root", "python3 /tmp/x.py")
	}
	for end := time.Now().Add(5 * time.Second); runtime.NumGoroutine() > was+10; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%d goroutines, and %d before", runtime.NumGoroutine(), was)
		}
	}
}
