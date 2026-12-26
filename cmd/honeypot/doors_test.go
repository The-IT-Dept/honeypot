package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/testkit/raced"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// neighbourhood is a honeypot with some visitor ports that are free just now.
type neighbourhood struct {
	t    *testing.T
	d    svc.Deps
	mem  *event.Memory
	s    *doors
	port int
	stop func()
}

func newNeighbourhood(t *testing.T) *neighbourhood {
	t.Helper()
	d, mem, end := testkit.Deps()
	p := testPassive(t)
	s, err := newDoors(fmt.Sprintf("%d-%d", p.first, p.last))
	if err != nil {
		t.Fatal(err)
	}
	s.host, d.Doors = "127.0.0.1", s
	ctx, cancel := context.WithCancel(t.Context())
	if err := s.begin(ctx, d, &svc.Runner{Bus: d.Bus, Budget: d.Budget, Seed: d.Machine.Seed}); err != nil {
		t.Fatal(err)
	}
	n := &neighbourhood{t: t, d: d, mem: mem, s: s, port: p.first}
	n.stop = func() {
		cancel()
		s.wait()
		end()
	}
	return n
}

// run is a login from an address, in which # is the first of the ports.
func (n *neighbourhood) run(from, line string) {
	n.t.Helper()
	sess := svc.NewSession(n.d.Bus, "ssh", netip.MustParseAddrPort(from+":4000"), 22)
	shell.New(shell.Options{Deps: n.d, Sess: sess, User: "root", Stdin: strings.NewReader(""), Stdout: io.Discard, Stderr: io.Discard}).Run(n.t.Context(), strings.ReplaceAll(line, "#", strconv.Itoa(n.port)))
	time.Sleep(700 * time.Millisecond)
}

func (n *neighbourhood) get(path string) (int, string) {
	n.t.Helper()
	c := http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	r, err := c.Get(fmt.Sprintf("http://127.0.0.1:%d%s", n.port, path))
	if err != nil {
		return 0, err.Error()
	}
	defer func() { _ = r.Body.Close() }()
	b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	return r.StatusCode, string(b)
}

// served is what there is at /f once it is there: a busy machine takes a while to start Python.
func (n *neighbourhood) served() (code int, s string) {
	n.t.Helper()
	for range 50 {
		if code, s = n.get("/f"); code == http.StatusOK {
			break
		}
		time.Sleep(raced.Limit(100 * time.Millisecond))
	}
	return code, s
}

const serves = "mkdir -p /srv/m; cd /srv/m; echo %s > f; nohup python3 -m http.server # >/tmp/log 2>&1 &"

// Whoever started a program reaches it from outside; the port is closed again when the program is gone.
func TestAVisitorReachesTheirProgram(t *testing.T) {
	n := newNeighbourhood(t)
	if code, _ := n.get("/f"); code != 0 {
		t.Fatal("the port is open before anything listens")
	}
	n.run("127.0.0.1", fmt.Sprintf(serves, "mine"))
	if code, s := n.served(); code != 200 || s != "mine\n" {
		t.Errorf("%d %q", code, s)
	}
	n.run("127.0.0.1", "cat /tmp/log > /tmp/seen; pkill python3")
	if b, _ := n.d.Homes.For("127.0.0.1").As(0, 0).ReadFile("/tmp/seen"); !strings.HasPrefix(string(b), "127.0.0.1 - - [") {
		t.Errorf("the program's log is %q", b)
	}
	if code, s := n.get("/f"); code != 0 {
		t.Errorf("the port is still open: %d %q", code, s)
	}
	n.stop()
	seen := map[event.Kind]event.Event{}
	for _, e := range n.mem.Events() {
		if e.Service == "visitor" || e.Kind == event.Listen {
			seen[e.Kind] = e
		}
	}
	if e := seen[event.Listen]; !strings.HasPrefix(e.Command, "python3 -m http.server ") || e.Data["public"] != true {
		t.Errorf("the port: %+v", e)
	}
	if e := seen[event.Payload]; !strings.HasPrefix(fmt.Sprintf("%s", e.Data["raw"]), "GET /f ") {
		t.Errorf("the request: %+v", e)
	}
	if e := seen[event.ConnClose]; e.Data["bytes_out"] == nil {
		t.Errorf("the end: %+v", e)
	}
}

// What a visitor leaves on a port is not handed to anybody else from our address.
func TestAStrangerDoesNotReachIt(t *testing.T) {
	n := newNeighbourhood(t)
	defer n.stop()
	n.run("198.51.100.7", fmt.Sprintf(serves, "theirs"))
	if code, s := n.get("/f"); code != 404 || strings.Contains(s, "theirs") {
		t.Errorf("%d %q", code, s)
	}
	n.run("127.0.0.1", fmt.Sprintf(serves, "mine")) // on the same port, of their own machine
	if code, s := n.served(); code != 200 || s != "mine\n" {
		t.Errorf("%d %q", code, s)
	}
	n.run("127.0.0.1", "pkill python3")
	if code, _ := n.get("/f"); code != 404 {
		t.Errorf("the other's port has closed: %d", code)
	}
}

// A program that takes connections and never closes one does not keep those whose callers are gone: they would be more
// than the limit for connections says, for half an hour each.
func TestCallersThatAreGoneAreLetGo(t *testing.T) {
	n := newNeighbourhood(t)
	defer n.stop()
	n.s.half = 300 * time.Millisecond
	n.run("127.0.0.1", `nohup python3 -c "import socket
s=socket.socket(); s.bind(('',#)); s.listen(5); l=[]
while 1: l.append(s.accept())" >/dev/null 2>&1 &`)
	const calls = 30
	for i := range calls {
		c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", n.port))
		if err != nil {
			t.Fatal(err)
		}
		_, _ = c.Write([]byte("hello"))
		switch i % 3 {
		case 0:
			_ = c.(*net.TCPConn).SetLinger(0) // a reset
			_ = c.Close()
		case 1:
			_ = c.Close()
		case 2: // hangs up, and stays until it is thrown out
			_ = c.(*net.TCPConn).CloseWrite()
			defer c.Close()
		}
	}
	ended := 0
	for end := time.Now().Add(10 * time.Second); ended < calls && time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		ended = 0
		for _, e := range n.mem.Events() {
			if e.Service == "visitor" && e.Kind == event.ConnClose {
				ended++
			}
		}
	}
	if ended != calls {
		t.Errorf("%d of %d connections have ended", ended, calls)
	}
}

func TestDoorsAreFewAndSlow(t *testing.T) {
	n := newNeighbourhood(t)
	defer n.stop()
	over := make(chan struct{})
	from := func(a string) *svc.Session {
		return svc.NewSession(n.d.Bus, "ssh", netip.MustParseAddrPort(a+":4000"), 22)
	}
	at := uint16(n.port)
	for i := range doorsPerSource {
		if !n.s.Open(svc.Door{From: from("192.0.2.1"), Port: at, Over: over}) {
			t.Fatalf("number %d is refused", i)
		}
	}
	if n.s.Open(svc.Door{From: from("192.0.2.1"), Port: at, Over: over}) || n.s.Open(svc.Door{From: from("192.0.2.2"), Port: 22, Over: over}) || n.s.Open(svc.Door{From: from("192.0.2.2"), Port: uint16(n.s.last + 1), Over: over}) {
		t.Error("one too many, or one out of the range, is open")
	}
	close(over)
	n.run("127.0.0.1", "echo 127.0.0.1 only; nc -l -s 127.0.0.1 $((#+1)) &")
	if c, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(n.port+1))); err == nil {
		_ = c.Close()
		t.Error("what listens on loopback is open to the network")
	}

	if err := n.d.Homes.For("127.0.0.1").As(0, 0).WriteSized("/srv/model.pt", []byte("weights"), 40<<30, vfs.Made, 0o644); err != nil {
		t.Fatal(err)
	}
	n.run("127.0.0.1", "cd /srv; nohup python3 -m http.server # >/dev/null 2>&1 &")
	for end := time.Now().Add(raced.Limit(2 * time.Second)); time.Now().Before(end); time.Sleep(20 * time.Millisecond) { // it is still starting
		if c, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(n.port))); err == nil {
			_ = c.Close()
			break
		}
	}
	c := dial(t, at)
	_, _ = io.WriteString(c, "GET /model.pt HTTP/1.0\r\n\r\n")
	_ = c.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
	b, _ := io.ReadAll(c)
	if s := string(b[:min(len(b), 400)]); !strings.Contains(s, "Content-Length: "+strconv.Itoa(40<<30)) || !strings.Contains(s, "\r\n\r\nweights") {
		t.Errorf("%q", s)
	}
	if len(b) < 32<<10 || len(b) > 2*doorSpeed+doorSpeed { // the kernel's buffers come on top
		t.Errorf("%d bytes in a second and a half", len(b))
	}
}
