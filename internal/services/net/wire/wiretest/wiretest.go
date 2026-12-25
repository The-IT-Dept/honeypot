// Package wiretest drives a service over a socket in tests.
package wiretest

import (
	"bytes"
	"context"
	"encoding/hex"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	_ "github.com/the-it-dept/honeypot/internal/cmds/core" // the commands attackers run
	_ "github.com/the-it-dept/honeypot/internal/cmds/sys"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/testkit/bomb"
)

// Client is one connection to a service.
type Client struct {
	net.Conn
	T    testing.TB
	log  *event.Memory
	wait func()
}

// Make builds the service with some options, given as names and values.
func Make(t testing.TB, f svc.Factory, options ...string) any {
	t.Helper()
	d, _, stop := testkit.Deps()
	t.Cleanup(stop)
	for i := 0; i+1 < len(options); i += 2 {
		d.Options[options[i]] = options[i+1]
	}
	return With(t, f, d)
}

// With is Make with your own dependencies.
func With(t testing.TB, f svc.Factory, d svc.Deps) any {
	t.Helper()
	s, err := f(d)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// Dial connects to s.
func Dial(t testing.TB, s any, name string) *Client {
	t.Helper()
	nc, log, wait := svc.ServeTest(s.(svc.Service), name)
	_ = nc.SetDeadline(time.Now().Add(20 * time.Second))
	return &Client{Conn: nc, T: t, log: log, wait: wait}
}

// Send writes a string.
func (c *Client) Send(s string) {
	c.T.Helper()
	if _, err := io.WriteString(c, s); err != nil {
		c.T.Fatal(err)
	}
}

// Hex writes bytes given in hexadecimal. Spaces and bars are ignored.
func (c *Client) Hex(s string) { c.T.Helper(); c.Send(string(Hex(s))) }

// Hex decodes hexadecimal with spaces and bars in it.
func Hex(s string) []byte {
	b, err := hex.DecodeString(strings.NewReplacer(" ", "", "|", "", "\n", "", "\t", "").Replace(s))
	if err != nil {
		panic(err)
	}
	return b
}

// Read reads exactly n bytes.
func (c *Client) Read(n int) []byte {
	c.T.Helper()
	b := make([]byte, n)
	k, err := io.ReadFull(c.Conn, b)
	if err != nil {
		c.T.Fatalf("read %d of %d bytes (%q): %v", k, n, b[:k], err)
	}
	return b
}

// Until reads up to and including end.
func (c *Client) Until(end string) string {
	c.T.Helper()
	var b []byte
	one := make([]byte, 1)
	for !bytes.HasSuffix(b, []byte(end)) {
		if _, err := c.Conn.Read(one); err != nil {
			c.T.Fatalf("waiting for %q: %v after %q", end, err, b)
		}
		b = append(b, one[0])
	}
	return string(b)
}

// Ask sends a request and wants exactly this answer.
func (c *Client) Ask(send, want string) {
	c.T.Helper()
	c.Send(send)
	b := make([]byte, len(want))
	n, err := io.ReadFull(c.Conn, b)
	if string(b[:n]) != want {
		c.T.Fatalf("sent %q\n got %q (%v)\nwant %q", send, b[:n], err, want)
	}
}

// All reads until the service hangs up.
func (c *Client) All() string {
	c.T.Helper()
	b, _ := io.ReadAll(c.Conn)
	return string(b)
}

// End hangs up and returns what was recorded.
func (c *Client) End() []event.Event {
	c.T.Helper()
	_ = c.Close()
	c.wait()
	for _, e := range c.log.Events(event.Internal) {
		c.T.Errorf("the service panicked: %v\n%v", e.Data["panic"], e.Data["stack"])
	}
	return c.log.Events()
}

// Find returns the first event of a kind that ok accepts (nil accepts any), and fails the test if there is none.
func Find(t testing.TB, l []event.Event, k event.Kind, ok func(event.Event) bool) event.Event {
	t.Helper()
	for _, e := range l {
		if e.Kind == k && (ok == nil || ok(e)) {
			return e
		}
	}
	t.Fatalf("no such %s event in %+v", k, l)
	return event.Event{}
}

// Login wants a credential to have been recorded.
func Login(t testing.TB, l []event.Event, user, password string) event.Event {
	t.Helper()
	return Find(t, l, event.Login, func(e event.Event) bool { return e.User == user && e.Password == password })
}

// Packet sends one datagram and applies the runner's rule that a reply is no larger than what asked for it.
func Packet(t testing.TB, s any, data []byte) (reply []byte, log []event.Event) {
	t.Helper()
	return Reply(t, s, data, len(data))
}

// Reply sends one datagram, with so much room for the answer.
func Reply(t testing.TB, s any, data []byte, room int) (reply []byte, log []event.Event) {
	t.Helper()
	mem := &event.Memory{}
	bus := event.NewBus("test", mem)
	sess := svc.NewSession(bus, "udp", netip.MustParseAddrPort("198.51.100.7:4000"), 1)
	reply = s.(svc.PacketService).Packet(context.Background(), &svc.Packet{Sess: sess, Data: data, Room: room})
	if len(reply) > room {
		t.Errorf("a reply of %d bytes where there is room for %d", len(reply), room)
	}
	bus.Close()
	return reply, mem.Events()
}

// background starts a goroutine as the rest of the honeypot must.
func background(f func()) { starter.Go(f) }

var starter = svc.NewSession(event.NewBus(""), "test", netip.AddrPort{}, 0)

// Junk throws hostile input at a stream service and wants it to hang up by itself, or when the client does, without a
// panic.
func Junk(t *testing.T, s any, more ...string) {
	t.Helper()
	for _, in := range append([]string{"", "\n", "\r\n\r\n", strings.Repeat("\xff", 9000), strings.Repeat("\x00", 9000), strings.Repeat("A", 300_000), "GET / HTTP/1.1\r\nHost: x\r\n\r\n", "\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03", "\x03\x00\x00\x13\x0e\xe0"}, more...) {
		c := Dial(t, s, "junk")
		c.T = t
		done := make(chan struct{})
		background(func() { defer close(done); _, _ = io.Copy(io.Discard, c.Conn) })
		_, _ = io.WriteString(c, in)
		if tc, ok := c.Conn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		select {
		case <-done:
		case <-time.After(15 * time.Second):
			t.Errorf("still talking 15 s after %q", in[:min(len(in), 40)])
		}
		c.End()
	}
}

// Bomb sends something that asks for a great deal of memory or time, leaves soon after, and holds the service to its
// limits.
func Bomb(t *testing.T, s any, what string, send ...string) {
	t.Helper()
	bomb.Run(t, what, func(ctx context.Context) {
		c := Dial(t, s, "bomb")
		stop := context.AfterFunc(ctx, func() { _ = c.Close() })
		defer stop()
		background(func() {
			for _, in := range send {
				_, _ = io.WriteString(c.Conn, in)
			}
			if tc, ok := c.Conn.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
		})
		_, _ = io.Copy(io.Discard, c.Conn)
		c.End()
	})
}

// Script plays b to a service as one connection, for fuzzing.
func Script(t testing.TB, s any, b []byte) {
	t.Helper()
	client, server := net.Pipe()
	mem := &event.Memory{}
	bus := event.NewBus("fuzz", mem)
	c := svc.NewConn(server, svc.NewSession(bus, "fuzz", netip.MustParseAddrPort("198.51.100.8:4000"), 1), svc.Limits{Idle: 2 * time.Second, Session: 5 * time.Second, Bytes: 1 << 20})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	background(func() { _, _ = io.Copy(io.Discard, client) })
	background(func() { _, _ = client.Write(b); time.Sleep(time.Millisecond); _ = client.Close() })
	s.(svc.Service).Serve(ctx, c)
	_ = server.Close()
	bus.Close()
	for _, e := range mem.Events(event.Internal) {
		t.Fatalf("panic: %v\n%v", e.Data["panic"], e.Data["stack"])
	}
}

// Shelves is a svc.Memory to restart services with.
type Shelves struct {
	mu   sync.Mutex
	m    map[string][]byte
	save []func()
}

// Load implements svc.Memory.
func (s *Shelves) Load(kind, source string) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return bytes.Clone(s.m[kind+"/"+source])
}

// Save implements svc.Memory.
func (s *Shelves) Save(kind, source string, b []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[string][]byte{}
	}
	s.m[kind+"/"+source] = bytes.Clone(b)
}

// OnSave implements svc.Memory.
func (s *Shelves) OnSave(f func()) { s.save = append(s.save, f) }

// Restart makes a service, has use do something with it, saves, and makes it again from what was saved.
func Restart(t testing.TB, f svc.Factory, d svc.Deps, use func(s any)) any {
	t.Helper()
	m := &Shelves{}
	d.Memory = m
	use(With(t, f, d))
	for _, save := range m.save {
		save()
	}
	again := *d.Machine
	d.Machine = &again
	return With(t, f, d)
}
