// Package svc runs the fake services: it accepts connections, bounds what each may cost, gives each a session, and
// records what happens. A service only speaks its protocol.
package svc

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"runtime/debug"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/quarantine"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// Deps is what a service gets to work with. It has no way to run a program, read a real file or dial out, except
// through Fetch.
type Deps struct {
	Machine    *identity.Machine
	Homes      *vfs.Homes // the Linux persona's file system, one overlay for each source address
	Bus        *event.Bus
	Quarantine *quarantine.Store
	TLS        TLS
	Fetch      Fetcher  // nil when downloads are off
	Recorder   Recorder // nil when terminals are not recorded
	Passive    Passive  // nil when no port range is set aside for FTP data connections
	Log        *slog.Logger
	Zones      []string          // the domains this install answers for, if any
	Options    map[string]string // this listener's options, from the configuration
}

// TLS gives a server configuration that has a certificate for any name asked for.
type TLS interface{ Config() *tls.Config }

// Fetcher downloads a URL an attacker asked for, under strict rules. It returns ErrFetchRefused when the rules say no.
type Fetcher interface {
	Fetch(ctx context.Context, src netip.Addr, url string) (body []byte, contentType string, err error)
}

// Passive opens a short-lived listener for one incoming data connection from src. accept gives up after 30 seconds, and
// frees the port whatever happens; call it exactly once.
type Passive interface {
	Open(src netip.Addr) (port uint16, accept func(context.Context) (net.Conn, error), err error)
}

// ErrFetchRefused means the honeypot will not make the request. The fake client then acts as if the network failed.
var ErrFetchRefused = errors.New("fetch refused")

// Recorder starts a recording of a terminal session.
type Recorder interface {
	Start(session string, cols, rows int) Recording
}

// Recording receives what crossed the terminal.
type Recording interface {
	Output(p []byte)
	Input(p []byte)
	Resize(cols, rows int)
	Close()
}

// Service speaks a protocol over a stream. Serve returns when the conversation is over; the runner closes c.
type Service interface {
	Serve(ctx context.Context, c *Conn)
}

// PacketService answers datagrams. The reply is never sent if it is larger than the request, unless the service says
// it is safe by implementing Amplifies, so the honeypot is no use as a reflector.
type PacketService interface {
	Packet(ctx context.Context, p *Packet) (reply []byte)
}

// Amplifies is implemented by a PacketService (DNS) that needs replies larger than requests. MaxReply bounds them.
type Amplifies interface{ MaxReply(request int) int }

// Factory makes a service. It returns a Service, a PacketService, or a value that is both.
type Factory func(Deps) (any, error)

var factories = map[string]Factory{}

// Register adds a service under the name the configuration uses. Call it from init.
func Register(name string, f Factory) {
	if _, dup := factories[name]; dup {
		panic("svc: two services named " + name)
	}
	factories[name] = f
}

// Lookup finds a factory.
func Lookup(name string) (Factory, bool) { f, ok := factories[name]; return f, ok }

// Names lists the registered services.
func Names() []string {
	var out []string
	for k := range factories {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Session is one conversation. Its methods are safe for concurrent use.
type Session struct {
	ID      string
	Service string
	Start   time.Time
	Src     netip.AddrPort
	DstPort uint16
	bus     *event.Bus
	mu      sync.Mutex
	persona string
	tags    map[string]struct{}
	events  int
}

// maxSessionEvents stops one connection from filling the log. Closing is always recorded.
const maxSessionEvents = 5000

// NewSession is for services that carry sessions inside one connection, and for tests.
func NewSession(bus *event.Bus, service string, src netip.AddrPort, dst uint16) *Session {
	return &Session{ID: event.NewID(), Service: service, Start: time.Now(), Src: src, DstPort: dst, bus: bus,
		tags: map[string]struct{}{}}
}

// SetPersona names who the service is posing as ("linux", "windows"); it goes on later events.
func (s *Session) SetPersona(p string) { s.mu.Lock(); s.persona = p; s.mu.Unlock() }

// Tag marks the whole session ("bruteforce", "miner"). Tags appear on its close event.
func (s *Session) Tag(t string) {
	s.mu.Lock()
	if len(s.tags) < 32 {
		s.tags[t] = struct{}{}
	}
	s.mu.Unlock()
}

// Log records an event, filling in the session's fields.
func (s *Session) Log(e event.Event) {
	s.mu.Lock()
	s.events++
	if s.events > maxSessionEvents && e.Kind != event.ConnClose {
		s.mu.Unlock()
		return
	}
	if e.Persona == "" {
		e.Persona = s.persona
	}
	if e.Kind == event.ConnClose {
		for t := range s.tags {
			e.Tags = append(e.Tags, t)
		}
		sort.Strings(e.Tags)
	}
	s.mu.Unlock()
	e.Session, e.Service = s.ID, s.Service
	e.SrcIP, e.SrcPort, e.DstPort = s.Src.Addr(), s.Src.Port(), s.DstPort
	s.bus.Emit(e)
}

// Conn is an accepted connection. Reads and writes count against the session's budget and push back the idle
// deadline, so a service need not set deadlines itself.
type Conn struct {
	net.Conn
	Sess     *Session
	idle     time.Duration
	end      time.Time
	in, out  atomic.Int64
	maxBytes int64
}

// NewConn wraps nc for a service. The runner does this; tests may too.
func NewConn(nc net.Conn, s *Session, l Limits) *Conn {
	return &Conn{Conn: nc, Sess: s, idle: l.Idle, end: time.Now().Add(l.Session), maxBytes: l.Bytes}
}

var errBudget = errors.New("session budget spent")

func (c *Conn) deadline() time.Time {
	d := time.Now().Add(c.idle)
	if d.After(c.end) {
		return c.end
	}
	return d
}

func (c *Conn) Read(p []byte) (int, error) {
	if c.in.Load() > c.maxBytes {
		return 0, errBudget
	}
	_ = c.SetReadDeadline(c.deadline())
	n, err := c.Conn.Read(p)
	c.in.Add(int64(n))
	return n, err
}

func (c *Conn) Write(p []byte) (int, error) {
	if c.out.Load() > c.maxBytes {
		return 0, errBudget
	}
	_ = c.SetWriteDeadline(c.deadline())
	n, err := c.Conn.Write(p)
	c.out.Add(int64(n))
	return n, err
}

// SetIdle changes how long the connection may be silent. A shell waits longer than a login prompt.
func (c *Conn) SetIdle(d time.Duration) { c.idle = d }

// Upgrade replaces the stream with one running over it (TLS), keeping the session and its budget.
func (c *Conn) Upgrade(over func(net.Conn) net.Conn) *Conn {
	n := &Conn{Sess: c.Sess, idle: c.idle, end: c.end, maxBytes: c.maxBytes}
	n.Conn = over(c)
	return n
}

// Packet is one datagram.
type Packet struct {
	Sess *Session
	Data []byte
}

// Limits bounds what the internet may cost us.
type Limits struct {
	Conns     int           // at once, in total
	PerSource int           // at once, for one address (IPv6: one /64)
	Idle      time.Duration // silence before a connection is closed
	Session   time.Duration // longest connection
	Bytes     int64         // each way, for one connection
}

// DefaultLimits suit a machine with a CPU and 2 GB of memory.
var DefaultLimits = Limits{Conns: 2000, PerSource: 64, Idle: 2 * time.Minute, Session: 30 * time.Minute, Bytes: 64 << 20}

// Runner accepts for every listener under one set of limits.
type Runner struct {
	Bus    *event.Bus
	Limits Limits
	Log    *slog.Logger
	// Ignore are sources to answer but not record, such as your own uptime checks.
	Ignore []netip.Prefix

	mu   sync.Mutex
	all  int
	from map[netip.Prefix]int
	wg   sync.WaitGroup
}

// Active is how many connections are open.
func (r *Runner) Active() int { r.mu.Lock(); defer r.mu.Unlock(); return r.all }

// Source is the network one party is assumed to hold: an IPv4 address, or an IPv6 /64.
func Source(a netip.Addr) netip.Prefix {
	a = a.Unmap()
	n := 64
	if a.Is4() {
		n = 32
	}
	p, _ := a.WithZone("").Prefix(n)
	return p
}

func (r *Runner) enter(src netip.Prefix) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.from == nil {
		r.from = map[netip.Prefix]int{}
	}
	if r.all >= r.Limits.Conns || r.from[src] >= r.Limits.PerSource {
		return false
	}
	r.all++
	r.from[src]++
	return true
}

func (r *Runner) leave(src netip.Prefix) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.all--
	if r.from[src]--; r.from[src] <= 0 {
		delete(r.from, src)
	}
}

func addrPort(a net.Addr) netip.AddrPort {
	p, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(p.Addr().Unmap(), p.Port())
}

// Serve accepts from l until ctx ends, then waits for its connections.
func (r *Runner) Serve(ctx context.Context, name string, l net.Listener, s Service) error {
	stop := context.AfterFunc(ctx, func() { _ = l.Close() })
	defer stop()
	defer r.wg.Wait()
	for backoff := 5 * time.Millisecond; ; {
		nc, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return ctx.Err()
			}
			time.Sleep(backoff) // out of file descriptors, most likely
			backoff = min(2*backoff, time.Second)
			continue
		}
		backoff = 5 * time.Millisecond
		src := Source(addrPort(nc.RemoteAddr()).Addr())
		if !r.enter(src) {
			_ = nc.Close()
			continue
		}
		r.wg.Go(func() {
			defer r.leave(src)
			r.handle(ctx, name, nc, s)
		})
	}
}

// ignored is where the events of ignored sources go.
var ignored = event.NewBus("")

func (r *Runner) bus(a netip.Addr) *event.Bus {
	for _, p := range r.Ignore {
		if p.Contains(a) {
			return ignored
		}
	}
	return r.Bus
}

func (r *Runner) handle(ctx context.Context, name string, nc net.Conn, s Service) {
	src := addrPort(nc.RemoteAddr())
	sess := NewSession(r.bus(src.Addr()), name, src, addrPort(nc.LocalAddr()).Port())
	c := NewConn(nc, sess, r.Limits)
	ctx, cancel := context.WithDeadline(ctx, c.end)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = nc.Close() }) // unblocks a service at shutdown or at its time limit
	defer stop()
	sess.Log(event.Event{Kind: event.ConnOpen})
	defer func() {
		if p := recover(); p != nil {
			r.panicked(sess, p)
		}
		_ = nc.Close()
		sess.Log(event.Event{Kind: event.ConnClose, Duration: time.Since(sess.Start).Seconds(),
			Data: map[string]any{"bytes_in": c.in.Load(), "bytes_out": c.out.Load()}})
	}()
	s.Serve(ctx, c)
}

// Go runs f in a goroutine whose panic is recorded and does not stop the honeypot. Services must use it, or recover
// themselves, for every goroutine they start: a panic in a bare goroutine ends the process.
func (s *Session) Go(f func()) {
	go func() {
		defer func() {
			if p := recover(); p != nil {
				s.Log(event.Event{Kind: event.Internal, Data: map[string]any{"panic": fmt.Sprint(p), "stack": string(debug.Stack())}})
			}
		}()
		f()
	}()
}

func (r *Runner) panicked(s *Session, p any) {
	stack := string(debug.Stack())
	if r.Log != nil {
		r.Log.Error("service panicked", "service", s.Service, "panic", fmt.Sprint(p), "stack", stack)
	}
	s.Log(event.Event{Kind: event.Internal, Data: map[string]any{"panic": fmt.Sprint(p), "stack": stack}})
}

// ServePacket answers datagrams from pc until ctx ends. One source gets at most 10 replies a second.
func (r *Runner) ServePacket(ctx context.Context, name string, pc net.PacketConn, s PacketService) error {
	stop := context.AfterFunc(ctx, func() { _ = pc.Close() })
	defer stop()
	local := addrPort(pc.LocalAddr()).Port()
	lim := newRate(10, 20)
	sem := make(chan struct{}, 64)
	for {
		buf := make([]byte, 4096)
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return ctx.Err()
			}
			continue
		}
		src := addrPort(from)
		if src.Port() == 0 || !lim.allow(Source(src.Addr())) {
			continue
		}
		sem <- struct{}{}
		r.wg.Go(func() {
			defer func() { <-sem }()
			sess := NewSession(r.bus(src.Addr()), name, src, local)
			defer func() {
				if p := recover(); p != nil {
					r.panicked(sess, p)
				}
			}()
			reply := s.Packet(ctx, &Packet{Sess: sess, Data: buf[:n]})
			limit := n
			if a, ok := s.(Amplifies); ok {
				limit = a.MaxReply(n)
			}
			if len(reply) > 0 && len(reply) <= limit {
				_, _ = pc.WriteTo(reply, from)
			}
		})
	}
}

// rate is a token bucket for each source, bounded in size.
type rate struct {
	mu    sync.Mutex
	per   float64
	burst float64
	m     map[netip.Prefix]*bucket
	swept time.Time
}

type bucket struct {
	n    float64
	last time.Time
}

func newRate(per, burst float64) *rate {
	return &rate{per: per, burst: burst, m: map[netip.Prefix]*bucket{}, swept: time.Now()}
}

func (r *rate) allow(k netip.Prefix) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	if now.Sub(r.swept) > time.Minute || len(r.m) > 50_000 {
		for k, b := range r.m {
			if now.Sub(b.last) > 10*time.Second {
				delete(r.m, k)
			}
		}
		r.swept = now
		if len(r.m) > 100_000 { // a flood of forged sources: answer nobody new for now
			return false
		}
	}
	b := r.m[k]
	if b == nil {
		b = &bucket{n: r.burst, last: now}
		r.m[k] = b
	}
	b.n = min(r.burst, b.n+now.Sub(b.last).Seconds()*r.per)
	b.last = now
	if b.n < 1 {
		return false
	}
	b.n--
	return true
}

// Sniff reads up to n bytes that arrive within d, for a payload that is not the protocol expected.
func Sniff(c net.Conn, n int, d time.Duration) []byte {
	_ = c.SetReadDeadline(time.Now().Add(d))
	b := make([]byte, n)
	k, _ := io.ReadAtLeast(c, b, 1)
	return b[:k]
}

// ServeTest runs s over one end of a pipe and returns the other end, with what it records. For tests.
func ServeTest(s Service, name string) (client net.Conn, log *event.Memory, wait func()) {
	log = &event.Memory{}
	bus := event.NewBus("test", log)
	l, err := net.Listen("tcp", "127.0.0.1:0") //nolint:noctx // a test helper
	if err != nil {
		panic(err)
	}
	client, err = net.Dial("tcp", l.Addr().String()) //nolint:noctx // a test helper
	if err != nil {
		panic(err)
	}
	server, err := l.Accept()
	if err != nil {
		panic(err)
	}
	_ = l.Close()
	r := &Runner{Bus: bus, Limits: DefaultLimits}
	done := make(chan struct{})
	go func() { defer close(done); r.handle(context.Background(), name, server, s) }()
	return client, log, func() {
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			panic("the service is still running 10 seconds after the test finished with it")
		}
		bus.Close()
	}
}
