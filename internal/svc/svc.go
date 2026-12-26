// Package svc runs the fake services: it accepts connections, bounds what each may cost, gives each a session, and
// records what happens. A service only speaks its protocol.
package svc

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"math"
	"net"
	"net/netip"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/the-it-dept/honeypot/internal/access"
	"github.com/the-it-dept/honeypot/internal/bait"
	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/pace"
	"github.com/the-it-dept/honeypot/internal/quarantine"
	"github.com/the-it-dept/honeypot/internal/source"
	"github.com/the-it-dept/honeypot/internal/taken"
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
	Doors      Doors    // nil when the network does not reach what visitors' programs listen on
	Log        *slog.Logger
	Fronts     fs.FS             // the front ends of products that the operator has recorded; nil without any
	Zones      []string          // the domains this install answers for, if any
	Options    map[string]string // this listener's options, from the configuration
	Access     *access.Policy    // who gets in: every service that takes a credential asks it
	Budget     *budget.Account   // what visitors may hold in memory
	Memory     Memory            // what outlives the process; nil when nothing does
	Node       string            // what the kernel says the machine is called, for whoever left a container by its files alone; else empty
}

// Nodename is what uname -n says.
func (d Deps) Nodename() string {
	if d.Node != "" {
		return d.Node
	}
	return d.Machine.Hostname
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

// NotFetched is what the log says of a download that err kept the honeypot from: by which rule, if it was one.
func NotFetched(err error) string {
	if !errors.Is(err, ErrFetchRefused) {
		return "failed: " + event.Cut(err.Error(), 200)
	}
	_, why, ok := strings.Cut(err.Error(), ErrFetchRefused.Error()+": ")
	if !ok {
		return "not fetched"
	}
	return "not fetched: " + event.Cut(why, 200)
}

// Recorder starts a recording of a terminal session.
type Recorder interface {
	Start(session string, cols, rows int) Recording
}

// PlacedRecorder is a Recorder that keeps with a recording on which machine of the site the terminal was.
type PlacedRecorder interface {
	StartOn(machine, session string, cols, rows int) Recording
}

// Record starts a recording of a terminal of the session.
func (s *Session) Record(r Recorder, cols, rows int) Recording {
	if p, ok := r.(PlacedRecorder); ok && s.place.Machine != "" {
		return p.StartOn(s.place.Machine, s.ID, cols, rows)
	}
	return r.Start(s.ID, cols, rows)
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

// PacketService answers datagrams. The source of one may be forged, so a reply is not sent if it is larger than the
// request: the honeypot is no use as a reflector. An address that has lately opened a TCP connection here is real, and
// gets up to provenFactor times what it sent. A service that is safe for another reason says so with Amplifies.
type PacketService interface {
	Packet(ctx context.Context, p *Packet) (reply []byte)
}

// Amplifies is implemented by a PacketService (DNS) that needs replies larger than requests. MaxReply bounds them.
type Amplifies interface{ MaxReply(request int) int }

// Paced is implemented by a PacketService (DNS) whose real clients ask more often than ServePacket lets one source.
// Rate is its own limit, and Over gets what is above that, which it may answer with no more than was asked.
type Paced interface {
	Rate() (perSecond, burst float64)
	Over(p *Packet) (reply []byte)
}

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

// Conn is an accepted connection. Reads and writes count against the session's budget and push back the idle
// deadline, so a service need not set deadlines itself.
type Conn struct {
	net.Conn
	Sess *Session
	// Hold is where the service charges the memory that this conversation makes it use. A nil one has no limits.
	Hold     *budget.Hold
	slot     *slot        // in the runner, if it has one
	raw      syscall.Conn // the socket under all of it, if there is one
	bulk     *bulk        // of the runner, if it has one
	idle     *patience    // shared with the streams this one runs over
	end      time.Time
	flow     *pace.Flow // of what it sends; nil for a stream over another one, and where nothing is held back
	timed    bool       // the runner ends it, so that end is no deadline
	in, out  atomic.Int64
	under    atomic.Bool // another one runs over it, so that what crosses this one is encrypted
	maxBytes int64
	maxOut   int64
}

// patience is how long a connection may be silent. The lock keeps a change from being undone by a read that began to
// set its deadline before it.
type patience struct {
	mu sync.Mutex
	d  time.Duration
}

// NewConn wraps nc for a service. The runner does this; tests may too.
func NewConn(nc net.Conn, s *Session, l Limits) *Conn {
	raw, _ := nc.(syscall.Conn)
	if l.Session == 0 {
		l.Session = 30 * time.Minute
	}
	if l.Bytes == 0 {
		l.Bytes = 64 << 20
	}
	return &Conn{Conn: nc, Sess: s, raw: raw, idle: &patience{d: l.Idle}, end: time.Now().Add(l.Session), maxBytes: l.Bytes, maxOut: l.Bytes}
}

var errBudget = errors.New("session budget spent")

// deadline gives set the time by which the next byte must have crossed.
func (c *Conn) deadline(set func(time.Time) error) {
	c.idle.mu.Lock()
	defer c.idle.mu.Unlock()
	d := c.end
	if c.timed {
		d = time.Time{}
	}
	if c.idle.d > 0 && (c.timed || time.Until(c.end) > c.idle.d) {
		d = time.Now().Add(c.idle.d)
	}
	_ = set(d)
}

func (c *Conn) Read(p []byte) (int, error) {
	if c.in.Load() > c.maxBytes+c.out.Load()/64 { // who takes a big file asks for each piece of it
		return 0, errBudget
	}
	c.deadline(c.SetReadDeadline)
	c.Hold.Off()
	n, err := c.Conn.Read(p)
	c.Hold.On() // what the service makes of it is this visitor's
	c.in.Add(int64(n))
	if n > 0 && c.slot != nil {
		c.slot.heard.Store(time.Now().UnixNano())
	}
	if c.bulk != nil && c.in.Load() > bulkFrom {
		time.Sleep(c.bulk.take(c.Sess.Src.Addr(), n))
	}
	return n, err
}

// bulk slows down those who send a lot. Each piece that arrives takes the processor for a moment, and with hundreds of
// connections that send as fast as they can, somebody who logs in would wait behind all of them at every step.
type bulk struct{ one, all *source.Rate }

const (
	bulkFrom = 64 << 10 // what a connection may send before it counts
	bulkOne  = 24 << 20 // bytes a second for one source
	bulkAll  = 96 << 20
)

func newBulk() *bulk {
	return &bulk{source.NewRate(bulkOne, bulkOne), source.NewRate(bulkAll, bulkAll/4)}
}

// take counts n bytes from a, and says how long to wait before reading more.
func (b *bulk) take(a netip.Addr, n int) time.Duration {
	return max(b.one.Take(source.Wide(a), float64(n), time.Second), b.all.Take(netip.Prefix{}, float64(n), time.Second))
}

func (c *Conn) Write(p []byte) (int, error) {
	if c.out.Load() > c.maxOut {
		return 0, errBudget
	}
	if c.Hold.Off() {
		defer c.Hold.On()
	}
	n, err := c.flow.Write(func(p []byte) (int, error) {
		c.deadline(c.SetWriteDeadline)
		n, err := c.Conn.Write(p)
		c.out.Add(int64(n))
		return n, err
	}, p)
	if !c.under.Load() {
		c.Sess.Sent(p[:n])
	}
	return n, err
}

// Sent is how many bytes have been written.
func (c *Conn) Sent() int64 { return c.out.Load() }

// SetIdle changes how long the connection may be silent, for ever if d is 0. A shell waits longer than a login prompt. It is safe to call
// while another goroutine reads, whose wait changes too, and it holds for the streams under and over this one.
func (c *Conn) SetIdle(d time.Duration) {
	c.idle.mu.Lock()
	c.idle.d = d
	c.idle.mu.Unlock()
	if c.Conn != nil { // a test may do without
		c.deadline(c.SetReadDeadline)
	}
}

// CloseWrite ends our half of the connection and leaves the other open, if the transport can do that.
func (c *Conn) CloseWrite() error {
	if h, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return h.CloseWrite()
	}
	return errors.ErrUnsupported
}

// SetLinger says how the connection ends, as net.TCPConn's does, if the transport can do that.
func (c *Conn) SetLinger(sec int) error {
	if l, ok := c.Conn.(interface{ SetLinger(int) error }); ok {
		return l.SetLinger(sec)
	}
	return errors.ErrUnsupported
}

// SetNoDelay is net.TCPConn's, if the transport can do that.
func (c *Conn) SetNoDelay(on bool) error {
	if l, ok := c.Conn.(interface{ SetNoDelay(bool) error }); ok {
		return l.SetNoDelay(on)
	}
	return errors.ErrUnsupported
}

// Upgrade replaces the stream with one running over it (TLS), keeping the session and its budget.
func (c *Conn) Upgrade(over func(net.Conn) net.Conn) *Conn {
	n := &Conn{Sess: c.Sess, Hold: c.Hold, raw: c.raw, idle: c.idle, end: c.end, timed: c.timed, maxBytes: c.maxBytes, maxOut: c.maxOut}
	n.Conn = over(c)
	c.under.Store(true)
	return n
}

// Packet is one datagram.
type Packet struct {
	Sess *Session
	Data []byte
	Room int // the longest reply that will be sent
	// Send, once the service has called Known, sends the client a datagram that it did not ask for. It is nil in tests
	// that do not set it.
	Send  func([]byte)
	known bool
}

// maxKnown is what fits a frame of Ethernet.
const maxKnown = 1400

// Known says that the datagram belongs to a session that only the one at the address can have opened, since it gave back
// a number that was sent there. Such a one is told all it asks for, at the pace of the service.
func (p *Packet) Known() { p.known, p.Room = true, max(p.Room, maxKnown) }

// Limits bounds what the internet may cost us.
type Limits struct {
	Conns     int           // at once, in total
	PerSource int           // at once to one port, for one address (IPv6: one /64)
	Idle      time.Duration // silence before a connection is closed
	Session   time.Duration // longest connection
	Bytes     int64         // each way, for one connection
}

// DefaultLimits suit a machine with a CPU and 2 GB of memory. What is zero is up to the service's Habits.
var DefaultLimits = Limits{Conns: 2000}

// Runner accepts for every listener under one set of limits.
type Runner struct {
	Bus    *event.Bus
	Limits Limits
	Log    *slog.Logger
	// Ignore are sources to answer but not record, such as your own uptime checks.
	Ignore []netip.Prefix
	Budget *budget.Account // what conversations may hold in memory
	Seed   identity.Seed   // which the habits of the services come from
	Bait   *bait.Ledger    // told of the pretend credentials that visitors are sent; may be nil
	Taken  *taken.Ledger   // keeps account of the files they carry off; may be nil
	Pace   *pace.Pace      // how fast each source is sent things. Nil: as fast as it goes, but no more than Limits.Bytes
	Apart  bool            // what it serves is none of the machine's own, so no command in the shell finds it there

	mu     sync.Mutex
	slots  slots
	proven map[netip.Addr]time.Time // when an address last had a TCP connection here
	swept  time.Time                // when proven was last rid of the old ones

	bulkOnce sync.Once
	bulk     *bulk
}

const (
	provenFactor = 3                // how much larger than the request a reply to a proven address may be
	provenFor    = 10 * time.Minute // since its last TCP connection
	maxProven    = 50_000           // addresses remembered; the rest get the smaller limit
)

// prove notes that a TCP connection with a was established, which a forged address cannot do.
func (r *Runner) prove(a netip.Addr) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	if len(r.proven) >= maxProven && now.Sub(r.swept) > time.Minute {
		r.swept = now
		for k, t := range r.proven {
			if now.Sub(t) > provenFor {
				delete(r.proven, k)
			}
		}
	}
	if r.proven == nil {
		r.proven = map[netip.Addr]time.Time{}
	}
	if _, ok := r.proven[a]; ok || len(r.proven) < maxProven {
		r.proven[a] = now
	}
}

func (r *Runner) isProven(a netip.Addr) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	t, ok := r.proven[a]
	return ok && time.Since(t) < provenFor
}

// room is the longest reply that may be sent to a datagram of n bytes from an address that is proven, or is not.
func room(s PacketService, proven bool, n int) int {
	if x, ok := s.(Amplifies); ok {
		return x.MaxReply(n)
	}
	if proven {
		return provenFactor * n
	}
	return n
}

// sampler thins out the records of datagrams that nothing shows to be from where they say: with a new address on each,
// no limit for one source holds them back.
type sampler struct {
	tokens float64
	last   time.Time
	left   int // out since one was recorded
}

const (
	unprovenPerSecond = 50.0
	unprovenBurst     = 500.0
)

// next is how many datagrams the one that comes now is recorded for, or -1 if it is not to be.
func (s *sampler) next(now time.Time) int {
	s.tokens = min(unprovenBurst, s.tokens+now.Sub(s.last).Seconds()*unprovenPerSecond)
	if s.last.IsZero() {
		s.tokens = unprovenBurst
	}
	s.last = now
	if s.tokens >= 1 {
		s.tokens--
		return 1
	}
	if s.left++; s.left < sampleEach {
		return -1
	}
	s.left = 0
	return sampleEach
}

// Source is the network one party is assumed to hold: an IPv4 address, or an IPv6 /64.
func Source(a netip.Addr) netip.Prefix { return source.Of(a) }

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
	var wg sync.WaitGroup // its own: another listener may take a connection while this one waits for the last of its
	defer wg.Wait()
	port := addrPort(l.Addr()).Port()
	defer r.offer(port, name, s, false)()
	h := HabitsOf(name, port, r.Seed)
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
		x := r.enter(nc, h)
		if x == nil {
			_ = nc.Close()
			continue
		}
		wg.Go(func() {
			defer r.leave(x)
			r.handle(ctx, name, nc, s, x)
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

func (r *Runner) handle(ctx context.Context, name string, nc net.Conn, s Service, x *slot) {
	src := addrPort(nc.RemoteAddr())
	r.prove(src.Addr())
	defer r.prove(src.Addr())
	sess := NewSession(r.bus(src.Addr()), name, src, addrPort(nc.LocalAddr()).Port())
	if sess.bus == r.Bus {
		sess.shown.ledger, sess.taken = r.Bait, r.Taken
	}
	x.meet(sess)
	r.converse(ctx, sess, nc, s, x, nil)
}

// converse runs s over nc from beginning to end. about goes on the opening event.
func (r *Runner) converse(ctx context.Context, sess *Session, nc net.Conn, s Service, x *slot, about map[string]any) {
	c := NewConn(nc, sess, HabitsOf(sess.Service, sess.DstPort, r.Seed).under(r.Limits))
	r.bulkOnce.Do(func() { r.bulk = newBulk() })
	c.slot, c.bulk = x, r.bulk
	if r.Pace != nil {
		c.flow = r.Pace.Flow(source.Of(sess.Src.Addr()))
		if r.Limits.Bytes == 0 {
			c.maxOut = math.MaxInt64
		}
	}
	ctx, cancel := c.lifetime(ctx)
	defer cancel()
	ctx, c.Hold = r.Budget.Open(ctx, sess.Src.Addr())
	defer c.Hold.Close()
	c.Hold.Named(func() string { return "a connection to " + sess.Service })
	ctx = budget.WithBegin(budget.Alone(ctx), c.follow)
	stop := context.AfterFunc(ctx, func() { _ = nc.Close() }) // unblocks a service at shutdown or at its time limit
	defer stop()
	sess.Log(event.Event{Kind: event.ConnOpen, Data: about})
	defer func() {
		if p := recover(); p != nil {
			r.panicked(sess, p)
		}
		_ = nc.Close()
		func() {
			defer func() {
				if p := recover(); p != nil {
					r.panicked(sess, p)
				}
			}()
			sess.End()
		}()
		sess.Log(event.Event{Kind: event.ConnClose, Duration: time.Since(sess.Start).Seconds(),
			Data: map[string]any{"bytes_in": c.in.Load(), "bytes_out": c.out.Load()}})
	}()
	s.Serve(ctx, c)
}

func (r *Runner) panicked(s *Session, p any) {
	stack := string(debug.Stack())
	if r.Log != nil {
		r.Log.Error("service panicked", "service", s.Service, "panic", fmt.Sprint(p), "stack", stack)
	}
	s.Log(event.Event{Kind: event.Internal, Data: map[string]any{"panic": fmt.Sprint(p), "stack": stack}})
}

// ServePacket answers datagrams from pc until ctx ends. One source gets at most 10 replies a second, unless the service
// has a limit of its own.
func (r *Runner) ServePacket(ctx context.Context, name string, pc net.PacketConn, s PacketService) error {
	stop := context.AfterFunc(ctx, func() { _ = pc.Close() })
	defer stop()
	var wg sync.WaitGroup
	defer wg.Wait()
	local := addrPort(pc.LocalAddr()).Port()
	defer r.offer(local, name, s, true)()
	per, burst := 10.0, 20.0
	paced, _ := s.(Paced)
	if paced != nil {
		per, burst = paced.Rate()
	}
	lim, sent := source.NewRate(per, burst), source.NewRate(per, burst)
	var thin sampler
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
		if src.Port() == 0 || !apart(name) && away(r.Bus, src.Addr(), name) {
			continue
		}
		over := !lim.Allow(Source(src.Addr()))
		if over && paced == nil {
			continue
		}
		proven, stands := r.isProven(src.Addr()), 0
		if !proven {
			stands = thin.next(time.Now())
		}
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			sess := NewSession(r.bus(src.Addr()), name, src, local)
			sess.packet, sess.forged, sess.stands = true, !proven, stands
			defer func() {
				if p := recover(); p != nil {
					r.panicked(sess, p)
				}
			}()
			p := &Packet{Sess: sess, Data: buf[:n], Room: room(s, proven, n)}
			p.Send = func(b []byte) {
				if p.known && len(b) <= maxKnown && ctx.Err() == nil && sent.Allow(Source(src.Addr())) {
					_, _ = pc.WriteTo(b, from)
				}
			}
			var reply []byte
			if over {
				p.Room = n
				reply = paced.Over(p)
			} else {
				reply = s.Packet(ctx, p)
			}
			if len(reply) > 0 && len(reply) <= p.Room {
				_, _ = pc.WriteTo(reply, from)
			}
		})
	}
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
	limits := DefaultLimits
	limits.Bytes = 1 << 30 // on a real port what goes out has a pace and no such limit
	r := &Runner{Bus: bus, Limits: limits, Budget: budget.New(budget.Options{})}
	done := make(chan struct{})
	go func() { defer close(done); r.handle(context.Background(), name, server, s, nil) }()
	return client, log, func() {
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			panic("the service is still running 10 seconds after the test finished with it")
		}
		bus.Close()
	}
}
