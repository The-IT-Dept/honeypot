package svc

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/source"
)

// A command in the pretend shell that connects to the pretend machine itself (curl localhost:8000) must get what the
// network gets from the same port. So each Runner notes what it serves, by bus, which is all that a command and a
// Runner have in common, and DialLocal joins the caller to the service itself through a pipe in memory.

type offers struct {
	stream map[uint16]offer
	packet map[uint16]offer
	runner *Runner
	made   map[string]func() Service // by Behind
}

type offer struct {
	name    string
	service any
}

var local = struct {
	sync.Mutex
	m    map[*event.Bus]*offers
	from map[netip.Prefix]int // conversations now, by source
	all  int
	open map[*localConn]absence // those on machines that the network does not reach, with what ends them
}{m: map[*event.Bus]*offers{}, from: map[netip.Prefix]int{}, open: map[*localConn]absence{}}

const (
	localPerSource = 16  // conversations at once
	localAll       = 256 // sources
	localCrowd     = 512 // conversations of all, past which nobody begins another who has his part of them
	localDepth     = 5   // a service may run a command that calls a service…

	longest, longBytes = 6 * time.Hour, 1 << 30 // of a login on another machine
)

// offer makes service known to DialLocal, or to PacketLocal if it takes datagrams, until withdraw is called.
func (r *Runner) offer(port uint16, name string, service any, packets bool) (withdraw func()) {
	if port == 0 || r.Bus == nil || r.Apart {
		return func() {}
	}
	local.Lock()
	defer local.Unlock()
	o := local.m[r.Bus]
	if o == nil {
		o = &offers{map[uint16]offer{}, map[uint16]offer{}, r, map[string]func() Service{}}
		local.m[r.Bus] = o
	}
	m := o.stream
	if packets {
		m = o.packet
	}
	m[port] = offer{name, service}
	return func() {
		local.Lock()
		defer local.Unlock()
		if delete(m, port); len(o.stream)+len(o.packet) == 0 {
			delete(local.m, r.Bus)
		}
	}
}

// Listening lists the ports served to the network by the Runner that logs to bus, with the service behind each.
func Listening(bus *event.Bus) (tcp, udp map[uint16]string) {
	local.Lock()
	defer local.Unlock()
	tcp, udp = map[uint16]string{}, map[uint16]string{}
	if o := local.m[bus]; o != nil {
		for p, x := range o.stream {
			tcp[p] = x.name
		}
		for p, x := range o.packet {
			udp[p] = x.name
		}
	}
	return tcp, udp
}

// Behind is the service called name, for a server of this process that stands in front of it: the one that listens for
// itself, if any does, or else one that all who ask share. It is nil if there is none of that name.
func (d Deps) Behind(name string) Service {
	local.Lock()
	o := local.m[d.Bus]
	if o == nil { // nothing runs, as in a test
		local.Unlock()
		return d.make(name)
	}
	var found Service
	port := uint16(0)
	for p, x := range o.stream {
		if s, ok := x.service.(Service); ok && x.name == name && (found == nil || p < port) {
			found, port = s, p
		}
	}
	made := o.made[name]
	if found == nil && made == nil {
		made = sync.OnceValue(func() Service { return d.make(name) })
		o.made[name] = made
	}
	local.Unlock()
	if found != nil {
		return found
	}
	return made()
}

func (d Deps) make(name string) Service {
	f, ok := Lookup(name)
	if !ok {
		return nil
	}
	d.Options = map[string]string{}
	x, err := f(d)
	if err != nil {
		return nil
	}
	s, _ := x.(Service)
	return s
}

// PacketLocal sends a datagram from from's shell to a port of the same machine and returns the reply, or ECONNREFUSED.
func PacketLocal(ctx context.Context, from *Session, port uint16, data []byte) ([]byte, error) {
	local.Lock()
	var x offer
	if o := local.m[from.bus]; o != nil {
		x = o.packet[port]
	}
	local.Unlock()
	s, ok := x.service.(PacketService)
	if depth, _ := ctx.Value(depthKey{}).(int); !ok || depth >= localDepth || len(data) > 4096 {
		return nil, syscall.ECONNREFUSED
	}
	sess := NewSession(from.bus, x.name, from.Src, port)
	sess.opener, sess.place.Machine = from, from.place.Machine
	sess.Tag("local")
	return s.Packet(ctx, &Packet{Sess: sess, Data: data, Room: 64 << 10}), nil
}

type depthKey struct{}

// DialLocal connects from's shell to a port of the same machine. The conversation is a session of its own, tagged
// "local", from the same source, and ends with ctx. The error is ECONNREFUSED when nothing listens there.
func DialLocal(ctx context.Context, from *Session, port uint16) (net.Conn, error) {
	local.Lock()
	var x offer
	if o := local.m[from.bus]; o != nil {
		x = o.stream[port]
	}
	local.Unlock()
	s, ok := x.service.(Service)
	if !ok || away(from.bus, from.Src.Addr(), x.name) {
		return nil, syscall.ECONNREFUSED
	}
	return JoinLocal(ctx, from, port, x.name, s)
}

type (
	asKey   struct{}
	peerKey struct{}
)

// As has the next DialLocal use the Unix socket in the place of the port, as a user of the machine.
func As(ctx context.Context, user string) context.Context {
	return context.WithValue(ctx, asKey{}, user)
}

// Peer is who is at the other end of a Unix socket, or "" when the connection is not one.
func Peer(ctx context.Context) string { s, _ := ctx.Value(peerKey{}).(string); return s }

type tunnelKey struct{}

// Tunnel has the next JoinLocal be for a program at the other end of the session that it is from, which that only passes on:
// what comes by it is the visitor's own, and not what a program of ours has read here.
func Tunnel(ctx context.Context) context.Context { return context.WithValue(ctx, tunnelKey{}, true) }

// JoinLocal is DialLocal for a service the caller has made itself.
func JoinLocal(ctx context.Context, from *Session, port uint16, name string, s Service) (net.Conn, error) {
	depth, _ := ctx.Value(depthKey{}).(int)
	src := Source(from.Src.Addr())
	local.Lock()
	full := depth >= localDepth || local.from[src] >= localPerSource || len(local.from) >= localAll || local.all >= localCrowd && local.from[src] > localCrowd/(len(local.from)+1)
	if !full {
		local.from[src]++
		local.all++
	}
	local.Unlock()
	if full {
		return nil, syscall.ECONNREFUSED
	}
	here, there := net.Pipe()
	a, b := net.TCPAddrFromAddrPort(from.Src), &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)}
	client, server := &waiting{localConn{here, a, b}, ctx}, &localConn{there, b, a}
	sess := NewSession(from.bus, name, from.Src, port)
	sess.opener = from
	sess.tunnel, _ = ctx.Value(tunnelKey{}).(bool)
	sess.Tag("local")
	limits := DefaultLimits
	limits.Session, limits.Bytes = 10*time.Minute, 64<<20
	at, moved := ctx.Value(placeKey{}).(Place)
	if !moved {
		at.Machine = from.place.Machine
	}
	if sess.place = at; at.Long {
		limits.Session, limits.Bytes = longest, longBytes
	}
	r := &Runner{Bus: from.bus, Limits: limits, Budget: budget.From(ctx).Account()}
	as, _ := ctx.Value(asKey{}).(string)
	ctx = context.WithValue(context.WithValue(context.WithValue(ctx, depthKey{}, depth+1), peerKey{}, as), asKey{}, "")
	ctx = context.WithValue(context.WithValue(ctx, placeKey{}, nil), tunnelKey{}, nil)
	if sess.place.Machine != "" {
		local.Lock()
		local.open[server] = absence{from.bus, source.Of(from.Src.Addr()), sess.place.Machine, ""}
		local.Unlock()
	}
	from.Go(func() {
		defer func() {
			local.Lock()
			defer local.Unlock()
			delete(local.open, server)
			local.all--
			if local.from[src]--; local.from[src] <= 0 {
				delete(local.from, src)
			}
		}()
		r.converse(ctx, sess, server, s, nil, map[string]any{"from_session": from.ID})
	})
	return client, nil
}

// localConn is an end of a pipe with addresses.
type localConn struct {
	net.Conn
	local, remote net.Addr
}

func (c *localConn) LocalAddr() net.Addr  { return c.local }
func (c *localConn) RemoteAddr() net.Addr { return c.remote }

// waiting is the end of a command or a query, which gives up its turn while it waits for the service at the other end:
// that needs one of the same source.
type waiting struct {
	localConn
	ctx context.Context
}

func (c *waiting) Read(p []byte) (int, error) {
	defer budget.Away(c.ctx)()
	return c.Conn.Read(p)
}

func (c *waiting) Write(p []byte) (int, error) {
	defer budget.Away(c.ctx)()
	return c.Conn.Write(p)
}

// Apart is the connection for a goroutine that is not one of those the program computes with: what it waits for says
// nothing about the program, whose turn it would otherwise give up, and take again while the program waits.
func Apart(c net.Conn) net.Conn {
	if w, ok := c.(*waiting); ok {
		return &w.localConn
	}
	return c
}
