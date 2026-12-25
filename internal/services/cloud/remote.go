package cloud

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world/box"
	"github.com/the-it-dept/honeypot/internal/world/cluster"
)

// The streams of an exec, by the number each has in the WebSocket form.
const (
	toStdin  = 0
	toStdout = 1
	toStderr = 2
	toStatus = 3
	toResize = 4
)

// remote is a client that is joined to a process in a pod, over a WebSocket or SPDY.
type remote interface {
	send(stream int, s string) bool
	read(ctx context.Context) // hands on what the client types, until it is gone
	end(status string)        // says how it ended, and hangs up
}

// podExec is kubectl exec, attach, cp and run -i.
func podExec(r *web.Req, ns, pod string, attach bool) {
	args := r.Query()["command"]
	args = args[:min(len(args), 256)]
	name := r.Q("container") + r.Arg("container")
	on := func(k ...string) bool {
		return slices.ContainsFunc(k, func(k string) bool { v := r.Q(k); return v == "true" || v == "1" })
	}
	b := newTask("", "", args)
	b.tty, b.input = on("tty"), on("stdin", "input")
	over, waits := func(int) {}, false
	if attach {
		var f func(int)
		if args, _, f, waits = box.Waits(record(r), ns, pod, name); waits {
			b.args, over = args, f
		}
	}
	logRun(r, strings.Join(args, " "), nil, map[string]any{"namespace": ns, "name": pod, "tool": "kubernetes " + pick(attach, "attach", "exec")})
	if !attach && len(args) == 0 {
		kubeFail(r, 400, "BadRequest", "you must specify at least 1 command for the container", nil)
		return
	}
	in, ok := podBox(r, ns, pod, name)
	if !ok {
		kubeFail(r, 500, "InternalError", "unable to upgrade connection: container not found (\""+event.Cut(name, 100)+"\")", nil)
		return
	}
	to := join(r, b)
	if to == nil {
		return
	}
	ctx, gone := context.WithCancel(r.Context())
	defer gone()
	r.Sess.Go(func() { defer gone(); to.read(ctx) })
	if attach && !waits { // it runs already, or did
		sent, pause := 0, 200*time.Millisecond
		for wait(ctx, pause) {
			s := in.Log.String()
			if len(s) > sent && !to.send(toStdout, s[sent:]) {
				return
			}
			sent = len(s)
			pods, _ := cluster.Find("", "pods")
			from := time.Now()
			o, ok := kubeFind(r, pods, ns, pod)
			pause = max(pause, 10*time.Since(from))
			if !ok || web.At(o, "status", "containerStatuses", "0", "state", "running") == nil {
				break
			}
		}
		to.end(`{"metadata":{},"status":"Success"}`)
		return
	}
	b.await()
	if !b.start(r, in, false, "kubernetes "+pick(attach, "attach", "exec"), over) {
		return
	}
	b.follow(ctx, func(s string) bool {
		if b.tty {
			return to.send(toStdout, s)
		}
		for _, ch := range []int{toStdout, toStderr} {
			if out := unframe(choose(s, false, fmt.Sprint(ch))); out != "" && !to.send(ch, out) {
				return false
			}
		}
		return true
	}, true, "12")
	code, done := b.exit()
	if !done {
		b.kill()
		return
	}
	st := web.O{"metadata", web.O{}, "status", "Success"}
	if code != 0 {
		st = web.O{"metadata", web.O{}, "status", "Failure", "message", fmt.Sprintf("command terminated with non-zero exit code: error executing command %v, exit code %d", args, code), "reason", "NonZeroExitCode", "details", web.O{"causes", web.A{web.O{"reason", "ExitCode", "message", fmt.Sprint(code)}}}}
	}
	to.end(web.Go.JSON(st))
}

// join takes the connection over in the form that the client asks for, or refuses it.
func join(r *web.Req, b *task) remote {
	up := r.Header.Get("Upgrade")
	switch {
	case strings.EqualFold(up, "websocket"):
		r.Idle(0)
		ws := r.Upgrade("v5.channel.k8s.io", "v4.channel.k8s.io", "v4.base64.channel.k8s.io", "channel.k8s.io")
		if ws == nil {
			return nil
		}
		return &socket{ws, b, ws.Subprotocol() == "v4.base64.channel.k8s.io"}
	case strings.EqualFold(up, "SPDY/3.1"):
		n := 2 + pick(b.input, 1, 0) + 1 // status and output, and either errors or, on a terminal, its size
		w, err := takeSPDY(r, "v4.channel.k8s.io", "v3.channel.k8s.io", "v2.channel.k8s.io", "channel.k8s.io")
		if err != nil {
			return nil
		}
		w.b, w.want = b, n
		return w
	}
	kubeFail(r, 400, "BadRequest", "Upgrade request required", nil)
	return nil
}

// socket is a remote on a WebSocket: each message starts with the number of its stream.
type socket struct {
	ws    *websocket.Conn
	b     *task
	coded bool // the messages are text, with the number as a digit and the rest in base64
}

func (s *socket) send(ch int, p string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if s.coded {
		return s.ws.Write(ctx, websocket.MessageText, []byte(fmt.Sprint(ch)+base64.StdEncoding.EncodeToString([]byte(p)))) == nil
	}
	return s.ws.Write(ctx, websocket.MessageBinary, append([]byte{byte(ch)}, p...)) == nil
}

func (s *socket) end(status string) {
	s.send(toStatus, status)
	_ = s.ws.Close(websocket.StatusNormalClosure, "")
}

func (s *socket) read(ctx context.Context) {
	for {
		_, p, err := s.ws.Read(ctx)
		if err != nil {
			return
		}
		if len(p) == 0 {
			continue
		}
		ch, data := p[0], p[1:]
		if s.coded {
			ch -= '0'
			if data, err = base64.StdEncoding.DecodeString(string(data)); err != nil {
				return
			}
		}
		switch ch {
		case toStdin:
			if !s.b.give(data) {
				return
			}
		case 255: // the client closed a stream
			if len(data) > 0 && data[0] == toStdin {
				_ = s.b.typed.Close()
			}
		}
	}
}

// give hands the task some input. One that takes none, or no more, loses it.
func (b *task) give(p []byte) bool {
	if !b.input || len(p) == 0 {
		return true
	}
	_, err := b.typed.Write(p)
	return err == nil || errors.Is(err, io.ErrClosedPipe)
}

// wired is a remote on SPDY.
type wired struct {
	*spdy
	conn io.ReadWriteCloser
	in   io.Reader
	b    *task
	want int // how many streams the client opens before anything can start

	mu    sync.Mutex
	ids   map[int]uint32
	kinds map[uint32]int
	ready chan struct{}
}

// takeSPDY answers a request to go over to SPDY, with the first of the protocols that the client knows.
func takeSPDY(r *web.Req, protocols ...string) (*wired, error) {
	var offered []string
	for _, v := range r.Header.Values("X-Stream-Protocol-Version") {
		for p := range strings.SplitSeq(v, ",") {
			offered = append(offered, strings.TrimSpace(p))
		}
	}
	head := "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: SPDY/3.1\r\n"
	if i := slices.IndexFunc(protocols, func(p string) bool { return slices.Contains(offered, p) }); i >= 0 {
		head += "X-Stream-Protocol-Version: " + protocols[i] + "\r\n"
	} else if len(offered) > 0 {
		kubeFail(r, 403, "Forbidden", fmt.Sprintf("unable to upgrade: unable to negotiate protocol: client supports [%s], server accepts [%s]", event.Cut(strings.Join(offered, " "), 200), strings.Join(protocols, " ")), nil)
		return nil, errSPDY
	}
	r.Idle(0)
	conn, in, err := r.Hijack(head + "\r\n")
	if err != nil {
		return nil, err
	}
	return &wired{spdy: newSPDY(conn), conn: conn, in: in, ids: map[int]uint32{}, kinds: map[uint32]int{}, ready: make(chan struct{})}, nil
}

func (w *wired) read(ctx context.Context) {
	names := map[string]int{"stdin": toStdin, "stdout": toStdout, "stderr": toStderr, "error": toStatus, "resize": toResize}
	_ = w.serve(w.in, func(id uint32, h http.Header) error {
		n, ok := names[h.Get("streamtype")]
		if !ok || ctx.Err() != nil {
			return errSPDY
		}
		w.mu.Lock()
		defer w.mu.Unlock()
		if _, twice := w.ids[n]; twice {
			return errSPDY
		}
		w.ids[n], w.kinds[id] = id, n
		if len(w.ids) == w.want {
			close(w.ready)
		}
		return w.accept(id)
	}, func(id uint32, p []byte, fin bool) error {
		w.mu.Lock()
		n, ok := w.kinds[id]
		w.mu.Unlock()
		if ok && n == toStdin {
			if !w.b.give(p) {
				return errSPDY
			}
			if fin {
				_ = w.b.typed.Close()
			}
		}
		return nil
	})
}

// stream waits for the client to open a stream, which it does at once or never.
func (w *wired) stream(n int) (uint32, bool) {
	t := time.NewTimer(10 * time.Second)
	defer t.Stop()
	select {
	case <-w.ready:
	case <-t.C:
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	id, ok := w.ids[n]
	return id, ok
}

func (w *wired) send(ch int, s string) bool {
	id, ok := w.stream(ch)
	return ok && w.spdy.send(id, s, false) == nil
}

func (w *wired) end(status string) {
	for _, ch := range []int{toStdout, toStderr, toStatus} {
		if id, ok := w.stream(ch); ok {
			_ = w.spdy.send(id, pick(ch == toStatus, status, ""), true)
		}
	}
	wait(context.Background(), 300*time.Millisecond) // the client hangs up when it has read it all
	_ = w.conn.Close()
}

// podForward is kubectl port-forward: connections to what listens in the pod, in memory.
func podForward(r *web.Req, ns, pod string) {
	r.Command("port-forward "+pod, map[string]any{"namespace": ns, "ports": r.Query()["ports"]})
	const protocol = "portforward.k8s.io"
	var conn io.ReadWriter
	var in io.Reader
	switch up := r.Header.Get("Upgrade"); {
	case strings.EqualFold(up, "websocket"):
		r.Idle(0)
		ws := r.Upgrade("SPDY/3.1+" + protocol)
		if ws == nil {
			return
		}
		c := websocket.NetConn(r.Context(), ws, websocket.MessageBinary)
		defer func() { _ = c.Close() }()
		conn, in = c, c
	case strings.EqualFold(up, "SPDY/3.1"):
		w, err := takeSPDY(r, protocol)
		if err != nil {
			return
		}
		conn, in = w.conn, w.in
	default:
		kubeFail(r, 400, "BadRequest", "Upgrade request required", nil)
		return
	}
	type pair struct {
		port       string
		data, fail uint32
		got        bool
		to         io.ReadWriteCloser
	}
	s := newSPDY(conn)
	var sys *shell.Sys
	if in, ok := podBox(r, ns, pod, ""); ok {
		sys = in.Shell(shell.Options{Sess: r.Sess}).Sys()
	}
	ctx, gone := context.WithCancel(r.Context())
	defer gone()
	var open atomic.Int32
	pairs, of := map[string]*pair{}, map[uint32]*pair{}
	_ = s.serve(in, func(id uint32, h http.Header) error {
		p := pairs[h.Get("requestid")]
		if p == nil {
			if len(pairs) >= 1024 {
				return errSPDY
			}
			p = &pair{port: event.Cut(h.Get("port"), 5)}
			pairs[h.Get("requestid")] = p
		}
		if h.Get("streamtype") == "data" {
			p.data, of[id] = id, p
		} else {
			p.fail = id
		}
		if err := s.accept(id); err != nil || p.data == 0 || p.fail == 0 {
			return err
		}
		if sys != nil && shell.Dial != nil && open.Load() < 32 {
			if c, err := shell.Dial(ctx, sys, "tcp", "127.0.0.1", p.port); err == nil && c != nil {
				p.to = c
				context.AfterFunc(ctx, func() { _ = c.Close() })
				open.Add(1)
				r.Sess.Go(func() {
					defer open.Add(-1)
					b := make([]byte, 16<<10)
					for {
						n, err := c.Read(b)
						if n > 0 && s.send(p.data, string(b[:n]), false) != nil || err != nil {
							break
						}
					}
					_ = s.send(p.data, "", true)
					_ = s.send(p.fail, "", true)
				})
				return nil
			}
		}
		msg := fmt.Sprintf("error forwarding port %s to pod %s, uid : failed to execute portforward in network namespace %q: failed to connect to localhost:%[1]s inside namespace %[2]q, IPv4: dial tcp4 127.0.0.1:%[1]s: connect: connection refused IPv6 dial tcp6: address localhost: no suitable address found ", p.port, r.M.Seed.Hex("kube/sandbox/"+pod, 64), "/var/run/netns/cni-"+r.M.Seed.UUID("kube/netns/"+pod))
		if err := s.send(p.fail, msg, true); err != nil {
			return err
		}
		return s.send(p.data, "", true)
	}, func(id uint32, p []byte, fin bool) error {
		x := of[id]
		if x != nil && x.to != nil {
			if len(p) > 0 {
				if _, err := x.to.Write(p); err != nil {
					return nil //nolint:nilerr // the other side has hung up, and says so itself
				}
			}
			if fin && len(p) == 0 {
				defer func() { _ = x.to.Close() }()
			}
		}
		if x != nil && !x.got && len(p) > 0 {
			x.got = true
			r.Command("port-forward "+pod+" "+x.port, map[string]any{"namespace": ns, "sent": event.Cut(strings.ToValidUTF8(string(p), "."), 4096)})
		}
		return nil
	})
}
