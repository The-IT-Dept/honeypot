package redis

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/net/wire"
)

const (
	maxTopics = 256
	maxPush   = 1 << 20 // waiting for one client
	maxQueue  = 32 << 20
)

// send gives a client what another one did. Who does not read it is hung up on, as the real one does.
func (x *conn) send(s string, by *conn) {
	if x == by {
		x.o.raw(s)
		return
	}
	if len(x.push)+len(s) > maxPush {
		x.kill(by)
		return
	}
	x.push = append(x.push, s...)
	select {
	case x.wake <- struct{}{}:
	default: // it is awake
	}
}

// listen starts sending what others do to this client.
func (x *conn) listen(ctx context.Context) {
	if x.wake != nil {
		return
	}
	x.wake = make(chan struct{}, 1)
	x.st.listeners = append(x.st.listeners, x)
	x.c.Sess.Go(func() {
		for {
			select {
			case <-ctx.Done():
				return
			case _, ok := <-x.wake:
				if !ok {
					return
				}
			}
			x.st.mu.Lock()
			b := x.push
			x.push = nil
			x.st.mu.Unlock()
			if _, err := x.c.Write(b); err != nil {
				return
			}
		}
	})
}

// tell shows a command to those who MONITOR.
func (s *store) tell(by *conn, who string, a []string) {
	var b strings.Builder
	for _, l := range s.listeners {
		if !l.monitor || l == by {
			continue
		}
		if b.Len() == 0 {
			t := time.Now()
			fmt.Fprintf(&b, "+%d.%06d [%d %s]", t.Unix(), t.Nanosecond()/1000, by.db, who)
			for _, v := range a {
				if b.Len()+len(v) > maxPush/4 {
					break
				}
				b.WriteString(" " + repr(v))
			}
			b.WriteString("\r\n")
		}
		l.send(b.String(), by)
	}
}

// repr is a string in quotes, as Redis logs it.
func repr(s string) string {
	b := []byte{'"'}
	for _, c := range []byte(s) {
		switch i := strings.IndexByte("\\\"\n\r\t\a\b", c); {
		case i >= 0:
			b = append(b, '\\', "\\\"nrtab"[i])
		case c < ' ' || c > '~':
			b = fmt.Appendf(b, "\\x%02x", c)
		default:
			b = append(b, c)
		}
	}
	return string(append(b, '"'))
}

func monitor(x *conn, ctx context.Context, _ []string) {
	x.monitor = true
	x.listen(ctx)
	x.o.ok()
}

// event is a message of publish and subscribe.
func (o *out) event(what, topic string, null bool, n int) {
	if o.v3 {
		o.raw(">3\r\n")
	} else {
		o.array(3)
	}
	if o.bulk(what); null {
		o.null()
	} else {
		o.bulk(topic)
	}
	o.int(n)
}

func subscribe(x *conn, ctx context.Context, a []string) {
	x.listen(ctx)
	for _, t := range a[1:] {
		k := map[bool]string{true: "p", false: "c"}[a[0] == "psubscribe"] + t
		if !slices.Contains(x.topics, k) {
			if len(x.topics) >= maxTopics || len(t) > 4096 {
				x.bye = true
				return
			}
			x.topics = append(x.topics, k)
		}
		x.o.event(a[0], t, false, len(x.topics))
	}
}

func unsubscribe(x *conn, _ context.Context, a []string) {
	kind := "c"
	if a[0] == "punsubscribe" {
		kind = "p"
	}
	l := a[1:]
	if len(l) == 0 {
		for _, t := range x.topics {
			if t[:1] == kind {
				l = append(l, t[1:])
			}
		}
		if len(l) == 0 {
			x.o.event(a[0], "", true, len(x.topics))
		}
	}
	for _, t := range l {
		x.topics = slices.DeleteFunc(x.topics, func(s string) bool { return s == kind+t })
		x.o.event(a[0], t, false, len(x.topics))
	}
}

func publish(x *conn, _ context.Context, a []string) {
	n := 0
	for _, l := range x.st.listeners {
		o := &out{v3: l.o.v3}
		start := func(k int) {
			if o.v3 {
				o.raw(">" + strconv.Itoa(k) + "\r\n")
			} else {
				o.array(k)
			}
		}
		for _, t := range l.topics {
			switch {
			case t == "c"+a[1]:
				start(3)
				o.bulk("message")
			case t[0] == 'p' && glob(t[1:], a[1]):
				start(4)
				o.pair("pmessage", t[1:])
			default:
				continue
			}
			o.pair(a[1], a[2])
			n++
		}
		if o.Len() > 0 {
			l.send(o.String(), x)
		}
	}
	wire.Keep(x.d, x.c.Sess, a[2], "redis PUBLISH "+a[1])
	x.o.int(n)
}

func pubsub(x *conn, _ context.Context, a []string) {
	count := map[string]int{}
	patterns := map[string]bool{}
	for _, l := range x.st.listeners {
		for _, t := range l.topics {
			if t[0] == 'p' {
				patterns[t] = true
			} else {
				count[t[1:]]++
			}
		}
	}
	switch sub := strings.ToLower(a[1]); {
	case sub == "channels" && len(a) < 4:
		var l []string
		for t := range count {
			if len(a) == 2 || glob(a[2], t) {
				l = append(l, t)
			}
		}
		slices.Sort(l)
		x.o.list(l...)
	case sub == "numsub":
		x.o.array(2 * (len(a) - 2))
		for _, t := range a[2:] {
			x.o.bulk(t)
			x.o.int(count[t])
		}
	case sub == "numpat" && len(a) == 2:
		x.o.int(len(patterns))
	default:
		x.unknown(a, "PUBSUB HELP.")
	}
}

func multi(x *conn, _ context.Context, _ []string) {
	if x.multi != nil {
		x.o.fail("ERR MULTI calls can not be nested")
		return
	}
	x.multi, x.queued, x.broken = [][]string{}, 0, false
	x.o.ok()
}

// watched is a key that a transaction depends on.
type watched struct {
	db int
	k  string
}

func watch(x *conn, _ context.Context, a []string) {
	if x.multi != nil {
		x.o.fail("ERR WATCH inside MULTI is not allowed")
		return
	}
	if x.watch == nil {
		x.watch = map[watched]*value{}
	}
	for _, k := range a[1:] {
		w := watched{x.db, k}
		if _, ok := x.watch[w]; !ok && len(x.watch) < maxTopics {
			x.watch[w] = x.st.get(x.db, k)
		}
	}
	x.o.ok()
}

func exec(x *conn, ctx context.Context, _ []string) {
	if x.multi == nil {
		x.o.fail("ERR EXEC without MULTI")
		return
	}
	q, seen, broken := x.multi, x.watch, x.broken
	x.multi, x.watch, x.broken = nil, nil, false
	if broken {
		x.o.fail("EXECABORT Transaction discarded because of previous errors.")
		return
	}
	for w, v := range seen {
		if x.st.get(w.db, w.k) != v {
			x.o.none()
			return
		}
	}
	x.inside = true
	defer func() { x.inside = false }()
	x.o.array(len(q))
	for _, a := range q {
		x.st.tell(x, x.c.Sess.Src.String(), a)
		commands[a[0]].run(x, ctx, a)
	}
}

func discard(x *conn, _ context.Context, _ []string) {
	if x.multi == nil {
		x.o.fail("ERR DISCARD without MULTI")
		return
	}
	x.multi, x.watch, x.broken = nil, nil, false
	x.o.ok()
}
