// Package mongodb is the pretend MongoDB server, open to all as so many are. Bots list the databases, take a sample, drop
// everything and leave a ransom note: each source gets its own copy to do that to.
package mongodb

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync/atomic"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/svc"
)

func init() { svc.Register("mongodb", New) }

const (
	version    = "7.0.50"
	maxMessage = 16 << 20 // the real one takes 48 MB, and 16 for a document
	// maxDocument is what may come out of a query: there is some room for what goes round a document.
	maxDocument = 16<<20 + 16<<10
	opReply     = 1
	opQuery     = 2004
	opZip       = 2012
	opMsg       = 2013
)

type service struct {
	d       svc.Deps
	facts   facts
	sources *wire.Sources[*store]
	ids     atomic.Int32
	made    atomic.Uint32 // ObjectIds
	process oid
	keys    keys
}

// New makes the service. It has no options.
func New(d svc.Deps) (any, error) {
	f, err := readFacts()
	if err != nil {
		return nil, err
	}
	s := &service{d: d, facts: f, process: newID(d.Machine, "topology", d.Machine.Boot)}
	base := company(d.Machine)
	s.made.Store(uint32(d.Machine.Seed.Int("mongo/counter", 1<<23)))
	s.ids.Store(int32(400 + int(time.Since(d.Machine.Boot).Hours())))
	s.sources = wire.SourcesOf(d, "mongodb", func(q *wire.Quota) *store { return newStore(base(), q) })
	return s, wire.Options(d, "mongodb")
}

type conn struct {
	*service
	c      *svc.Conn
	st     *store
	id     int32
	reqs   uint32
	said   bool // the client has been described in the log
	scram  *scram
	name   string // who logged in
	authDB string
	charge func(n int) bool // for the message being answered
}

// Serve implements svc.Service.
func (s *service) Serve(ctx context.Context, c *svc.Conn) {
	c.Sess.SetPersona("linux")
	r := wire.NewReader(c)
	defer func() { r.Release() }()
	x := &conn{service: s, c: c, st: s.sources.For(c.Sess.Src.Addr()), id: s.ids.Add(1)}
	for ctx.Err() == nil {
		r.Release()
		h, err := r.Next(16, 16)
		if err != nil {
			if !errors.Is(err, io.EOF) {
				wire.Payload(c.Sess, h, "cut short")
			}
			return
		}
		if h[0] == 0x16 && h[1] == 3 && x.c == c && x.reqs == 0 { // TLS on the same port, as preferTLS has it
			up, ur, err := wire.StartTLS(ctx, c, wire.NewReader(io.MultiReader(bytes.NewReader(h), r)), s.d)
			if err != nil {
				return
			}
			r.Release()
			x.c, r = up, ur
			continue
		}
		if string(h[:4]) == "GET " {
			wire.Payload(c.Sess, append(h, r.Rest()...), "http")
			_, _ = io.WriteString(x.c, "HTTP/1.0 200 OK\r\nConnection: close\r\nContent-Type: text/plain\r\nContent-Length: 85\r\n\r\nIt looks like you are trying to access MongoDB over HTTP on the native driver port.\r\n")
			return
		}
		n, op := int(int32(binary.LittleEndian.Uint32(h))), binary.LittleEndian.Uint32(h[12:])
		if n < 16 || n > maxMessage || op != opMsg && op != opQuery && op != opZip && (op < 2001 || op > 2007) {
			wire.Payload(c.Sess, append(h, r.Rest()...), "not a MongoDB message")
			return
		}
		b, err := r.Next(n-16, maxMessage)
		if err != nil {
			return
		}
		x.reqs++
		if x.serve(ctx, h, b, op) != nil {
			return
		}
	}
}

// serve answers one message, which holds memory until the answer is out.
func (x *conn) serve(ctx context.Context, h, b []byte, op uint32) error {
	hold, mine := budget.From(ctx), 0
	defer func() { hold.Release(int64(mine)) }()
	x.charge = func(n int) bool {
		if hold.Charge(int64(n)) != nil {
			return false
		}
		mine += n
		return true
	}
	if !x.charge(len(b)) {
		return budget.ErrSpent
	}
	id := binary.LittleEndian.Uint32(h[4:])
	var out []byte
	var err error
	switch op {
	case opMsg:
		out, err = x.msg(ctx, id, b)
	case opQuery:
		out, err = x.query(ctx, id, b)
	default:
		wire.Payload(x.c.Sess, append(h, b...), fmt.Sprintf("legacy opcode %d", op))
		return errBSON
	}
	if err != nil {
		wire.Payload(x.c.Sess, append(h, b...), err.Error())
		return err
	}
	_, err = x.c.Write(out)
	return err
}

// frame puts a header on a reply.
func (x *conn) frame(to, op uint32, head []byte, res doc) ([]byte, error) {
	n, _ := size(res, 2*maxDocument)
	if n += 16 + len(head); n > 2*maxDocument || !x.charge(n) {
		return nil, budget.ErrSpent
	}
	b := binary.LittleEndian.AppendUint32(make([]byte, 0, n), uint32(n))
	b = binary.LittleEndian.AppendUint32(b, 1000+x.reqs)
	b = binary.LittleEndian.AppendUint32(b, to)
	return res.append(append(binary.LittleEndian.AppendUint32(b, op), head...)), nil
}

// msg answers an OP_MSG. Documents sent beside the command count as a field of it.
func (x *conn) msg(ctx context.Context, id uint32, b []byte) ([]byte, error) {
	if len(b) < 5 {
		return nil, errBSON
	}
	flags := binary.LittleEndian.Uint32(b)
	b = b[4:]
	if flags&1 != 0 && len(b) >= 4 { // a checksum
		b = b[:len(b)-4]
	}
	var cmd doc
	var more []field
	dec := &decoder{left: maxFields, deep: maxDepth, charge: x.charge}
	for len(b) > 0 {
		kind := b[0]
		var err error
		switch b = b[1:]; kind {
		case 0:
			if cmd, b, err = dec.doc(b, 0); err != nil {
				return nil, err
			}
		case 1:
			if len(b) < 5 {
				return nil, errBSON
			}
			n := int(int32(binary.LittleEndian.Uint32(b)))
			if n < 5 || n > len(b) {
				return nil, errBSON
			}
			name, _, ok := strings.Cut(string(b[4:min(n, 260)]), "\x00")
			if !ok {
				return nil, errBSON
			}
			seq := b[5+len(name) : n]
			b = b[n:]
			var l array
			for len(seq) > 0 {
				var d doc
				if d, seq, err = dec.doc(seq, 0); err != nil {
					return nil, err
				}
				l = append(l, d)
			}
			more = append(more, field{name, l})
		default:
			return nil, errBSON
		}
	}
	if len(cmd) == 0 {
		return nil, errBSON
	}
	res := x.run(ctx, append(cmd, more...), cmd.str("$db"), false)
	if flags&2 != 0 { // the client wants no answer
		return nil, nil
	}
	return x.frame(id, opMsg, []byte{0, 0, 0, 0, 0}, res)
}

// query answers an OP_QUERY, which clients still use for their first hello.
func (x *conn) query(ctx context.Context, id uint32, b []byte) ([]byte, error) {
	if len(b) < 4 {
		return nil, errBSON
	}
	ns, _, ok := strings.Cut(string(b[4:min(len(b), 300)]), "\x00")
	if b = b[min(len(b), 4+len(ns)+1):]; !ok || len(b) < 8 {
		return nil, errBSON
	}
	cmd, _, err := (&decoder{left: maxFields, deep: maxDepth, charge: x.charge}).doc(b[8:], 0)
	if err != nil {
		return nil, err
	}
	if q, ok := cmd.get("$query").(doc); ok {
		cmd = q
	}
	db, coll, _ := strings.Cut(ns, ".")
	var res doc
	if coll != "$cmd" || len(cmd) == 0 {
		wire.Command(x.c.Sess, ns+".find("+cmd.String()+")", "legacy", true)
		res = failure(5739101, "Location5739101", "OP_QUERY is no longer supported. The client driver may require an upgrade. For more details see https://dochub.mongodb.org/core/legacy-opcode-removal")
	} else {
		res = x.run(ctx, cmd, db, true)
	}
	return x.frame(id, opReply, []byte{8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0}, res)
}

func failure(code int, name, msg string) doc {
	return doc{{"ok", 0.0}, {"errmsg", msg}, {"code", code}, {"codeName", name}}
}

// client records what the driver says of itself, once.
func (x *conn) client(cmd doc) {
	c, ok := cmd.get("client").(doc)
	if !ok || x.said {
		return
	}
	x.said = true
	d, _ := c.get("driver").(doc)
	x.c.Sess.Log(event.Event{Kind: "client.hello", Client: d.str("name") + " " + d.str("version"), Data: map[string]any{"client": c.String()}})
}

func (x *conn) hello(cmd doc, legacy bool) doc {
	x.client(cmd)
	r := doc{}
	if legacy {
		r = append(r, field{"helloOk", true}, field{"ismaster", true})
	} else {
		r = append(r, field{"isWritablePrimary", true})
	}
	r = append(r, field{"topologyVersion", doc{{"processId", x.process}, {"counter", int64(0)}}}, field{"maxBsonObjectSize", 16777216}, field{"maxMessageSizeBytes", 48000000},
		field{"maxWriteBatchSize", 100000}, field{"localTime", time.Now().UTC()}, field{"logicalSessionTimeoutMinutes", 30}, field{"connectionId", x.id}, field{"minWireVersion", 0},
		field{"maxWireVersion", 21}, field{"readOnly", false})
	if m := cmd.str("saslSupportedMechs"); m != "" {
		r = append(r, field{"saslSupportedMechs", array{"SCRAM-SHA-256", "SCRAM-SHA-1"}})
	}
	if a, ok := cmd.get("speculativeAuthenticate").(doc); ok {
		if s := x.sasl(a, a.str("db")); s.get("ok") == 1.0 {
			r = append(r, field{"speculativeAuthenticate", s[:len(s)-1]})
		}
	}
	return append(r, field{"ok", 1.0})
}
