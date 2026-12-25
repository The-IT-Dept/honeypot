// Package mysql is the pretend MySQL server. It asks for passwords in the way that gets them in clear, and answers from a made-up database. It never asks a client for one of its own files, though the protocol would let it.
package mysql

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"sync/atomic"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/data/sqldb"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
)

func init() { svc.Register("mysql", New) }

const (
	maxPacket = 16 << 20
	maxLogin  = 64 << 10
)

type service struct {
	d       svc.Deps
	sources *wire.Sources[*source]
	ids     atomic.Uint32
}

type source struct {
	*sqldb.Store
	old  atomic.Bool // its client does not know caching_sha2_password
	runs runs
}

// New makes the service. It has no options.
func New(d svc.Deps) (any, error) {
	s := &service{d: d}
	s.ids.Store(uint32(900 + int(time.Since(d.Machine.Boot).Minutes())/4))
	s.sources = sourcesOf(d)
	return s, wire.Options(d, "mysql")
}

func sourcesOf(d svc.Deps) *wire.Sources[*source] {
	open := sqldb.Opener(d.Machine, sqldb.MySQL)
	return wire.SourcesOf(d, "mysql", func(q *wire.Quota) *source { return &source{Store: open(q)} })
}

// Client is a conversation of a program on this machine with the server, on behalf of a visitor who is in as user: he
// finds what he would find over the network, and what he changes there is changed here. Call Done after each request.
func Client(d svc.Deps, sess *svc.Session, user string) *sqldb.Session {
	at := sess.Src.Addr()
	x := &sqldb.Session{D: sqldb.MySQL, Deps: d.Seen(at), Sess: sess, Store: sourcesOf(d).For(at).Store, User: user, Host: "localhost", ID: 900 + int(time.Since(d.Machine.Boot).Minutes())/4, Version: world.MySQL.Version}
	x.Arrived()
	return x
}

type conn struct {
	*service
	c       *svc.Conn
	r       *wire.Reader
	src     *source
	salt    []byte
	seq     byte
	caps    uint32
	more    byte   // moreResults or 0
	warned  int    // of the result being sent
	dropped int    // 1 after DROP DATABASE: the high half of the status
	out     []byte // packets not sent yet
	sql     *sqldb.Session
	stmts   map[uint32]string
	peer    string // the user of the machine at the other end of the Unix socket
	host    string // where the client is
	run     int    // of the server of its source
}

// read returns the next packet's content, joined if it came in several.
func (x *conn) read() ([]byte, error) { return x.readUpTo(maxLogin) }

func (x *conn) readUpTo(limit int) ([]byte, error) {
	var all []byte
	for {
		h, err := x.r.Next(4, 4)
		if err != nil {
			return nil, err
		}
		n := int(h[0]) | int(h[1])<<8 | int(h[2])<<16
		x.seq = h[3] + 1
		if n+len(all) > limit {
			return h, wire.ErrTooBig
		}
		b, err := x.r.Next(n, limit)
		if err != nil {
			return nil, err
		}
		if all = append(all, b...); n < 0xffffff {
			return all, nil
		}
	}
}

// packet queues one.
func (x *conn) packet(b []byte) {
	x.out = append(x.out, byte(len(b)), byte(len(b)>>8), byte(len(b)>>16), x.seq)
	x.out = append(x.out, b...)
	x.seq++
}

func (x *conn) flush() error {
	_, err := x.c.Write(x.out)
	x.out = x.out[:0]
	return err
}

func (x *conn) write(b []byte) error { x.packet(b); return x.flush() }

func (x *conn) fail(code int, state, msg string) {
	b := append(binary.LittleEndian.AppendUint16([]byte{0xff}, uint16(code)), "#"+(state + "HY000")[:5]...)
	x.packet(append(b, msg[:min(len(msg), 512)]...))
}

func lenenc(b []byte, n uint64) []byte {
	switch {
	case n < 0xfb:
		return append(b, byte(n))
	case n < 1<<16:
		return append(b, 0xfc, byte(n), byte(n>>8))
	case n < 1<<24:
		return append(b, 0xfd, byte(n), byte(n>>8), byte(n>>16))
	}
	return binary.LittleEndian.AppendUint64(append(b, 0xfe), n)
}

func str(b []byte, s string) []byte { return append(lenenc(b, uint64(len(s))), s...) }

// moreResults is the status bit that says another result follows this one.
const moreResults = 8

func (x *conn) ok(affected int, id int64) {
	x.packet(append(lenenc(lenenc([]byte{0}, uint64(affected)), uint64(max(0, id))), x.state(), byte(x.dropped), byte(x.warned), byte(x.warned>>8)))
}

// state is autocommit, whether a transaction is open, and whether more results follow.
func (x *conn) state() byte {
	b := x.more
	if x.sql == nil || x.sql.Autocommit() {
		b |= 2
	}
	if x.sql != nil && x.sql.Tx() == 'T' {
		b |= 1
	}
	return b
}

// eof ends the columns or the rows of a result.
func (x *conn) eof(last bool) {
	switch {
	case x.caps&capDeprecEOF == 0:
		x.packet([]byte{0xfe, byte(x.warned), byte(x.warned >> 8), x.state(), 0})
	case last:
		x.packet([]byte{0xfe, 0, 0, x.state(), 0, byte(x.warned), byte(x.warned >> 8)})
	}
}

// Serve implements svc.Service.
func (s *service) Serve(ctx context.Context, c *svc.Conn) {
	c.Sess.SetPersona("linux")
	c.SetIdle(10 * time.Second) // connect_timeout
	x := &conn{service: s, c: c, r: wire.NewReader(c), src: s.sources.For(c.Sess.Src.Addr()), salt: salt(), stmts: map[uint32]string{}}
	defer func() { x.r.Release() }()
	x.peer, x.host = svc.Peer(ctx), c.Sess.Src.Addr().String()
	if x.peer != "" {
		x.host = "localhost"
	}
	id := x.src.runs.enter(x, func() uint32 { return s.ids.Add(1) })
	defer x.src.runs.leave(x)
	if x.write(greeting(world.MySQL.Version, id, x.salt)) != nil {
		return
	}
	first, _ := x.r.Peek(4)
	b, err := x.read()
	if err != nil || x.seq > 2 {
		if !errors.Is(err, io.EOF) || len(first) > 0 {
			wire.Payload(c.Sess, append(first[:len(first):len(first)], x.r.Rest()...), "not a login")
			x.seq = 1
			x.fail(1043, "08S01", "Bad handshake")
			_ = x.flush()
		}
		return
	}
	r, err := parseResponse(b)
	if err == nil && r.caps&capSSL != 0 && len(b) == 32 {
		up, ur, terr := wire.StartTLS(ctx, c, x.r, s.d)
		if terr != nil {
			return
		}
		x.r.Release()
		x.c, x.r = up, ur
		if b, err = x.read(); err != nil {
			return
		}
		r, err = parseResponse(b)
	}
	if err != nil {
		wire.Payload(c.Sess, b, err.Error())
		x.fail(1043, "08S01", "Bad handshake")
		_ = x.flush()
		return
	}
	x.caps = r.caps
	if !x.login(r) {
		return
	}
	x.sql = &sqldb.Session{D: sqldb.MySQL, Deps: s.d.Seen(c.Sess.Src.Addr()), Sess: c.Sess, Store: x.src.Store, User: r.user, Host: x.host, ID: int(id), Version: world.MySQL.Version}
	_, public := key()
	x.sql.Facts = map[string]string{"Caching_sha2_password_rsa_public_key": string(public), "Rsa_public_key": string(public)}
	x.sql.Greeted(r.charset)
	x.sql.Arrived()
	if r.db != "" && x.sql.UseDB(r.db) != nil {
		x.fail(1049, "42000", "Unknown database '"+r.db+"'")
		_ = x.flush()
		return
	}
	x.ok(0, 0)
	x.c.SetIdle(0) // wait_timeout is eight hours
	for ctx.Err() == nil && x.flush() == nil {
		x.r.Release()
		b, err := x.readUpTo(maxPacket)
		if err != nil {
			if errors.Is(err, wire.ErrTooBig) {
				x.fail(1153, "08S01", "Got a packet bigger than 'max_allowed_packet' bytes")
				_ = x.flush()
			}
			return
		}
		if x.src.runs.over(x) {
			x.fail(1053, "08S01", "Server shutdown in progress")
			_ = x.flush()
			return
		}
		if len(b) == 0 || !x.command(ctx, b[0], b[1:]) {
			_ = x.flush()
			return
		}
		if x.sql.Halt {
			_ = x.flush()
			x.halt()
			return
		}
	}
}

// command answers one, and reports whether the conversation goes on.
func (x *conn) command(ctx context.Context, cmd byte, b []byte) bool {
	switch cmd {
	case 0x01: // quit
		return false
	case 0x02: // use a database
		wire.Command(x.c.Sess, "USE "+string(b))
		if e := x.sql.UseDB(string(b)); e != nil {
			x.fail(e.Code, e.State, e.Msg)
			return true
		}
		x.ok(0, 0)
	case 0x03:
		q := &cursor{b: b}
		if x.caps&capQueryAttrs != 0 {
			if n := q.lenenc(); q.lenenc() != 1 || n > 0 { // attributes: skip to the text as best we can
				q.take((n+7)/8 + 1 + n*3)
			}
		}
		x.query(ctx, string(q.b), nil, false)
	case 0x04: // list a table's fields
		name := (&cursor{b: b}).text()
		wire.Command(x.c.Sess, "FIELD LIST "+name)
		v := x.sql.Preview(ctx, "select * from `"+strings.ReplaceAll(name, "`", "``")+"`")
		if v.Err != nil {
			x.fail(v.Err.Code, v.Err.State, v.Err.Msg)
			return true
		}
		for i, c := range v.Cols {
			x.packet(append(x.column(c, v.Meta[i]), 0xfb))
		}
		x.eof(true)
	case 0x09:
		x.packet([]byte(x.sql.Statistics()))
	case 0x0e, 0x1f: // ping, reset
		if x.ok(0, 0); cmd == 0x1f {
			clear(x.stmts)
		}
	case 0x11: // change user
		c := &cursor{b: b}
		r := response{caps: x.caps, user: c.text()}
		r.auth, r.db = c.take(uint64(c.u8())), c.text()
		c.take(2)
		if r.plugin = c.text(); r.plugin == "" {
			r.plugin = nativePassword
		}
		if !x.login(r) {
			return false
		}
		if x.sql.User = r.user; r.db != "" && x.sql.UseDB(r.db) != nil {
			x.fail(1049, "42000", "Unknown database '"+r.db+"'")
			return true
		}
		x.sql.Arrived()
		x.ok(0, 0)
	case 0x16:
		x.prepare(ctx, string(b))
	case 0x17:
		x.execute(ctx, b)
	case 0x19: // close a statement: no answer
		if len(b) >= 4 {
			delete(x.stmts, binary.LittleEndian.Uint32(b))
		}
	case 0x18: // long data: no answer
	case 0x1a:
		x.ok(0, 0)
	case 0x1b: // multiple statements on or off
		x.eof(true)
	case 0x12, 0x1e: // binlog dump
		wire.Note(x.c.Sess, "mysql.binlog_dump")
		x.fail(1236, "HY000", "Could not find first log file name in binary log index file")
	default:
		wire.Payload(x.c.Sess, append([]byte{cmd}, b...), "unknown command")
		x.fail(1047, "08S01", "Unknown command")
	}
	return true
}

// maxHeld is how much of an answer is held before some of it is sent.
const maxHeld = 256 << 10

func (x *conn) query(ctx context.Context, q string, args []sqldb.Value, bin bool) {
	wire.Command(x.c.Sess, q)
	x.sql.Args = args
	res := x.sql.Exec(ctx, q)
	defer x.sql.Done()
	if len(res) == 0 && strings.Trim(q, " \t\r\n;") != "" { // a comment is a statement, which does nothing
		x.ok(0, 0)
		return
	}
	if len(res) == 0 {
		x.fail(1065, "42000", "Query was empty")
		return
	}
	for i, r := range res {
		if x.more = 0; i < len(res)-1 {
			x.more = moreResults
		}
		x.warned, x.dropped = r.Warnings, 0
		if r.Err == nil && (r.Tag == "DROP DATABASE" || r.Tag == "DROP SCHEMA") {
			x.dropped = 1
		}
		switch {
		case r.Err != nil:
			x.fail(r.Err.Code, r.Err.State, r.Err.Msg)
		case r.Cols == nil:
			x.ok(r.Affected, r.LastID)
		default:
			x.packet(lenenc(nil, uint64(len(r.Cols))))
			for i, c := range r.Cols {
				x.packet(x.column(c, r.Meta[i]))
			}
			x.eof(false)
			for _, row := range r.Rows {
				x.packet(encode(row, r.Meta, bin))
				if len(x.out) > maxHeld {
					if x.flush() != nil {
						return
					}
				}
			}
			x.eof(true)
			if t, how, ok := sqldb.Whole(q, x.sql.DB); ok && len(res) == 1 {
				wire.Dumped(x.c.Sess, "mysql/"+t, how, r.Bytes())
			}
		}
	}
	x.more, x.warned, x.dropped = 0, 0, 0
}

const maxStmts = 64

func (x *conn) prepare(ctx context.Context, q string) {
	wire.Command(x.c.Sess, q, "prepared", true)
	if len(x.stmts) >= maxStmts || len(q) > 64<<10 {
		x.fail(1461, "42000", "Can't create more than max_prepared_stmt_count statements (current value: 16382)")
		return
	}
	v := x.sql.Preview(ctx, q)
	if v.Err != nil {
		x.fail(v.Err.Code, v.Err.State, v.Err.Msg)
		return
	}
	id := uint32(len(x.stmts) + 1)
	for x.stmts[id] != "" {
		id++
	}
	x.stmts[id] = q + " "
	n := sqldb.Params(q, sqldb.MySQL)
	b := binary.LittleEndian.AppendUint32([]byte{0}, id)
	b = binary.LittleEndian.AppendUint16(b, uint16(len(v.Cols)))
	b = binary.LittleEndian.AppendUint16(b, uint16(n))
	x.packet(append(b, 0, 0, 0))
	for range min(n, 65535) {
		x.packet(x.column(sqldb.Column{Name: "?"}, sqldb.Meta{Code: 253, Size: 21845, Dec: 31, Text: true}))
	}
	if n > 0 {
		x.eof(false)
	}
	for i, c := range v.Cols {
		x.packet(x.column(c, v.Meta[i]))
	}
	if len(v.Cols) > 0 {
		x.eof(false)
	}
}

func (x *conn) execute(ctx context.Context, b []byte) {
	c := &cursor{b: b}
	id := c.take(4)
	c.take(5)
	q := ""
	if !c.bad {
		q = x.stmts[binary.LittleEndian.Uint32(id)]
	}
	if q == "" {
		x.fail(1243, "HY000", "Unknown prepared statement handler given to mysqld_stmt_execute")
		return
	}
	args, ok := params(c, sqldb.Params(q, sqldb.MySQL), x.caps&capQueryAttrs != 0)
	if !ok {
		x.fail(1210, "HY000", "Incorrect arguments to mysqld_stmt_execute")
		return
	}
	x.query(ctx, q, args, true)
}

// params reads a prepared statement's arguments.
func params(c *cursor, n int, attrs bool) ([]sqldb.Value, bool) {
	if n == 0 {
		return nil, true
	}
	if n > 1024 {
		return nil, false
	}
	if attrs && len(c.b) > 0 && int(c.b[0]) == n { // the count, if the client sent it
		c.u8()
	}
	nulls := c.take(uint64(n+7) / 8)
	if c.u8() != 1 || c.bad {
		return nil, false
	}
	kinds := make([]uint16, n)
	for i := range kinds {
		k := c.take(2)
		if c.bad {
			return nil, false
		}
		if kinds[i] = binary.LittleEndian.Uint16(k); attrs {
			c.str() // the attribute's name, and for a parameter nothing
		}
	}
	out := make([]sqldb.Value, n)
	for i, k := range kinds {
		if nulls[i/8]&(1<<(i%8)) != 0 {
			continue
		}
		var w [8]byte
		size := map[uint16]uint64{1: 1, 2: 2, 3: 4, 8: 8, 9: 4, 13: 2, 4: 4, 5: 8}[k&0xff]
		switch {
		case k&0xff == 6:
		case k&0xff == 4 || k&0xff == 5:
			copy(w[:], c.take(size))
			out[i] = floating(w, size)
		case size > 0:
			copy(w[:], c.take(size))
			out[i] = whole(w, size, k&0x8000 != 0)
		case k&0xff == 7 || k&0xff == 10 || k&0xff == 11 || k&0xff == 12:
			out[i] = date(c.take(uint64(c.u8())))
		default:
			out[i] = sqldb.Value{S: c.str(), T: sqldb.Text}
		}
	}
	return out, !c.bad
}
