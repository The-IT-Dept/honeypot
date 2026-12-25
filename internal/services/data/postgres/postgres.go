// Package postgres is the pretend PostgreSQL server. It asks for the password in clear, as pg_hba.conf's "password" method
// does, lets in who the policy of all services lets in, and answers from a made-up database. The roles of the applications
// have the rights they would have, and everybody else is a superuser. COPY … FROM PROGRAM, which is what most intruders come
// for, runs in the pretend shell.
package postgres

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/data/sqldb"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/svc"
)

func init() { svc.Register("postgres", New) }

const (
	release    = "16.16 (Ubuntu 16.16-0ubuntu0.24.04.1)"
	full       = "PostgreSQL " + release + " on x86_64-pc-linux-gnu, compiled by gcc (Ubuntu 13.3.0-6ubuntu2~24.04) 13.3.0, 64-bit"
	maxStartup = 10_000 // the real server's limit
	maxMessage = 16 << 20
)

type service struct {
	d       svc.Deps
	sources *wire.Sources[*sqldb.Store]
	pids    atomic.Uint32
}

// New makes the service. It has no options.
func New(d svc.Deps) (any, error) {
	s := &service{d: d}
	s.pids.Store(uint32(1_200_000 + d.Machine.Seed.Int("postgres/pid", 700_000)))
	s.sources = wire.SourcesOf(d, "postgres", sqldb.Opener(d.Machine, sqldb.Postgres))
	return s, wire.Options(d, "postgres")
}

// statement is a prepared one, and portal is one with its arguments.
type statement struct {
	sql    string
	params []uint32
	cols   []sqldb.Column // as the client was told
}

type portal struct {
	sql     string
	args    []sqldb.Value
	cols    []sqldb.Column
	formats []uint16 // of the results: 1 is binary
}

type conn struct {
	*service
	c       *svc.Conn
	r       *wire.Reader
	out     []byte
	sql     *sqldb.Session
	stmts   map[string]statement
	portals map[string]*portal
	broken  bool // skipping to the next Sync after an error
}

// msg queues a message.
func (x *conn) msg(kind byte, body []byte) {
	x.out = binary.BigEndian.AppendUint32(append(x.out, kind), uint32(len(body)+4))
	x.out = append(x.out, body...)
}

func (x *conn) flush() error {
	_, err := x.c.Write(x.out)
	x.out = x.out[:0]
	return err
}

func z(parts ...string) []byte { return []byte(strings.Join(parts, "\x00") + "\x00") }

func (x *conn) notice(kind byte, severity string, e *sqldb.Error) {
	b := z("S"+severity, "V"+severity, "C"+e.State, "M"+e.Msg[:min(len(e.Msg), 4096)])
	pos := ""
	if e.Pos > 0 {
		pos = strconv.Itoa(e.Pos)
	}
	for _, f := range [][2]string{{"D", e.Detail}, {"H", e.Hint}, {"P", pos}, {"W", e.Where}} {
		if f[1] != "" {
			b = append(b, z(f[0]+f[1])...)
		}
	}
	x.msg(kind, append(b, 0))
}

// fatal ends the conversation.
func (x *conn) fatal(state, text string) {
	x.notice('E', "FATAL", &sqldb.Error{State: state, Msg: text})
	_ = x.flush()
}

func (x *conn) fail(state, text string) {
	x.notice('E', "ERROR", &sqldb.Error{State: state, Msg: text})
}

func (x *conn) ready() { x.msg('Z', []byte{x.sql.Tx()}) }

// Serve implements svc.Service.
func (s *service) Serve(ctx context.Context, c *svc.Conn) {
	c.Sess.SetPersona("linux")
	c.SetIdle(time.Minute) // authentication_timeout
	x := &conn{service: s, c: c, r: wire.NewReader(c), stmts: map[string]statement{}, portals: map[string]*portal{}}
	defer func() { x.r.Release() }()
	params, ok := x.startup(ctx)
	if !ok {
		return
	}
	if !x.login(params, svc.Peer(ctx)) {
		return
	}
	x.c.SetIdle(0)
	for ctx.Err() == nil {
		x.r.Release()
		if x.r.Buffered() == 0 && x.flush() != nil {
			return
		}
		kind, b, err := x.read(maxMessage)
		if err != nil {
			if errors.Is(err, wire.ErrTooBig) {
				x.fatal("08P01", "invalid message length")
			}
			return
		}
		if !x.message(ctx, kind, b) {
			_ = x.flush()
			return
		}
	}
}

func (x *conn) read(limit int) (byte, []byte, error) {
	h, err := x.r.Next(5, 5)
	if err != nil {
		return 0, nil, err
	}
	b, err := x.r.Next(int(int32(binary.BigEndian.Uint32(h[1:])))-4, limit)
	return h[0], b, err
}

// startup reads packets until the client says who it is.
func (x *conn) startup(ctx context.Context) (map[string]string, bool) {
	for range 4 {
		h, err := x.r.Next(8, 8)
		if err != nil {
			if !errors.Is(err, io.EOF) {
				wire.Payload(x.c.Sess, h, "not a startup packet")
			}
			return nil, false
		}
		n, code := binary.BigEndian.Uint32(h), binary.BigEndian.Uint32(h[4:])
		if n < 8 || n > maxStartup { // the real server closes without a word
			wire.Payload(x.c.Sess, append(h, x.r.Rest()...), "not a startup packet")
			return nil, false
		}
		b, err := x.r.Next(int(n)-8, maxStartup)
		if err != nil {
			wire.Payload(x.c.Sess, append(h, b...), "cut short")
			return nil, false
		}
		major, minor := code>>16, code&0xffff
		switch {
		case code == 80877103: // TLS
			if _, err := io.WriteString(x.c, "S"); err != nil {
				return nil, false
			}
			up, r, err := wire.StartTLS(ctx, x.c, x.r, x.d)
			if err != nil {
				return nil, false
			}
			x.r.Release()
			x.c, x.r = up, r
		case code == 80877104: // GSSAPI
			if _, err := io.WriteString(x.c, "N"); err != nil {
				return nil, false
			}
		case code == 80877102: // cancel
			return nil, false
		case major == 3:
			p := map[string]string{}
			f := strings.Split(string(b), "\x00")
			for i := 0; i+1 < len(f) && f[i] != "" && len(p) < 64; i += 2 {
				p[f[i]] = f[i+1]
			}
			if p["user"] == "" {
				x.fatal("28000", "no PostgreSQL user name specified in startup packet")
				return nil, false
			}
			return p, true
		default:
			wire.Payload(x.c.Sess, append(h, b...), "unsupported protocol")
			text := fmt.Sprintf("unsupported frontend protocol %d.%d: server supports 3.0 to 3.0", major, minor)
			if major < 3 {
				_, _ = io.WriteString(x.c, "EFATAL:  "+text+"\n\x00")
				return nil, false
			}
			x.msg('E', append(z("SFATAL", "VFATAL", "C0A000", "M"+text, "Fpostmaster.c", "L2148", "RProcessStartupPacket"), 0))
			_ = x.flush()
			return nil, false
		}
	}
	return nil, false
}

// login decides who gets in. peer is the user of the machine at the other end of the Unix socket, whom pg_hba.conf lets in
// under his own name without a password; on the network everybody is asked for one.
func (x *conn) login(p map[string]string, peer string) bool {
	user, db, host := p["user"], p["database"], x.c.Sess.Src.Addr().String()
	if db == "" {
		db = user
	}
	store := x.sources.For(x.c.Sess.Src.Addr())
	if peer != "" {
		host = ""
		_, known := store.Accounts.Get(user)
		wire.Login(x.c.Sess, user, "", known && user == peer, "method", "peer", "database", db, "client", p["application_name"])
		if user != peer {
			x.fatal("28000", `Peer authentication failed for user "`+user+`"`)
			return false
		} else if !known {
			x.fatal("28000", `role "`+user+`" does not exist`)
			return false
		}
	} else if !x.password(store, p, user, db) {
		return false
	}
	return x.welcome(store, p, user, db, host)
}

func (x *conn) password(store *sqldb.Store, p map[string]string, user, db string) bool {
	x.msg('R', []byte{0, 0, 0, 3})
	if x.flush() != nil {
		return false
	}
	kind, b, err := x.read(maxStartup)
	if err != nil || kind != 'p' {
		wire.Login(x.c.Sess, user, "", false, "database", db, "incomplete", true, "client", p["application_name"])
		return false
	}
	if !store.Accounts.Password(x.d, x.c.Sess, user, strings.TrimRight(string(b), "\x00"), user == "postgres", "method", "password", "database", db, "client", p["application_name"]) {
		x.fatal("28P01", `password authentication failed for user "`+user+`"`)
		return false
	}
	return true
}

func (x *conn) welcome(store *sqldb.Store, p map[string]string, user, db, host string) bool {
	id := x.pids.Add(uint32(3 + time.Now().Nanosecond()%40))
	x.sql = &sqldb.Session{D: sqldb.Postgres, Deps: x.d.Seen(x.c.Sess.Src.Addr()), Sess: x.c.Sess, Store: store, User: user, Host: host, ID: int(id), Version: full}
	x.sql.Arrived()
	// A client that names no database gets one called after the user, which is seldom there. Refusing would end the visit.
	if x.sql.UseDB(db) != nil {
		if p["database"] != "" && db != "template1" && db != user {
			x.fatal("3D000", `database "`+db+`" does not exist`)
			return false
		}
		x.sql.DB = "postgres"
	}
	x.msg('R', []byte{0, 0, 0, 0})
	super := "off"
	if x.sql.Super() {
		super = "on"
	}
	for _, v := range [][2]string{{"in_hot_standby", "off"}, {"integer_datetimes", "on"}, {"TimeZone", "Etc/UTC"}, {"IntervalStyle", "postgres"}, {"is_superuser", super}, {"application_name", p["application_name"]},
		{"default_transaction_read_only", "off"}, {"scram_iterations", "4096"}, {"DateStyle", "ISO, MDY"}, {"standard_conforming_strings", "on"}, {"session_authorization", user}, {"client_encoding", "UTF8"}, {"server_version", release}, {"server_encoding", "UTF8"}} {
		x.msg('S', z(v[0], v[1]))
	}
	x.msg('K', binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, id), id*2654435761))
	x.ready()
	return true
}

// message answers one, and reports whether the conversation goes on.
func (x *conn) message(ctx context.Context, kind byte, b []byte) bool {
	if x.broken && kind != 'S' && kind != 'X' {
		return true
	}
	f := &fields{b: b}
	switch kind {
	case 'X':
		return false
	case 'Q':
		x.simple(ctx, f.text())
		x.ready()
	case 'P':
		name, sql := f.text(), f.text()
		st := statement{sql: sql}
		for range min(int(f.u16()), sqldb.Params(sql, sqldb.Postgres)) {
			st.params = append(st.params, f.u32())
		}
		if len(x.stmts) >= 256 && name != "" || f.bad {
			x.stop("08P01", "invalid message format")
			return true
		}
		wire.Command(x.c.Sess, sql, "prepared", true)
		x.stmts[name] = st
		x.msg('1', nil)
	case 'B':
		x.bind(f)
	case 'D':
		x.describe(ctx, f)
	case 'E':
		x.execute(ctx, f.text())
	case 'C':
		if f.u8() == 'S' {
			delete(x.stmts, f.text())
		} else {
			delete(x.portals, f.text())
		}
		x.msg('3', nil)
	case 'S':
		x.broken = false
		x.ready()
	case 'H':
		return x.flush() == nil
	case 'd', 'c', 'f': // left over from a COPY that failed
	case 'F':
		x.function(ctx, f)
		x.ready()
	default:
		wire.Payload(x.c.Sess, append([]byte{kind}, b...), "unknown message")
		x.fatal("08P01", fmt.Sprintf("invalid frontend message type %d", kind))
		return false
	}
	return true
}

func (x *conn) stop(state, text string) {
	x.fail(state, text)
	x.broken = true
}

// oids are the types a simple query's columns are said to have. The extended protocol says text for all but bytes, because
// a client may then ask for any other in binary.
var oids = map[sqldb.Type]struct {
	oid  uint32
	size int16
}{sqldb.Text: {25, -1}, sqldb.Int: {23, 4}, sqldb.Big: {20, 8}, sqldb.Bytes: {17, -1}, sqldb.Float: {1700, -1}, sqldb.Bool: {16, 1}, sqldb.Time: {1184, 8}, sqldb.Null: {25, -1}}

func (x *conn) columns(cols []sqldb.Column, plain bool) {
	b := binary.BigEndian.AppendUint16(nil, uint16(len(cols)))
	for _, c := range cols {
		o := oids[c.Type]
		if plain && c.Type != sqldb.Bytes {
			o = oids[sqldb.Text]
		}
		b = append(append(b, c.Name[:min(len(c.Name), 63)]...), 0, 0, 0, 0, 0, 0, 0)
		b = binary.BigEndian.AppendUint32(b, o.oid)
		b = binary.BigEndian.AppendUint16(b, uint16(o.size))
		b = append(b, 0xff, 0xff, 0xff, 0xff, 0, 0)
	}
	x.msg('T', b)
}

// maxHeld is how much of an answer is held before some of it is sent.
const maxHeld = 256 << 10

// rows sends them. raw says which columns the client wants as they are, and not as text.
func (x *conn) rows(rows [][]sqldb.Value, raw func(i int) bool) error {
	for _, r := range rows {
		b := binary.BigEndian.AppendUint16(nil, uint16(len(r)))
		for i, v := range r {
			if v.T == sqldb.Null {
				b = append(b, 0xff, 0xff, 0xff, 0xff)
				continue
			}
			w := v.S
			if !raw(i) {
				w = v.Text()
			}
			b = append(binary.BigEndian.AppendUint32(b, uint32(len(w))), w...)
		}
		x.msg('D', b)
		if len(x.out) > maxHeld {
			if err := x.flush(); err != nil {
				return err
			}
		}
	}
	return nil
}

func (x *conn) simple(ctx context.Context, q string) {
	wire.Command(x.c.Sess, q)
	x.sql.Args = nil
	res := x.sql.Exec(ctx, q)
	defer x.sql.Done()
	if len(res) == 0 {
		x.msg('I', nil)
		return
	}
	for _, r := range res {
		if !x.result(ctx, r, nil) {
			return
		}
		if t, how, ok := sqldb.Whole(q, x.sql.DB); ok && len(res) == 1 {
			wire.Dumped(x.c.Sess, "postgres/"+t, how, r.Bytes())
		}
	}
}

// narrow makes the whole numbers that do not fit four bytes a type that is eight long.
func narrow(r sqldb.Result) []sqldb.Column {
	cols := slices.Clone(r.Cols)
	for i := range cols {
		if cols[i].Type == sqldb.Int && slices.ContainsFunc(r.Rows, func(v []sqldb.Value) bool {
			_, err := strconv.ParseInt(v[i].S, 10, 32)
			return v[i].T == sqldb.Int && err != nil
		}) {
			cols[i].Type = sqldb.Big
		}
	}
	return cols
}

// result sends what a statement gave. p is the portal it came from, whose columns the client knows, or nil.
func (x *conn) result(ctx context.Context, r sqldb.Result, p *portal) bool {
	for _, n := range r.Notices {
		severity, state := "NOTICE", "00000"
		for _, s := range []string{"WARNING", "INFO"} {
			if m, ok := strings.CutPrefix(n, s+":"); ok {
				n, severity = m, s
			}
		}
		if severity == "WARNING" {
			state = "01000"
		}
		x.notice('N', severity, &sqldb.Error{State: state, Msg: n})
	}
	switch {
	case r.Err != nil:
		x.notice('E', "ERROR", r.Err)
		return false
	case r.Copy != nil && r.Copy.In:
		n, err := x.copyIn(ctx, r)
		if err != nil {
			return false
		}
		r.Tag = fmt.Sprintf("COPY %d", n)
	case r.Copy != nil:
		x.msg('H', make([]byte, 3+2*len(r.Cols)))
		binary.BigEndian.PutUint16(x.out[len(x.out)-2-2*len(r.Cols):], uint16(len(r.Cols)))
		for l := range strings.Lines(r.Copy.Text) {
			x.msg('d', []byte(l))
		}
		x.msg('c', nil)
	case r.Cols != nil:
		if p == nil {
			x.columns(narrow(r), false)
		}
		if x.rows(r.Rows, p.raw) != nil {
			return false
		}
	}
	x.msg('C', z(r.Tag))
	return true
}

var errCopy = errors.New("copy failed")

// copyIn receives the rows of COPY … FROM STDIN.
func (x *conn) copyIn(ctx context.Context, r sqldb.Result) (n int, err error) {
	b := make([]byte, 3+2*len(r.Cols))
	binary.BigEndian.PutUint16(b[1:], uint16(len(r.Cols)))
	x.msg('G', b)
	if err := x.flush(); err != nil {
		return 0, err
	}
	var data []byte
	defer func() { x.c.Hold.Release(int64(len(data))) }()
	for {
		kind, b, err := x.read(maxMessage)
		if err != nil {
			return 0, err
		}
		switch kind {
		case 'd':
			if len(data)+len(b) <= maxMessage && x.c.Hold.Charge(int64(len(b))) == nil {
				data = append(data, b...)
			}
			x.r.Release()
		case 'c':
			wire.Note(x.c.Sess, "db.copy_in", "data", data[:min(len(data), 64<<10)], "bytes", len(data))
			wire.Keep(x.d, x.c.Sess, string(data), "COPY FROM STDIN")
			n, e := r.Copy.Take(ctx, string(data))
			if e != nil {
				x.notice('E', "ERROR", e)
				return 0, errCopy
			}
			return n, nil
		case 'f':
			x.fail("57014", "COPY from stdin failed: "+string(b[:max(0, len(b)-1)]))
			return 0, errCopy
		case 'H', 'S':
		default:
			x.fail("08P01", fmt.Sprintf("unexpected message type 0x%02X during COPY from stdin", kind))
			return 0, errCopy
		}
	}
}
