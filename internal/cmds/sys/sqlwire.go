package sys

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
)

// answer is what a statement gave: rows, or what was done, or an error.
type answer struct {
	cols     []sqlColumn
	rows     [][]*string // nil is NULL
	affected int64
	tag      string // PostgreSQL's
	notices  []string
	state    string // of the error
	code     int
	err      string
	hint     []string // the lines below a PostgreSQL error
	pos      int
}

type sqlColumn struct {
	name string
	num  bool // to the right
}

// maxAnswer is how much of an answer is read.
const maxAnswer = 32 << 20

var errTooLong = errors.New("the answer is too long")

// wireClient is the connection to a database on this machine, spoken to as its own client does.
type wireClient struct {
	p    *shell.Proc
	c    net.Conn
	r    *bufio.Reader
	left int
	id   uint32
	ver  string
}

func newWire(p *shell.Proc, c net.Conn) wireClient {
	return wireClient{p: p, c: c, r: bufio.NewReaderSize(c, 4096), left: maxAnswer}
}

func (w *wireClient) banner() (uint32, string) { return w.id, w.ver }

func (w *wireClient) send(b []byte) {
	_ = w.c.SetDeadline(time.Now().Add(30 * time.Second))
	w.p.Sess.Go(func() { _, _ = w.c.Write(b) }) // the other end may be writing as well
}

func (w *wireClient) take(n int) ([]byte, error) {
	if w.left -= n; w.left < 0 || n < 0 {
		return nil, errTooLong
	}
	b := make([]byte, n)
	_, err := io.ReadFull(w.r, b)
	return b, err
}

// mysqlServer speaks MySQL's protocol.
type mysqlServer struct {
	wireClient
	seq byte
}

func (m *mysqlServer) read() ([]byte, error) {
	h, err := m.take(4)
	if err != nil {
		return nil, err
	}
	m.seq = h[3] + 1
	return m.take(int(h[0]) | int(h[1])<<8 | int(h[2])<<16)
}

func (m *mysqlServer) write(b []byte) {
	m.send(append([]byte{byte(len(b)), byte(len(b) >> 8), byte(len(b) >> 16), m.seq}, b...))
}

// lenenc reads a number of variable length; ok is false for NULL.
func lenenc(b []byte) (n uint64, rest []byte, ok bool) {
	if len(b) == 0 {
		return 0, nil, false
	}
	size := map[byte]int{0xfc: 2, 0xfd: 3, 0xfe: 8}[b[0]]
	if b[0] == 0xfb || len(b) < 1+size {
		return 0, b[1:], false
	}
	if size == 0 {
		return uint64(b[0]), b[1:], true
	}
	var w [8]byte
	copy(w[:], b[1:1+size])
	return binary.LittleEndian.Uint64(w[:]), b[1+size:], true
}

func lenText(b []byte) (s *string, rest []byte) {
	n, rest, ok := lenenc(b)
	if !ok || n > uint64(len(rest)) {
		return nil, rest
	}
	t := string(rest[:n])
	return &t, rest[n:]
}

func mysqlError(b []byte) answer {
	if len(b) < 9 {
		return answer{code: 2013, state: "HY000", err: "Lost connection to MySQL server during query"}
	}
	return answer{code: int(binary.LittleEndian.Uint16(b[1:])), state: string(b[4:9]), err: string(b[9:])}
}

// newMySQL logs in. method is mysql_clear_password, or auth_socket for a user who is let in as himself.
func newMySQL(p *shell.Proc, c net.Conn, user, password, method, db string) (*mysqlServer, answer) {
	m := &mysqlServer{wireClient: newWire(p, c)}
	b, err := m.read()
	if err != nil || len(b) < 7 || b[0] != 10 {
		return nil, mysqlError(nil)
	}
	if i := strings.IndexByte(string(b[1:]), 0); i >= 0 && len(b) >= i+6 {
		m.ver, m.id = string(b[1:1+i]), binary.LittleEndian.Uint32(b[i+2:])
	}
	const caps = 1 | 1<<9 | 1<<13 | 1<<15 | 1<<17 | 1<<19 // with 4.1's protocol, transactions, several results, and a named method
	flags := uint32(caps)
	if db != "" {
		flags |= 1 << 3
	}
	r := binary.LittleEndian.AppendUint32(nil, flags)
	r = append(append(binary.LittleEndian.AppendUint32(r, 16<<20), 255), make([]byte, 23)...)
	r = append(append(r, user...), 0)
	password = clip(password, 200)
	r = append(append(append(r, byte(len(password)+1)), password...), 0)
	if db != "" {
		r = append(append(r, db...), 0)
	}
	m.write(append(append(r, method...), 0))
	if b, err = m.read(); err != nil || len(b) == 0 || b[0] != 0 {
		return nil, mysqlError(b)
	}
	return m, answer{}
}

func (m *mysqlServer) ask(q string) ([]answer, error) {
	m.seq, m.left = 0, maxAnswer
	m.write(append([]byte{3}, q...))
	var out []answer
	for len(out) < 1000 {
		b, err := m.read()
		if err != nil || len(b) == 0 {
			return out, errors.Join(err, io.ErrUnexpectedEOF)
		}
		more := false
		switch b[0] {
		case 0xff:
			return append(out, mysqlError(b)), nil
		case 0:
			n, rest, _ := lenenc(b[1:])
			_, rest, _ = lenenc(rest)
			more = len(rest) > 0 && rest[0]&8 != 0
			out = append(out, answer{affected: int64(n)})
		default:
			a := answer{}
			n, _, _ := lenenc(b)
			for range min(n, 4096) {
				if b, err = m.read(); err != nil {
					return out, err
				}
				var name *string
				for range 5 {
					name, b = lenText(b)
				}
				_, b = lenText(b)
				col := sqlColumn{name: *pick(name != nil, name, new(string))}
				if len(b) > 7 {
					col.num = b[7] < 6 || b[7] == 8 || b[7] == 9 || b[7] == 246
				}
				a.cols = append(a.cols, col)
			}
			if _, err = m.read(); err != nil { // the end of the columns
				return out, err
			}
			for {
				if b, err = m.read(); err != nil {
					return out, err
				}
				if len(b) > 0 && b[0] == 0xff {
					return append(out, mysqlError(b)), nil
				}
				if len(b) > 0 && b[0] == 0xfe && len(b) < 9 {
					more = len(b) > 3 && b[3]&8 != 0
					break
				}
				row := make([]*string, len(a.cols))
				for i := range row {
					row[i], b = lenText(b)
				}
				a.rows = append(a.rows, row)
			}
			out = append(out, a)
		}
		if !more {
			break
		}
	}
	return out, nil
}

// pgServer speaks PostgreSQL's.
type pgServer struct{ wireClient }

func (g *pgServer) read() (byte, []byte, error) {
	h, err := g.take(5)
	if err != nil {
		return 0, nil, err
	}
	b, err := g.take(int(binary.BigEndian.Uint32(h[1:])) - 4)
	return h[0], b, err
}

func pgMessage(kind byte, body string) []byte {
	b := []byte{kind, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(b[1:], uint32(len(body)+5))
	return append(append(b, body...), 0)
}

func pgError(b []byte) answer {
	a := answer{err: "server closed the connection unexpectedly"}
	severity := ""
	for f := range strings.SplitSeq(string(b), "\x00") {
		if f == "" {
			continue
		}
		switch v := f[1:]; f[0] {
		case 'S':
			severity = v
		case 'C':
			a.state = v
		case 'M':
			a.err = severity + ":  " + v
		case 'P':
			for _, c := range v {
				a.pos = a.pos*10 + int(c-'0')
			}
		case 'D':
			a.hint = append(a.hint, "DETAIL:  "+v)
		case 'H':
			a.hint = append(a.hint, "HINT:  "+v)
		case 'W':
			a.hint = append(a.hint, "CONTEXT:  "+v)
		}
	}
	return a
}

// newPostgres logs in. It asks for the password with ask, once the server wants one.
func newPostgres(p *shell.Proc, c net.Conn, user, db, app string, password func() (string, bool)) (*pgServer, answer) {
	g := &pgServer{newWire(p, c)}
	b := []byte("\x00\x00\x00\x00\x00\x03\x00\x00user\x00" + user + "\x00database\x00" + db + "\x00application_name\x00" + app + "\x00\x00")
	binary.BigEndian.PutUint32(b, uint32(len(b)))
	g.send(b)
	for {
		kind, b, err := g.read()
		switch {
		case err != nil:
			return nil, answer{err: "server closed the connection unexpectedly"}
		case kind == 'E':
			return nil, pgError(b)
		case kind == 'R' && len(b) >= 4 && b[3] == 3:
			pw, ok := password()
			if !ok {
				return nil, answer{err: "fe_sendauth: no password supplied"}
			}
			g.send(pgMessage('p', pw))
		case kind == 'S':
			if k, v, _ := strings.Cut(string(b), "\x00"); k == "server_version" {
				g.ver = strings.TrimRight(v, "\x00")
			}
		case kind == 'Z':
			return g, answer{}
		}
	}
}

func (g *pgServer) ask(q string) ([]answer, error) {
	g.left = maxAnswer
	g.send(pgMessage('Q', q))
	var out []answer
	a := answer{}
	for {
		kind, b, err := g.read()
		if err != nil {
			return out, err
		}
		switch kind {
		case 'T':
			if len(b) < 2 {
				return out, io.ErrUnexpectedEOF
			}
			b = b[2:]
			a.cols = []sqlColumn{}
			for len(b) > 0 && len(a.cols) < 4096 {
				name, rest, _ := strings.Cut(string(b), "\x00")
				if len(rest) < 18 {
					break
				}
				oid := binary.BigEndian.Uint32([]byte(rest[6:]))
				a.cols = append(a.cols, sqlColumn{name, slices.Contains([]uint32{20, 21, 23, 26, 28, 700, 701, 1700}, oid)})
				b = []byte(rest[18:])
			}
		case 'D':
			row := make([]*string, len(a.cols))
			b = b[min(2, len(b)):]
			for i := range row {
				if len(b) < 4 {
					break
				}
				n := int(int32(binary.BigEndian.Uint32(b)))
				if b = b[4:]; n >= 0 && n <= len(b) {
					s := string(b[:n])
					row[i], b = &s, b[n:]
				}
			}
			a.rows = append(a.rows, row)
		case 'G': // COPY FROM STDIN
			data, _ := io.ReadAll(io.LimitReader(g.p.Stdin, 4<<20))
			text, _, _ := strings.Cut(string(data), "\\.\n")
			m := append(binary.BigEndian.AppendUint32([]byte{'d'}, uint32(len(text)+4)), text...)
			g.send(append(m, 'c', 0, 0, 0, 4))
		case 'd':
			a.tag += string(b)
		case 'C':
			if n, out := strings.TrimRight(string(b), "\x00"), a.tag; out != "" && strings.HasPrefix(n, "COPY") {
				a.tag = out
			} else {
				a.tag = n + "\n"
			}
			out = append(out, a)
			a = answer{}
		case 'N':
			n := pgError(b)
			a.notices = append(append(a.notices, n.err), n.hint...)
		case 'E':
			e := pgError(b)
			e.notices = a.notices
			out = append(out, e)
			a = answer{}
		case 'Z':
			return out, nil
		}
	}
}

// statements splits a script at the semicolons that are not inside a string or a comment. rest is what is not ended yet.
func statements(s string) (l []string, rest string) {
	var x splitter
	l = x.add(s)
	return l, x.sql.String()
}

// splitter does that with a script that comes line by line, and reads each line once: a string may go on over a million.
type splitter struct {
	sql  strings.Builder // the statement that is not ended yet
	open string          // what ends the string or comment that it is in
	some bool            // there is more to it than space
}

// add takes the next line, or several whole ones, and gives the statements that end in it.
func (x *splitter) add(s string) (l []string) {
	from := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		x.some = x.some || c != ' ' && c != '\t' && c != '\n' && c != '\r'
		switch {
		case x.open == "'" || x.open == `"` || x.open == "`":
			if c == '\\' && x.open != "`" {
				i++
			} else if c == x.open[0] {
				x.open = ""
			}
		case x.open != "":
			if n := strings.Index(s[i:], x.open); n >= 0 {
				i += n + len(x.open) - 1
				x.open = ""
			} else {
				i = len(s)
			}
		case c == '\'' || c == '"' || c == '`':
			x.open = s[i : i+1]
		case strings.HasPrefix(s[i:], "--"):
			x.open = "\n"
			i++
		case strings.HasPrefix(s[i:], "/*"):
			x.open = "*/"
			i++
		case c == '$' && (i == 0 || !wordByte(s[i-1])):
			n := 1
			for i+n < len(s) && wordByte(s[i+n]) {
				n++
			}
			if i+n < len(s) && s[i+n] == '$' {
				x.open = s[i : i+n+1]
				i += n
			}
		case c == ';':
			x.sql.WriteString(s[from:i])
			l = append(l, x.sql.String())
			x.sql.Reset()
			from, x.some = i+1, false
		}
	}
	x.sql.WriteString(s[from:])
	return l
}

func wordByte(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c|0x20 >= 'a' && c|0x20 <= 'z'
}

// closes ends the connection with the command.
func closes(ctx context.Context, c net.Conn) func() {
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	return func() { stop(); _ = c.Close() }
}
