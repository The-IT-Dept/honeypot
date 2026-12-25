// Package ftp is a pretend vsftpd over the machine's file system. Data connections only ever come in: a client that asks
// to be called back is told the call failed. An anonymous one sees /srv/ftp alone.
package ftp

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"math"
	"net"
	"net/netip"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/services/ssh/capture"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

func init() { svc.Register("ftp", New) }

type service struct{ d svc.Deps }

// New makes the service. It has no options. Without Deps.Passive there are no data connections.
func New(d svc.Deps) (any, error) { return &service{d}, wire.Options(d, "ftp") }

// transfer bounds one data connection.
var transfer = svc.Limits{Idle: 30 * time.Second, Session: 10 * time.Minute, Bytes: 64 << 20}

// giving is the same for a file that a client takes. What goes out has a pace, and may take days.
var giving = svc.Limits{Idle: 5 * time.Minute, Session: 96 * time.Hour, Bytes: math.MaxInt64 / 2}

type conn struct {
	*service
	ctx    context.Context
	c      *svc.Conn
	r      *wire.Reader
	user   string
	in     bool
	fs     *vfs.FS
	watch  *capture.Watch
	root   string // where an anonymous session is locked up; paths are below it
	cwd    string
	failed int
	rename string
	rest   int64
	active bool // the client asked to be called
	data   *pending
}

// pending is a data connection that has been offered.
type pending struct {
	stop context.CancelFunc
	conn chan net.Conn // gets one value, nil if nobody came
}

func (p *pending) drop() {
	p.stop()
	if c := <-p.conn; c != nil {
		_ = c.Close()
	}
}

func (s *service) Serve(ctx context.Context, c *svc.Conn) {
	x := &conn{service: s, ctx: ctx, c: c, r: wire.NewReader(c), cwd: "/"}
	defer x.r.Release()
	defer x.close()
	x.say("220 (vsFTPd 3.0.5)")
	for ctx.Err() == nil {
		l, err := x.r.Line(4096)
		if err != nil {
			wire.Payload(c.Sess, []byte(l), "no line")
			return
		}
		if g := wire.Guess([]byte(l + "\r\n")); g != "" && !x.in {
			wire.Payload(c.Sess, append([]byte(l+"\r\n"), x.r.Rest()...), "another protocol")
		}
		// Telnet's interrupt may come before ABOR.
		for len(l) > 0 && l[0] >= 0xf0 {
			l = l[1:]
		}
		verb, arg, _ := strings.Cut(l, " ")
		if verb = strings.ToUpper(verb); verb != "PASS" {
			wire.Command(c.Sess, l)
		}
		if verb == "QUIT" {
			x.say("221 Goodbye.")
			return
		}
		if !x.command(verb, arg) {
			return
		}
	}
}

func (x *conn) say(l string) bool { _, err := io.WriteString(x.c, l+"\r\n"); return err == nil }

func (x *conn) close() {
	if x.data != nil {
		x.data.drop()
		x.data = nil
	}
}

func (x *conn) command(verb, arg string) bool {
	if !x.in {
		switch verb {
		case "USER":
			x.user = arg
			return x.say("331 Please specify the password.")
		case "PASS":
			if x.user == "" {
				return x.say("503 Login with USER first.")
			}
			if anonymous(x.user) {
				wire.Login(x.c.Sess, x.user, arg, true)
			} else if !wire.Shared.Password(x.d, x.c.Sess, x.user, arg, wire.Known(x.d, x.c.Sess, x.user)) {
				x.user = ""
				x.failed++
				return wire.Sleep(x.ctx, time.Second) && x.say("530 Login incorrect.") && x.failed < 3
			}
			x.login()
			return x.say("230 Login successful.")
		}
		if verb != "FEAT" && verb != "OPTS" { // which it tells anybody
			return x.say("530 Please login with USER and PASS.")
		}
	}
	name := path.Clean(vfs.Abs(x.cwd, arg))
	file := x.root + name
	okay := func(err error, yes, no string) bool {
		if err != nil {
			return x.say(no)
		}
		return x.say(yes)
	}
	if verb != "RNTO" {
		defer func() {
			if verb != "RNFR" {
				x.rename = ""
			}
		}()
	}
	switch verb {
	case "USER":
		if anonymous(x.user) {
			return x.say("530 Can't change from guest user.")
		}
		return x.say("530 Can't change to another user.")
	case "PASS":
		return x.say("230 Already logged in.")
	case "SYST":
		return x.say("215 UNIX Type: L8")
	case "FEAT":
		return x.say("211-Features:\r\n EPRT\r\n EPSV\r\n MDTM\r\n PASV\r\n REST STREAM\r\n SIZE\r\n TVFS\r\n211 End")
	case "PWD", "XPWD":
		return x.say(`257 "` + strings.ReplaceAll(wire.OneLine(x.cwd, 4096), `"`, `""`) + `" is the current directory`)
	case "TYPE":
		switch strings.ToUpper(arg) {
		case "I", "L8", "L 8":
			return x.say("200 Switching to Binary mode.")
		case "A", "A N":
			return x.say("200 Switching to ASCII mode.")
		}
		return x.say("500 Unrecognised TYPE command.")
	case "MODE", "STRU":
		if want := map[string]string{"MODE": "S", "STRU": "F"}[verb]; strings.EqualFold(arg, want) {
			return x.say("200 " + map[string]string{"MODE": "Mode", "STRU": "Structure"}[verb] + " set to " + want + ".")
		}
		return x.say("504 Bad " + verb + " command.")
	case "OPTS":
		if strings.EqualFold(arg, "UTF8 ON") {
			return x.say("200 Always in UTF8 mode.")
		}
		return x.say("501 Option not understood.")
	case "NOOP":
		return x.say("200 NOOP ok.")
	case "ALLO":
		return x.say("202 ALLO command ignored.")
	case "ABOR":
		return x.say("225 No transfer to ABOR.")
	case "ACCT":
		return x.say("502 ACCT not implemented.")
	case "REIN":
		return x.say("502 REIN not implemented.")
	case "HELP":
		return x.say("214-The following commands are recognized.\r\n ABOR ACCT ALLO APPE CDUP CWD  DELE EPRT EPSV FEAT HELP LIST MDTM MKD\r\n MODE NLST NOOP OPTS PASS PASV PORT PWD  QUIT REIN REST RETR RMD  RNFR\r\n RNTO SITE SIZE SMNT STAT STOR STOU STRU SYST TYPE USER XCUP XCWD XMKD\r\n XPWD XRMD\r\n214 Help OK.")
	case "CWD", "XCWD", "CDUP", "XCUP":
		if strings.HasSuffix(verb, "UP") {
			name = path.Dir(x.cwd)
			file = x.root + name
		}
		i, err := x.fs.Stat(file)
		if err == nil && i.Mode.IsDir() {
			if _, err = x.fs.ReadDir(file); err == nil {
				x.cwd = name
				return x.say("250 Directory successfully changed.")
			}
		}
		return x.say("550 Failed to change directory.")
	case "SIZE":
		i, err := x.fs.Stat(file)
		if err != nil || !i.Mode.IsRegular() {
			return x.say("550 Could not get file size.")
		}
		return x.say(fmt.Sprintf("213 %d", i.Len()))
	case "MDTM":
		i, err := x.fs.Stat(file)
		if err != nil || !i.Mode.IsRegular() {
			return x.say("550 Could not get file modification time.")
		}
		return x.say("213 " + i.MTime.UTC().Format("20060102150405"))
	case "MKD", "XMKD":
		return okay(x.fs.Mkdir(file, 0o755), `257 "`+strings.ReplaceAll(wire.OneLine(name, 4096), `"`, `""`)+`" created`, "550 Create directory operation failed.")
	case "RMD", "XRMD":
		return okay(x.remove(file, true), "250 Remove directory operation successful.", "550 Remove directory operation failed.")
	case "DELE":
		return okay(x.remove(file, false), "250 Delete operation successful.", "550 Delete operation failed.")
	case "RNFR":
		if _, err := x.fs.Lstat(file); err != nil {
			return x.say("550 RNFR command failed.")
		}
		x.rename = file
		return x.say("350 Ready for RNTO.")
	case "RNTO":
		from := x.rename
		if x.rename = ""; from == "" {
			return x.say("503 RNFR required first.")
		}
		return okay(x.fs.Rename(from, file), "250 Rename successful.", "550 Rename failed.")
	case "REST":
		n, err := strconv.ParseInt(arg, 10, 48)
		if err != nil || n < 0 {
			n = 0
		}
		x.rest = n
		return x.say(fmt.Sprintf("350 Restart position accepted (%d).", n))
	case "SITE":
		f := strings.Fields(arg)
		if len(f) == 3 && strings.EqualFold(f[0], "CHMOD") {
			m, err := strconv.ParseUint(f[1], 8, 12)
			if err == nil {
				err = x.fs.Chmod(x.root+path.Clean(vfs.Abs(x.cwd, f[2])), fs.FileMode(m&0o777))
			}
			return okay(err, "200 SITE CHMOD command ok.", "550 SITE CHMOD command failed.")
		}
		if len(f) == 1 && strings.EqualFold(f[0], "HELP") {
			return x.say("214 CHMOD UMASK HELP")
		}
		return x.say("500 Unknown SITE command.")
	case "STAT":
		if arg == "" {
			return x.say(fmt.Sprintf("211-FTP server status:\r\n     Connected to ::ffff:%s\r\n     Logged in as %s\r\n     TYPE: ASCII\r\n     No session bandwidth limit\r\n     Session timeout in seconds is 300\r\n     Control connection is plain text\r\n     Data connections will be plain text\r\n     At session startup, client count was 1\r\n     vsFTPd 3.0.5 - secure, fast, stable\r\n211 End of status", x.c.Sess.Src.Addr(), wire.OneLine(x.user, 128)))
		}
		return x.say("213-Status follows:\r\n" + x.list(file, true) + "213 End of status")
	case "PORT", "EPRT":
		return x.port(verb, arg)
	case "PASV", "EPSV":
		return x.passive(verb, arg)
	case "LIST", "NLST":
		for strings.HasPrefix(arg, "-") { // options, which clients send as if to ls
			_, arg, _ = strings.Cut(arg, " ")
			file = x.root + path.Clean(vfs.Abs(x.cwd, arg))
		}
		return x.send("150 Here comes the directory listing.", "226 Directory send OK.", []byte(x.list(file, verb == "LIST")))
	case "RETR":
		from := x.rest
		x.rest = 0
		if x.data == nil && !x.active {
			return x.say("425 Use PORT or PASV first.")
		}
		i, err := x.fs.Stat(file)
		if err != nil || !i.Mode.IsRegular() {
			return x.say("550 Failed to open file.")
		}
		f, err := x.fs.Open(file)
		if err != nil {
			return x.say("550 Failed to open file.")
		}
		return x.give(fmt.Sprintf("150 Opening BINARY mode data connection for %s (%d bytes).", wire.OneLine(arg, 4096), f.Size()), f, from)
	case "STOR", "APPE", "STOU":
		return x.receive(verb, file)
	}
	return x.say("500 Unknown command.")
}

// login gives the user their account and starts watching what they leave.
func (x *conn) login() {
	x.in = true
	name := x.user
	if anonymous(name) {
		name = "ftp"
	}
	u := shell.Account(x.d, x.c.Sess.Src.Addr(), name)
	over := x.d.Homes.For(shell.HomeKey(x.c.Sess.Src.Addr()))
	x.fs, x.watch = over.As(u.UID, u.GID), capture.Start(x.d, x.c.Sess)
	if name == "ftp" {
		x.root = "/srv/ftp"
		own, in := over.As(0, 0), x.root+"/incoming"
		if _, err := own.Stat(in); err != nil && own.MkdirAll(in, 0o755) == nil {
			_ = own.Chmod(in, 0o777)
			_ = own.Chtimes(in, x.d.Machine.Installed.Add(26*time.Hour))
		}
		return
	}
	if i, err := x.fs.Stat(u.Home); err == nil && i.Mode.IsDir() {
		x.cwd = u.Home
	}
}

// anonymous reports whether a user is let in with any password, and sees only what is for everybody.
func anonymous(user string) bool {
	return strings.EqualFold(user, "anonymous") || strings.EqualFold(user, "ftp")
}

func (x *conn) remove(name string, dir bool) error {
	i, err := x.fs.Lstat(name)
	if err == nil && i.Mode.IsDir() != dir {
		return fs.ErrInvalid
	}
	return x.fs.Remove(name)
}

// list writes a directory as vsftpd does, with numbers for the owners.
func (x *conn) list(name string, long bool) string {
	var l []vfs.Info
	i, err := x.fs.Stat(name)
	if err == nil && i.Mode.IsDir() {
		l, _ = x.fs.ReadDir(name)
	} else if err == nil {
		l = []vfs.Info{i}
	}
	var b strings.Builder
	now := time.Now()
	for _, i := range l {
		n := wire.OneLine(i.Name, 255)
		if !long {
			b.WriteString(n + "\r\n")
			continue
		}
		if strings.HasPrefix(i.Name, ".") {
			continue
		}
		mode, links := []byte(i.Mode.Perm().String()), 1
		switch {
		case i.Mode.IsDir():
			mode[0], links = 'd', 2
		case i.Mode&fs.ModeSymlink != 0:
			mode[0] = 'l'
			n += " -> " + wire.OneLine(i.Target, 1024)
		}
		if i.Mode&fs.ModeSticky != 0 {
			mode[9] = 't'
		}
		at := i.MTime.UTC()
		when := at.Format("Jan 02 15:04")
		if now.Sub(at) > 180*24*time.Hour || at.After(now.Add(time.Hour)) {
			when = at.Format("Jan 02  2006")
		}
		fmt.Fprintf(&b, "%s %4d %-8d %-8d %8d %s %s\r\n", mode, links, i.UID, i.GID, i.Len(), when, n)
	}
	return b.String()
}

// port records where the client wanted a connection. Nothing is ever sent there. For its own address the reply is what a
// server says that has yet to try; vsftpd refuses any other, which would make it a tool against third parties.
func (x *conn) port(verb, arg string) bool {
	x.close()
	x.active = false
	var to netip.AddrPort
	if verb == "PORT" {
		var n [6]byte
		f := strings.Split(arg, ",")
		if len(f) != 6 {
			return x.say("500 Illegal PORT command.")
		}
		for i := range f {
			v, err := strconv.ParseUint(strings.TrimSpace(f[i]), 10, 8)
			if err != nil {
				return x.say("500 Illegal PORT command.")
			}
			n[i] = byte(v)
		}
		to = netip.AddrPortFrom(netip.AddrFrom4([4]byte(n[:4])), uint16(n[4])<<8|uint16(n[5]))
	} else {
		var f []string
		if arg != "" {
			f = strings.Split(arg, arg[:1])
		}
		if len(f) != 5 {
			return x.say("500 Bad EPRT command.")
		}
		a, err := netip.ParseAddr(f[2])
		p, perr := strconv.ParseUint(f[3], 10, 16)
		if err != nil || perr != nil {
			return x.say("500 Bad EPRT command.")
		}
		to = netip.AddrPortFrom(a, uint16(p))
	}
	bounce := to.Addr().Unmap() != x.c.Sess.Src.Addr().Unmap() || to.Port() < 1024
	wire.Forward(x.c.Sess, to.String(), "FTP "+verb, "elsewhere", bounce)
	if bounce {
		return x.say("500 Illegal " + verb + " command.")
	}
	x.active = true
	return x.say("200 " + verb + " command successful. Consider using " + map[string]string{"PORT": "PASV", "EPRT": "EPSV"}[verb] + ".")
}

func (x *conn) passive(verb, arg string) bool {
	x.close()
	x.active = false
	if verb == "EPSV" && strings.EqualFold(arg, "ALL") {
		return x.say("200 EPSV ALL ok.")
	}
	if x.d.Passive == nil {
		return x.say("425 Can't open data connection.")
	}
	port, accept, err := x.d.Passive.Open(x.c.Sess.Src.Addr())
	if err != nil {
		return x.say("425 Can't open data connection.")
	}
	ctx, stop := context.WithCancel(x.ctx)
	p := &pending{stop: stop, conn: make(chan net.Conn, 1)}
	x.data = p
	x.c.Sess.Go(func() {
		var c net.Conn
		defer func() { p.conn <- c }() // whatever happens, somebody waits for it
		if nc, err := accept(ctx); err == nil {
			c = nc
		}
	})
	if verb == "EPSV" {
		return x.say(fmt.Sprintf("229 Entering Extended Passive Mode (|||%d|)", port))
	}
	a := wire.Addr(x.d)
	if !a.Is4() {
		a = netip.IPv4Unspecified()
	}
	return x.say(fmt.Sprintf("227 Entering Passive Mode (%s,%d,%d).", strings.ReplaceAll(a.String(), ".", ","), port>>8, port&255))
}

// open waits for the data connection. It answers for itself when there is none.
func (x *conn) open(hello string, l svc.Limits) (*svc.Conn, bool) {
	p := x.data
	if x.data = nil; p == nil {
		if x.active {
			x.active = false
			return nil, x.say("425 Failed to establish connection.")
		}
		return nil, x.say("425 Use PORT or PASV first.")
	}
	defer p.stop()
	nc := <-p.conn
	if nc == nil {
		return nil, x.say("425 Failed to establish connection.")
	}
	if !x.say(hello) {
		_ = nc.Close()
		return nil, false
	}
	return svc.NewConn(nc, x.c.Sess, l), true
}

func (x *conn) send(hello, bye string, b []byte) bool {
	c, ok := x.open(hello, transfer)
	if c == nil {
		return ok
	}
	_, err := c.Write(b)
	_ = c.Close()
	if err != nil {
		bye = "426 Failure writing network stream."
	}
	return x.say(bye)
}

// give sends a file from a place in it on, of which no more is held than a piece.
func (x *conn) give(hello string, f *vfs.File, from int64) bool {
	c, ok := x.open(hello, giving)
	if c == nil {
		return ok
	}
	at, begun := time.Now(), from
	b, err := make([]byte, 32<<10), error(nil)
	for from < f.Size() && err == nil && x.ctx.Err() == nil {
		n, _ := f.ReadAt(b, from)
		if n <= 0 {
			break
		}
		if _, err = c.Write(b[:n]); err == nil {
			x.c.Sess.Sends(f, from, int64(n), "ftp")
			from += int64(n)
		}
	}
	_ = c.Close()
	x.log("DOWNLOAD", f.Path, from-begun, time.Since(at))
	if err != nil || from < f.Size() {
		return x.say("426 Failure writing network stream.")
	}
	return x.say("226 Transfer complete.")
}

func (x *conn) receive(verb, name string) bool {
	from := x.rest
	x.rest = 0
	b := capture.NewBuffer(x.ctx)
	defer b.Close()
	if verb == "STOU" {
		name = path.Join(x.root, x.cwd, "STOU")
	}
	old, err := x.fs.ReadFile(name)
	switch {
	case verb == "APPE" && err == nil:
		b.Load(old)
	case from > 0 && err == nil:
		b.Load(old[:min(from, int64(len(old)))])
	default:
		if x.fs.WriteFile(name, nil, 0o644) != nil {
			return x.say("553 Could not create file.")
		}
	}
	hello := "150 Ok to send data."
	if verb == "STOU" {
		hello = "150 FILE: " + wire.OneLine(path.Base(name), 255)
	}
	c, ok := x.open(hello, transfer)
	if c == nil {
		return ok
	}
	at := time.Now()
	size, err := io.Copy(b, c)
	defer func() { x.log("UPLOAD", name, size, time.Since(at)) }()
	_ = c.Close()
	if x.watch.Uploaded(x.fs, name, b, 0o644, "ftp") != nil {
		return x.say("451 Failure writing to local file.")
	}
	if err != nil {
		return x.say("426 Failure reading network stream.")
	}
	return x.say("226 Transfer complete.")
}

// log writes a transfer to the log that vsftpd has.
func (x *conn) log(what, name string, size int64, took time.Duration) {
	who := x.user
	if anonymous(who) {
		who = "ftp"
	}
	now := time.Now().UTC()
	name = "/" + strings.TrimPrefix(strings.TrimPrefix(name, x.root), "/")
	line := fmt.Sprintf("%s [pid %d] [%s] OK %s: Client \"::ffff:%s\", %q, %d bytes, %.2fKbyte/sec\n", now.Format("Mon Jan _2 15:04:05 2006"), 20000+int(x.c.Sess.Src.Port())%9000, wire.OneLine(who, 64), what, x.c.Sess.Src.Addr().Unmap(), wire.OneLine(name, 1024), size, float64(size)/1024/max(took.Seconds(), 0.0005))
	_ = wire.FS(x.d, x.c.Sess).AppendFile("/var/log/vsftpd.log", []byte(line), 0o600)
}
