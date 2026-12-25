// Package rsync is a pretend rsync daemon. Its modules are directories of the pretend machine: what a client copies out
// is there, what it copies in goes to the quarantine and is there when it looks again.
package rsync

import (
	"bufio"
	"context"
	"crypto/md5" //nolint:gosec // the protocol offers it
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // the protocol offers it
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"hash"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/cmds/sys"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
)

func init() {
	svc.Register("rsync", New)
	sys.RsyncServer = Remote
}

const greeting = "@RSYNCD: 31.0 sha512 sha256 sha1 md5 md4\n"

type service struct{ d svc.Deps }

// New makes the service. It has no options.
func New(d svc.Deps) (any, error) {
	d.Access.Own("backup", world.RsyncPassword(d.Machine))
	return &service{d}, wire.Options(d, "rsync")
}

func (s *service) Serve(ctx context.Context, c *svc.Conn) {
	r := wire.NewReader(c)
	defer r.Release()
	if x := s.talk(ctx, r, c, c.Sess); x != nil {
		wire.Linger(c)
	}
}

// talk is a client's whole conversation with the daemon. It returns the session if there was one.
func (s *service) talk(ctx context.Context, r *wire.Reader, c io.Writer, sess *svc.Session) *session {
	say := func(l string) bool { _, err := io.WriteString(c, l); return err == nil }
	if !say(greeting) {
		return nil
	}
	hello, err := r.Line(1024)
	if err != nil || !strings.HasPrefix(hello, "@RSYNCD: ") {
		wire.Payload(sess, append([]byte(hello), r.Rest()...), "no rsync greeting")
		if err == nil {
			say("@ERROR: protocol startup error\n")
		}
		return nil
	}
	wire.Note(sess, "client.hello", "greeting", hello)
	if v, _ := strconv.ParseFloat(strings.Fields(hello + " x")[1], 32); v < 30 { // from before 2008
		say("@ERROR: protocol startup error\n")
		return nil
	}
	name, err := r.Line(1024)
	if err != nil {
		return nil
	}
	if name == "" || name == "#list" {
		wire.Command(sess, "#list")
		var b strings.Builder
		for _, m := range world.Shares(s.d.Machine) {
			fmt.Fprintf(&b, "%-15s\t%s\n", m.Name, m.Comment)
		}
		say(b.String() + "@RSYNCD: EXIT\n")
		return nil
	}
	wire.Command(sess, "module "+name)
	modules := world.Shares(s.d.Machine)
	at := slices.IndexFunc(modules, func(m world.Share) bool { return m.Name == name })
	if at < 0 {
		if strings.HasPrefix(name, "#") {
			say("@ERROR: Unknown command '" + wire.OneLine(name, 200) + "'\n")
		} else {
			say("@ERROR: Unknown module '" + wire.OneLine(name, 200) + "'\n")
		}
		return nil
	}
	m := modules[at]
	if !m.Public && !s.login(c, r, sess, m, hello) {
		return nil
	}
	if !say("@RSYNCD: OK\n") {
		return nil
	}
	args, err := arguments(r)
	if len(args) > 0 {
		wire.Command(sess, "rsync "+strings.Join(args, " "), "module", name)
	}
	if err != nil {
		return nil
	}
	o, sender := options(args)
	if o.protected {
		more, err := arguments(r)
		if err != nil || len(more) == 0 {
			return nil
		}
		args = slices.Concat(args, more[1:])
		wire.Command(sess, strings.Join(args, " "), "module", name)
		o, sender = options(args)
	}
	x := &session{service: s, sess: sess, m: m, o: o, r: &in{r: r, prev: -1}, w: &out{w: bufio.NewWriterSize(c, chunk), prev: -1}, fs: wire.FS(s.d, sess), ctx: ctx, seed: uint32(time.Now().Unix())}
	if i := slices.Index(args, "."); i >= 0 {
		for _, a := range args[i+1:] {
			x.paths = append(x.paths, strings.TrimPrefix(a, name))
		}
	}
	x.args = args
	// The end of the handshake: our flags (none, which would start a negotiation), and the seed of the checksums.
	_, _ = x.w.w.Write(binary.LittleEndian.AppendUint32([]byte{0}, x.seed))
	x.w.send()
	switch {
	case o.unread:
		x.w.message(msgError, []byte("rsync: this server does not take these options\n"))
		x.w.exit(4)
	case !sender && !m.Writable:
		x.w.message(msgError, []byte("ERROR: module is read only\n"))
		x.w.exit(1)
	case sender:
		x.give()
	default:
		x.take(ctx)
	}
	x.w.send()
	return x
}

// login asks for a name and a password.
func (s *service) login(c io.Writer, r *wire.Reader, sess *svc.Session, m world.Share, hello string) bool {
	var raw [64]byte
	_, _ = rand.Read(raw[:])
	challenge := base64.RawStdEncoding.EncodeToString(raw[:])
	if _, err := io.WriteString(c, "@RSYNCD: AUTHREQD "+challenge+"\n"); err != nil {
		return false
	}
	l, err := r.Line(1024)
	if err != nil {
		return false
	}
	user, digest, _ := strings.Cut(l, " ")
	method := digestName(hello, digest)
	if !wire.Shared.Proof(s.d, sess, user, challenge+"*"+digest, wire.Known(s.d, sess, user), len(wire.Common), func(p string) bool { return answer(method, p, challenge) == digest }, "method", "rsync "+method) {
		_, _ = io.WriteString(c, "@ERROR: auth failed on module "+m.Name+"\n")
		return false
	}
	return true
}

// arguments reads the command line the client would have given to a remote rsync: words that end in NUL, then an empty
// one.
func arguments(r *wire.Reader) (args []string, err error) {
	for total := 0; ; {
		b, err := r.ReadSlice(0)
		if err != nil {
			return args, err
		}
		if len(b) == 1 {
			return args, nil
		}
		if total += len(b); len(args) == 256 || total > 32<<10 {
			return args, wire.ErrTooBig
		}
		args = append(args, string(b[:len(b)-1]))
	}
}

var hashes = map[string]func() hash.Hash{"sha512": sha512.New, "sha256": sha256.New, "sha1": sha1.New, "md5": md5.New}

// digestName is the first hash we offered that the client has too. Clients before 3.2.7 do not say, and use MD5.
func digestName(hello, digest string) string {
	f := strings.Fields(hello)
	if len(f) > 2 {
		for _, n := range []string{"sha512", "sha256", "sha1", "md5"} {
			for _, have := range f[2:] {
				if have == n {
					return n
				}
			}
		}
	}
	for n, h := range hashes { // or go by its length
		if base64.RawStdEncoding.EncodedLen(h().Size()) == len(digest) {
			return n
		}
	}
	return "md5"
}

func answer(method, password, challenge string) string {
	h := hashes[method]()
	h.Write([]byte(password + challenge))
	return base64.RawStdEncoding.EncodeToString(h.Sum(nil))
}
