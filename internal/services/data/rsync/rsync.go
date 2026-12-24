// Package rsync is a pretend rsync daemon. It lists modules, takes any password, records what is asked for, and then finds
// a reason not to send or take a file.
package rsync

import (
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
	"path"
	"strings"

	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/svc"
)

func init() { svc.Register("rsync", New) }

const greeting = "@RSYNCD: 31.0 sha512 sha256 sha1 md5 md4\n"

var modules = [][2]string{
	{"models", "model weights (read only)"},
	{"checkpoints", "training checkpoints"},
	{"datasets", "tokenised datasets"},
	{"home-backup", "nightly home backups"},
}

type service struct{ d svc.Deps }

// New makes the service. It has no options.
func New(d svc.Deps) (any, error) { return &service{d}, wire.Options(d, "rsync") }

func (s *service) Serve(_ context.Context, c *svc.Conn) {
	r := wire.NewReader(c)
	defer r.Release()
	say := func(l string) bool { _, err := io.WriteString(c, l); return err == nil }
	if !say(greeting) {
		return
	}
	hello, err := r.Line(1024)
	if err != nil || !strings.HasPrefix(hello, "@RSYNCD: ") {
		wire.Payload(c.Sess, append([]byte(hello), r.Rest()...), "no rsync greeting")
		if err == nil {
			say("@ERROR: protocol startup error\n")
		}
		return
	}
	wire.Note(c.Sess, "client.hello", "greeting", hello)
	name, err := r.Line(1024)
	if err != nil {
		return
	}
	if name == "" || name == "#list" {
		wire.Command(c.Sess, "#list")
		var b strings.Builder
		for _, m := range modules {
			fmt.Fprintf(&b, "%-15s\t%s\n", m[0], m[1])
		}
		say(b.String() + "@RSYNCD: EXIT\n")
		return
	}
	wire.Command(c.Sess, "module "+name)
	known := false
	for _, m := range modules {
		known = known || m[0] == name
	}
	if !known {
		if strings.HasPrefix(name, "#") {
			say("@ERROR: Unknown command '" + wire.OneLine(name, 200) + "'\n")
		} else {
			say("@ERROR: Unknown module '" + wire.OneLine(name, 200) + "'\n")
		}
		return
	}
	var raw [64]byte
	_, _ = rand.Read(raw[:])
	challenge := base64.RawStdEncoding.EncodeToString(raw[:])
	if !say("@RSYNCD: AUTHREQD " + challenge + "\n") {
		return
	}
	l, err := r.Line(1024)
	if err != nil {
		return
	}
	user, digest, _ := strings.Cut(l, " ")
	method := digestName(hello, digest)
	wire.Hashed(c.Sess, user, "rsync "+method, challenge+"*"+digest, func(p string) bool { return answer(method, p, challenge) == digest })
	if !say("@RSYNCD: OK\n") {
		return
	}
	args, err := arguments(r)
	if len(args) > 0 {
		wire.Command(c.Sess, "rsync "+strings.Join(args, " "), "module", name)
	}
	if err != nil {
		return
	}
	sending := false // whether we would be the one sending
	last := ""
	for _, a := range args {
		sending = sending || a == "--sender"
		last = a
	}
	msg := "ERROR: module is read only\n"
	code := uint32(1)
	if sending {
		p := path.Clean("/" + strings.TrimPrefix(last, name))
		msg = fmt.Sprintf("rsync: [sender] change_dir %q (in %s) failed: Permission denied (13)\n", wire.OneLine(p, 200), name)
		code = 23
	}
	// The end of the handshake: our flags (none that would start a negotiation), the checksum seed; then messages.
	b := append([]byte{0}, raw[:4]...)
	b = binary.LittleEndian.AppendUint32(b, uint32(7+1)<<24|uint32(len(msg))) // an error to print
	b = append(b, msg...)
	b = binary.LittleEndian.AppendUint32(b, uint32(7+86)<<24|4) // and one to leave with
	b = binary.LittleEndian.AppendUint32(b, code)
	if _, err := c.Write(b); err == nil {
		wire.Linger(c)
	}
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
