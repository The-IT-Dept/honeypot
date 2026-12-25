package rsync

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/shell"
)

// carrying is the output of a program that is there to send files.
type carrying struct {
	io.Writer
	ctx context.Context
}

func (c *carrying) Write(b []byte) (int, error) {
	n, err := c.Writer.Write(b)
	shell.Carries(c.ctx, int64(n))
	return n, err
}

// Remote is "rsync --server", which a client runs over SSH: the conversation that the daemon has after its handshake,
// over the command's input and output. All that the login may see is there, and what comes in is kept.
func Remote(ctx context.Context, p *shell.Proc) int {
	if p.Sess != nil && slices.Contains(p.Args, "--daemon") { // rsync -e ssh host::module
		r := wire.NewReader(p.Stdin)
		defer r.Release()
		s := &service{p.Deps}
		if x := s.talk(ctx, r, &carrying{p.Stdout, ctx}, p.Sess); x == nil {
			return 5
		}
		return 0
	}
	o, sender := options(p.Args)
	side := "Receiver"
	if sender {
		side = "sender"
	}
	end := func(code int, why, where string) int {
		_, _ = fmt.Fprintf(p.Stderr, "rsync error: %s (code %d) at %s [%s=3.2.7]\n", why, code, where, side)
		return code
	}
	if p.Sess == nil || o.unread || !slices.Contains(p.Args, ".") {
		return end(4, "requested action not supported", "compat.c(166)")
	}
	r, w := bufio.NewReader(p.Stdin), bufio.NewWriterSize(p.Stdout, chunk)
	_, _ = w.Write([]byte{31, 0, 0, 0})
	_ = w.Flush()
	var v [4]byte
	if n, err := io.ReadFull(r, v[:]); err != nil {
		_, _ = fmt.Fprintf(p.Stderr, "rsync: connection unexpectedly closed (%d bytes received so far) [%s]\n", n, side)
		return end(12, "error in rsync protocol data stream", "io.c(232)")
	}
	if n := binary.LittleEndian.Uint32(v[:]); n < 30 || n > 40 {
		_, _ = fmt.Fprintf(p.Stderr, "protocol version mismatch -- is your shell clean?\n(see the rsync manpage for an explanation)\n")
		return end(2, "protocol incompatibility", "compat.c(622)")
	}
	x := &session{service: &service{p.Deps}, sess: p.Sess, o: o, args: p.Args, r: &in{r: r, prev: -1}, w: &out{w: w, prev: -1}, fs: p.FS,
		ctx: ctx, seed: uint32(time.Now().Unix()), carried: func(n int64) { shell.Carries(ctx, n) }}
	_, _ = w.Write(binary.LittleEndian.AppendUint32([]byte{0}, x.seed))
	_ = w.Flush()
	for _, a := range p.Args[slices.Index(p.Args, ".")+1:] {
		full := p.Path(a)
		if base, rest, ok := strings.Cut(a, "/./"); ok && o.relative {
			full = strings.TrimSuffix(p.Path(base+"/"), "/") + "/./" + path.Clean(rest)
		}
		if strings.HasSuffix(a, "/") || a == "." || strings.HasSuffix(a, "/.") {
			full = strings.TrimSuffix(full, "/") + "/"
		}
		x.paths = append(x.paths, full)
	}
	if len(x.paths) == 0 {
		x.paths = []string{p.Dir + "/"}
	}
	if sender {
		x.give()
	} else {
		x.take(ctx)
	}
	x.w.send()
	switch {
	case errors.Is(x.r.err, errProtocol):
		return end(12, "error in rsync protocol data stream", "io.c(232)")
	case x.r.err != nil: // it went away
		return 20
	case x.bad:
		return 23
	}
	return 0
}
