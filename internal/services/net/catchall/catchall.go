// Package catchall listens on ports that have no service of their own. It waits for the client to speak, says what it
// seems to be speaking, and keeps the bytes. Web clients get a Go server without pages; miners get a pool; everybody else gets silence.
package catchall

import (
	"bufio"
	"context"
	"net/http"
	"time"

	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/pool"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/svc"
)

func init() { svc.Register("catchall", New) }

type service struct {
	d   svc.Deps
	web *httpx.Server
}

// New makes the service, for TCP and UDP. It has no options.
func New(d svc.Deps) (any, error) {
	// The TLS here is Go's, which a scanner knows by its fingerprint, so what answers inside it is a server written in Go.
	h := &httpx.Server{Quarantine: d.Quarantine, Header: [][2]string{{"Date", ""}}, Old: web.GoHTTP.Old, Arrange: web.GoHTTP.Arrange, Engine: web.GoHTTP.Refusing(), Chunk: web.GoHTTP.Chunk, Handler: missing}
	return &service{d, h}, wire.Options(d, "catchall")
}

// missing is net/http's own answer where there is no page.
func missing(w *httpx.Response, _ *http.Request) {
	w.Set("X-Content-Type-Options", "nosniff")
	w.Send(http.StatusNotFound, "text/plain; charset=utf-8", "404 page not found\n")
}

const patience = 20 * time.Second

func (s *service) Serve(ctx context.Context, c *svc.Conn) {
	c.SetIdle(patience)
	r := wire.NewReader(c)
	defer func() { r.Release() }()
	if _, err := r.Peek(1); err != nil {
		return
	}
	if first, _ := r.Peek(1); first[0] == 0x16 {
		nc, nr, err := wire.StartTLS(ctx, c, r, s.d)
		if err != nil {
			wire.Payload(c.Sess, []byte{0x16, 3}, "TLS that failed")
			return
		}
		c, r = nc, nr
		if _, err := r.Peek(1); err != nil {
			return
		}
	}
	what := wire.Guess(r.Rest())
	if what == "" { // the rest of the first message may be on its way
		c.SetIdle(500 * time.Millisecond)
		for n := r.Buffered(); n < 1024; n = r.Buffered() {
			if _, err := r.Peek(n + 1); err != nil {
				break
			}
			if what = wire.Guess(r.Rest()); what != "" {
				break
			}
		}
		c.SetIdle(patience)
	}
	switch what {
	case "http":
		s.web.Serve(ctx, wire.Unread(c, r))
	case "stratum":
		up := wire.Unread(c, r)
		p, _ := pool.Of("", int(c.Sess.DstPort)) // whose wallet it is says the rest
		pool.Serve(ctx, s.d.Machine.Seed, c.Sess, up, bufio.NewReader(up), p)
	default:
		if what == "" {
			what = "unknown"
		}
		c.Sess.Tag("speaks-" + what)
		b := r.Rest()
		wire.Payload(c.Sess, b, "")
		_, _ = r.Discard(len(b))
		_ = r.Skip(1 << 20) // say nothing until it gives up
	}
}

// Packet implements svc.PacketService. Nothing is ever sent back.
func (s *service) Packet(_ context.Context, p *svc.Packet) []byte {
	wire.Payload(p.Sess, p.Data, "")
	return nil
}
