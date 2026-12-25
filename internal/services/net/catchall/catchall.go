// Package catchall listens on ports that have no service of their own. It waits for the client to speak, says what it
// seems to be speaking, and keeps the bytes. Web clients get a Go server without pages; miners get a pool; everybody else gets silence.
package catchall

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/jsonsize"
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
		s.pool(ctx, c, r)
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

type call struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
	Worker string          `json:"worker"`
}

// pool plays a mining pool for as long as the miner stays, to learn the wallet it works for.
func (s *service) pool(ctx context.Context, c *svc.Conn, r *wire.Reader) {
	c.SetIdle(3 * time.Minute)
	c.Sess.Tag("miner")
	session := wire.MD5(c.Sess.ID)
	for n := 0; n < 5000 && ctx.Err() == nil; n++ {
		l, err := r.Line(16 << 10)
		if errors.Is(err, wire.ErrTooBig) || err != nil && l == "" {
			return
		}
		if strings.TrimSpace(l) == "" {
			continue
		}
		var m call
		if jsonsize.Unmarshal([]byte(l), &m) != nil {
			wire.Payload(c.Sess, []byte(l), "not JSON")
			return
		}
		if len(m.ID) == 0 {
			m.ID = json.RawMessage("null")
		}
		if m.Method != "mining.submit" && m.Method != "submit" || n < 20 { // shares come without end
			wire.Command(c.Sess, m.Method, "params", string(m.Params))
		}
		out := s.answer(c.Sess, m, session)
		if _, werr := io.WriteString(c, out); werr != nil || err != nil {
			return
		}
	}
}

func (s *service) answer(sess *svc.Session, m call, session string) string {
	reply := func(result string) string {
		return `{"id":` + string(m.ID) + `,"result":` + result + `,"error":null}` + "\n"
	}
	zero := strings.Repeat("0", 32)
	job := wire.MD5(session + time.Now().Format("150405"))
	var list []any
	_ = jsonsize.Unmarshal(m.Params, &list)
	text := func(i int) string {
		if i < len(list) {
			t, _ := list[i].(string)
			return t
		}
		return ""
	}
	login := func(name, pw, worker, agent string) {
		wallet, w, _ := strings.Cut(name, ".")
		if worker == "" {
			worker = w
		}
		more := []any{"method", m.Method, "wallet", wallet, "worker", worker}
		if agent != "" {
			more = append(more, "agent", agent)
		}
		wire.Login(sess, name, pw, true, more...)
	}
	switch m.Method {
	case "mining.subscribe":
		return reply(`[[["mining.set_difficulty","` + session[:8] + `"],["mining.notify","` + session[:8] + `"]],"` + session[8:16] + `",4]`)
	case "mining.authorize":
		login(text(0), text(1), "", "")
		return reply("true") + `{"id":null,"method":"mining.set_difficulty","params":[65536]}` + "\n" +
			`{"id":null,"method":"mining.notify","params":["` + job[:8] + `","` + job + zero + `","01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff20","ffffffff0100f2052a01000000",[],"20000000","1700e526","` + job[8:16] + `",true]}` + "\n"
	case "mining.configure":
		return reply("{}")
	case "mining.extranonce.subscribe", "mining.submit", "eth_submitWork", "eth_submitHashrate":
		return reply("true")
	case "eth_submitLogin":
		login(text(0), text(1), m.Worker, "")
		return reply("true")
	case "eth_getWork":
		return reply(`["0x` + job + job + `","0x` + session + session + `","0x00000000ffff` + zero + zero[:20] + `"]`)
	case "login":
		var p struct{ Login, Pass, Agent, RigID string }
		_ = jsonsize.Unmarshal(m.Params, &p)
		login(p.Login, p.Pass, p.RigID, p.Agent)
		blob := "1010" + job[:10] + strings.Repeat(job, 4)[:142-14]
		return `{"id":` + string(m.ID) + `,"jsonrpc":"2.0","error":null,"result":{"id":"` + session + `","job":{"blob":"` + blob + `","job_id":"` + job + `","target":"b88d0600","height":3571204,"seed_hash":"` + session + session + `","algo":"rx/0"},"extensions":["algo","keepalive"],"status":"OK"}}` + "\n"
	case "submit":
		return `{"id":` + string(m.ID) + `,"jsonrpc":"2.0","error":null,"result":{"status":"OK"}}` + "\n"
	case "keepalived":
		return `{"id":` + string(m.ID) + `,"jsonrpc":"2.0","error":null,"result":{"status":"KEEPALIVED"}}` + "\n"
	}
	return `{"id":` + string(m.ID) + `,"result":null,"error":[20,"Unsupported method",null]}` + "\n"
}
