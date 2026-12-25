package chain

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/jsonsize"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/world"
)

// XMRigVersion is that of XMRig.
const XMRigVersion = "6.27.0"

// uvHTTP is the server in XMRig: its headers are in the order of the alphabet, and it hangs up after each answer.
var uvHTTP = web.Style{Order: []string{"Access-Control-Allow-Headers", "Access-Control-Allow-Methods", "Access-Control-Allow-Origin", "Connection", "Content-Length", "Content-Type"}, Fixed: map[string]string{"Access-Control-Allow-Headers": "Authorization, Content-Type", "Access-Control-Allow-Methods": "GET, PUT, POST, DELETE", "Access-Control-Allow-Origin": "*"}, JSON: web.Compact}

// rig is the miner as one visitor has set it.
type rig struct {
	mu     sync.Mutex
	q      *wire.Quota
	config web.O
	since  time.Time // that it mines, or zero while it is paused
}

type keptRig struct {
	Config json.RawMessage `json:"config"`
	Since  time.Time       `json:"since"`
}

// Save implements wire.Kept.
func (g *rig) Save() []byte {
	g.mu.Lock()
	defer g.mu.Unlock()
	b, _ := json.Marshal(keptRig{json.RawMessage(web.Compact.JSON(g.config)), g.since})
	return b
}

// Load implements wire.Kept.
func (g *rig) Load(b []byte) {
	var k keptRig
	if json.Unmarshal(b, &k) != nil || !g.q.Add(4*len(k.Config)) {
		return
	}
	if v, err := web.Parse(k.Config); err == nil {
		if o, ok := v.(web.O); ok {
			g.config, g.since = o, k.Since
		}
	}
}

// laid is how the program lays out JSON: four spaces, and lists of plain things on one line.
func laid(v any, in string) string {
	const step = "    "
	switch v := v.(type) {
	case web.O:
		if len(v) == 0 {
			return "{}"
		}
		var l []string
		for i := 0; i+1 < len(v); i += 2 {
			l = append(l, in+step+web.Compact.JSON(v[i])+": "+laid(v[i+1], in+step))
		}
		return "{\n" + strings.Join(l, ",\n") + "\n" + in + "}"
	case web.A:
		var l []string
		deep := false
		for _, x := range v {
			switch x.(type) {
			case web.O, web.A:
				deep = true
			}
			l = append(l, laid(x, in+step))
		}
		if deep {
			return "[\n" + in + step + strings.Join(l, ",\n"+in+step) + "\n" + in + "]"
		}
		return "[" + strings.Join(l, ", ") + "]"
	}
	return web.Compact.JSON(v)
}

func init() {
	web.Register("xmrig", func(d svc.Deps) *web.App {
		own, _ := web.Parse([]byte(world.WalletsOf(d.Machine).Miner(d.Machine)))
		first, _ := own.(web.O)
		token, _ := first.Get("http").(web.O)
		t, _ := token.Get("access-token").(string)
		d.Access.Own("xmrig", t)
		rigs := wire.SourcesOf(d, "xmrig", func(q *wire.Quota) *rig { return &rig{q: q, config: first} })
		answer := func(r *web.Req) { console(d.Machine, rigs.For(r.Sess.Src.Addr()), r) }
		return &web.App{Style: uvHTTP, MaxBody: 1 << 20, Routes: []web.Route{web.On("", "/", answer)}, Missing: answer}
	})
}

// console answers a request to the console of the miner.
func console(m *identity.Machine, g *rig, r *web.Req) {
	send := func(code int, v any) { r.W.Send(code, "application/json", laid(v, "")) }
	fail := func(code int) {
		send(code, web.O{"status", code, "error", strings.ToUpper(strings.ReplaceAll(http.StatusText(code), " ", "_"))})
	}
	if r.Method == http.MethodOptions {
		r.W.WriteHeader(http.StatusOK)
		return
	}
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		fail(http.StatusUnauthorized)
		return
	}
	good := r.Deps.Access.Password(r.Sess.Src.Addr(), "xmrig", token, true)
	wire.Login(r.Sess, "", token, good, "method", "token")
	if !good {
		fail(http.StatusForbidden)
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	path := r.URL.Path
	if r.Method != http.MethodGet && !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		fail(http.StatusUnsupportedMediaType)
		return
	}
	switch {
	case r.Method == http.MethodGet && (path == "/1/summary" || path == "/2/summary" || path == "/api.json"):
		send(http.StatusOK, g.summary(m, time.Now()))
	case r.Method == http.MethodGet && path == "/2/backends":
		send(http.StatusOK, g.backends(m, time.Now()))
	case r.Method == http.MethodGet && (path == "/1/config" || path == "/2/config"):
		send(http.StatusOK, g.config)
	case r.Method == http.MethodPut && (path == "/1/config" || path == "/2/config"):
		v, err := web.Parse(r.Body)
		o, ok := v.(web.O)
		if err != nil || !ok || jsonsize.Of(r.Body, 0).Values > 2000 {
			send(http.StatusBadRequest, web.O{"error", "Missing a name for object member.", "status", http.StatusBadRequest})
			return
		}
		pools, _ := o.Get("pools").(web.A)
		if len(pools) == 0 {
			fail(http.StatusBadRequest)
			return
		}
		if !g.q.Add(6 * len(r.Body)) {
			fail(http.StatusInternalServerError)
			return
		}
		merged := append(web.O(nil), g.config...)
		for i := 0; i+1 < len(o); i += 2 {
			merged = merged.Set(fmt.Sprint(o[i]), o[i+1])
		}
		g.config, g.since = merged, time.Now() // a new configuration starts it again
		hired(r.Sess, pools)
		r.W.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodPost && path == "/json_rpc":
		var q request
		_ = json.Unmarshal(r.Body, &q)
		id := any(nil)
		if len(q.ID) > 0 && len(q.ID) < 100 {
			id = q.ID
		}
		if q.Method != "" {
			r.Sess.Log(event.Event{Kind: event.Command, Command: "xmrig: " + event.Cut(q.Method, 100)})
		}
		switch q.Method {
		case "pause", "stop":
			g.since = time.Time{}
		case "resume":
			g.since = time.Now()
		case "":
			send(http.StatusOK, web.O{"error", web.O{"code", -32600, "message", "Invalid Request"}, "jsonrpc", "2.0", "id", id})
			return
		default:
			send(http.StatusOK, web.O{"error", web.O{"code", -32601, "message", "Method not found"}, "jsonrpc", "2.0", "id", id})
			return
		}
		send(http.StatusOK, web.O{"result", web.O{"status", "OK"}, "jsonrpc", "2.0", "id", id})
	case r.Method == http.MethodGet:
		fail(http.StatusNotFound)
	default:
		fail(http.StatusBadRequest)
	}
}

// hired writes down for whom the miner is to work now. The wallet in it is a mark of his, as one on a command line is.
func hired(s *svc.Session, pools web.A) {
	for i, p := range pools {
		o, _ := p.(web.O)
		if i >= 8 || o == nil {
			break
		}
		x := func(k string) string { v, _ := o.Get(k).(string); return event.Cut(v, 300) }
		s.Log(event.Event{Kind: event.Command, Command: "xmrig -o " + x("url") + " -u " + x("user") + " -p " + x("pass"), Data: map[string]any{"via": "PUT /1/config"}, Tags: []string{"miner"}})
	}
}

// speed is how many hashes the miner makes in a second.
func (g *rig) speed(m *identity.Machine, now time.Time) float64 {
	if g.since.IsZero() || now.Sub(g.since) < 15*time.Second {
		return 0
	}
	return float64(threads(m)) * (430 + 25*m.Seed.Rand("xmrig/speed/"+strconv.FormatInt(now.Unix()/10, 10)).Float64()) //nolint:gosec // noise
}

func threads(m *identity.Machine) int { return m.CPUs / 4 }

func (g *rig) backends(m *identity.Machine, now time.Time) web.A {
	n := threads(m)
	o := web.O{"type", "cpu", "enabled", true, "algo", "rx/0", "profile", "rx", "hw-aes", true, "priority", 0, "msr", false, "asm", "intel", "argon2-impl", nil, "hugepages", web.A{1168 + n, 1168 + n}, "memory", n << 21}
	if s := g.speed(m, now); s > 0 {
		o = append(o, "hashrate", web.A{one(s), one(s * 0.998), nil})
	}
	return web.A{o, web.O{"type", "opencl", "enabled", false, "algo", nil, "profile", nil, "platform", nil}, web.O{"type", "cuda", "enabled", false, "algo", nil, "profile", nil}}
}

func one(f float64) web.Raw { return web.Raw(fmt.Sprintf("%.1f", f)) }

func (g *rig) summary(m *identity.Machine, now time.Time) web.O {
	load, mem := telemetry.LoadAt(m, now), telemetry.MemoryAt(m, now)
	s := g.speed(m, now)
	pool := ""
	if l, _ := g.config.Get("pools").(web.A); len(l) > 0 {
		o, _ := l[0].(web.O)
		pool, _ = o.Get("url").(string)
	}
	up, shares, hashes := int64(0), int64(0), int64(0)
	if !g.since.IsZero() {
		up = int64(now.Sub(g.since).Seconds())
		hashes = int64(s * float64(up))
		shares = hashes / 1_200_000
	}
	api, _ := g.config.Get("api").(web.O)
	rate := func(k float64) any {
		if s == 0 || up < int64(60*k) {
			return pick[any](s == 0, web.Raw("0.0"), nil)
		}
		return one(s * (1 - k/2000))
	}
	return web.O{"id", m.Seed.Hex("xmrig/id", 16), "worker_id", api.Get("worker-id"), "uptime", int64(now.Sub(m.Boot).Seconds()) - 57, "restricted", false, "resources", web.O{"memory", web.O{"free", mem.Available << 10, "total", mem.Total << 10, "resident_set_memory", world.MinerMemory(m)}, "load_average", web.A{two(load[0]), two(load[1]), two(load[2])}, "hardware_concurrency", m.CPUs},
		"features", web.A{"api", "asm", "http", "hwloc", "tls", "opencl", "cuda"}, "results", web.O{"diff_current", pick(s > 0, 1200015, 0), "shares_good", shares, "shares_total", shares, "avg_time", pick(shares > 0, up/max(shares, 1), 0), "avg_time_ms", pick(shares > 0, up*1000/max(shares, 1), 0), "hashes_total", hashes, "best", web.A{0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, "error_log", web.A{}},
		"algo", "rx/0", "connection", web.O{"pool", pick(up > 0, pool, ""), "ip", nil, "uptime", up, "uptime_ms", up * 1000, "ping", pick(up > 0, 38, 0), "failures", 0, "tls", nil, "tls-fingerprint", nil, "algo", pick[any](up > 0, "rx/0", nil), "diff", pick(s > 0, 1200015, 0), "accepted", shares, "rejected", 0, "avg_time", 0, "avg_time_ms", 0, "hashes_total", hashes, "error_log", web.A{}},
		"version", XMRigVersion, "kind", "miner", "ua", "XMRig/" + XMRigVersion + " (Linux x86_64) libuv/1.51.0 gcc/13.3.0", "cpu", web.O{"brand", m.CPUModel, "aes", true, "avx2", true, "x64", true, "64_bit", true, "l2", int64(m.CPUs) << 20, "l3", int64(world.CPUOf(m).CacheKB) << 11, "cores", m.CPUs / 2, "threads", m.CPUs, "packages", 2, "nodes", 2, "backend", "hwloc/2.12.1", "msr", "intel", "assembly", "intel", "arch", "x86_64", "flags", web.A{"aes", "vaes", "avx", "avx2", "avx512f", "bmi2", "osxsave", "pdpe1gb", "sse2", "ssse3", "sse4.1", "popcnt", "cat_l3"}},
		"donate_level", 1, "paused", g.since.IsZero(), "algorithms", web.A{"cn/1", "cn/2", "cn/r", "cn/fast", "cn/half", "cn/xao", "cn/rto", "cn/rwz", "cn/zls", "cn/double", "cn/ccx", "cn-lite/1", "cn-heavy/0", "cn-heavy/tube", "cn-heavy/xhv", "cn-pico", "cn-pico/tlo", "cn/upx2", "rx/0", "rx/2", "rx/wow", "rx/arq", "rx/graft", "rx/sfx", "rx/yada", "argon2/chukwa", "argon2/chukwav2", "argon2/ninja", "ghostrider"},
		"hashrate", web.O{"total", web.A{rate(0), rate(1), rate(15)}, "highest", pick[any](s > 0, one(s*1.01), nil)}, "hugepages", true}
}

func two(f float64) web.Raw { return web.Raw(fmt.Sprintf("%.2f", f)) }
