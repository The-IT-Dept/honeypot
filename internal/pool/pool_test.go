package pool_test

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/pool"
	"github.com/the-it-dept/honeypot/internal/svc"
)

var seed = identity.Seed("a pool")

type player struct{ p pool.Pool }

func (x player) Serve(ctx context.Context, c *svc.Conn) {
	pool.Serve(ctx, seed, c.Sess, c, bufio.NewReader(c), x.p)
}

type miner struct {
	net.Conn
	t    *testing.T
	in   *bufio.Reader
	log  *event.Memory
	wait func()
}

func dial(t *testing.T, host string, port int) *miner {
	t.Helper()
	p, _ := pool.Of(host, port)
	c, log, wait := svc.ServeTest(player{p}, "pool")
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	return &miner{c, t, bufio.NewReader(c), log, wait}
}

func (m *miner) line() map[string]any {
	m.t.Helper()
	l, err := m.in.ReadString('\n')
	var x map[string]any
	if err != nil || json.Unmarshal([]byte(l), &x) != nil {
		m.t.Fatalf("%q: %v", l, err)
	}
	return x
}

// says sends a message and returns so many of the pool's.
func (m *miner) says(s string, n int) (l []map[string]any) {
	m.t.Helper()
	if _, err := io.WriteString(m, s+"\n"); err != nil {
		m.t.Fatal(err)
	}
	for range n {
		l = append(l, m.line())
	}
	return l
}

func (m *miner) end() []event.Event {
	_ = m.Close()
	m.wait()
	return m.log.Events()
}

func only(t *testing.T, l []event.Event, k event.Kind) event.Event {
	t.Helper()
	var got []event.Event
	for _, e := range l {
		if e.Kind == k {
			got = append(got, e)
		}
	}
	if len(got) != 1 {
		t.Fatalf("%d events of kind %s", len(got), k)
	}
	return got[0]
}

var monero = "4" + strings.Repeat("A", 94)

func TestLogin(t *testing.T) {
	m := dial(t, "xmr.pool.example.net", 3333)
	x := m.says(`{"id":1,"jsonrpc":"2.0","method":"login","params":{"login":"`+monero+`.rig7","pass":"d=50000","agent":"XMRig/6.24.0","algo":["rx/0"]}}`, 1)[0]
	r, _ := x["result"].(map[string]any)
	job, _ := r["job"].(map[string]any)
	if r["status"] != "OK" || job["algo"] != "rx/0" || len(job["blob"].(string)) != 152 || job["target"] != "8b4f0100" {
		t.Fatalf("%v", x)
	}
	share := func(id int, job any, nonce int) map[string]any {
		return m.says(fmt.Sprintf(`{"id":%d,"jsonrpc":"2.0","method":"submit","params":{"id":"%v","job_id":"%v","nonce":"%08x","result":"%064x"}}`, id, r["id"], job, nonce, nonce), 1)[0]
	}
	good, late := 0, 0
	for n := range 7 {
		if a := share(2+n, job["job_id"], n); a["error"] == nil {
			good++
		} else if strings.Contains(fmt.Sprint(a), "Block expired") {
			late++
		}
	}
	if good < 5 || good+late != 7 {
		t.Errorf("%d good and %d late of 7", good, late)
	}
	for name, a := range map[string]map[string]any{"Block expired": share(20, "00000000", 9), "Duplicate share": share(21, job["job_id"], 1)} {
		if !strings.Contains(fmt.Sprint(a["error"]), name) && !strings.Contains(fmt.Sprint(a["error"]), "Block expired") {
			t.Errorf("wanted %s: %v", name, a)
		}
	}
	if a := m.says(`{"id":30,"method":"keepalived","params":{"id":"x"}}`, 1)[0]; fmt.Sprint(a["result"]) != "map[status:KEEPALIVED]" {
		t.Errorf("%v", a)
	}
	l := m.end()
	e := only(t, l, event.Mining)
	for k, v := range map[string]any{"pool": "xmr.pool.example.net:3333", "coin": "xmr", "algo": "rx/0", "wallet": monero, "worker": "rig7", "agent": "XMRig/6.24.0", "accepted": true} {
		if e.Data[k] != v {
			t.Errorf("%s is %v", k, e.Data[k])
		}
	}
	if e := only(t, l, event.Shares); e.Data["accepted"] != good {
		t.Errorf("%v of %d", e.Data, good)
	}
}

// Each dialect takes its own wallets, and says in its own words that another is none.
func TestDialects(t *testing.T) {
	zero := strings.Repeat("0", 64)
	for _, x := range []struct {
		host, hello, login, share, bad string
		first, after                   int
		wrong                          string
	}{
		{"btc.pool.example.net", `{"id":1,"method":"mining.subscribe","params":["cgminer/4.11"]}`, `{"id":2,"method":"mining.authorize","params":["1BoatSLRHtKNngkdXEeobR76b53LETtpyT.a","x"]}`, `["w","%s","00000001","66000000","00000001"]`, "nobody", 1, 3, "Invalid address"},
		{"rvn.pool.example.net", `{"id":1,"method":"mining.subscribe","params":["kawpowminer/1.2.4"]}`, `{"id":2,"method":"mining.authorize","params":["RAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.a","x"]}`, `["w","%s","0x0000000000000001","0x` + zero + `","0x` + zero + `"]`, "nobody", 1, 3, "Invalid address"},
		{"etc.pool.example.net", `{"id":1,"method":"mining.subscribe","params":["m/1","EthereumStratum/1.0.0"]}`, `{"id":2,"method":"mining.authorize","params":["0x00000000000000000000000000000000000000aa.a","x"]}`, `["w","%s","000000000001"]`, "nobody", 1, 3, "Invalid address"},
		{"kaspa.pool.example.net", `{"id":1,"method":"mining.subscribe","params":["m/1"]}`, `{"id":2,"method":"mining.authorize","params":["kaspa:q` + strings.Repeat("p", 60) + `.a","x"]}`, `["w","%s","0000000000000001"]`, "nobody", 1, 4, "Invalid address"},
		{"ergo.pool.example.net", `{"id":1,"method":"mining.subscribe","params":["m/1"]}`, `{"id":2,"method":"mining.authorize","params":["9` + strings.Repeat("e", 50) + `.a","x"]}`, `["w","%s","00000001","00000000","0000000000000001"]`, "nobody", 1, 3, "Invalid address"},
		{"prl.pool.example.net", "", `{"id":2,"method":"mining.authorize","params":{"wallet":"prl1p` + strings.Repeat("q", 58) + `.a","pass":"x","agent":"m/1","encoding":["gzip","zstd"]}}`, `{"job_id":"%s","plain_proof":"` + strings.Repeat("A", 100_000) + `"}`, "nobody", 0, 2, "invalid wallet"},
	} {
		m := dial(t, x.host, 3333)
		if x.first > 0 {
			m.says(x.hello, x.first)
		}
		l := m.says(x.login, x.after)
		job := ""
		for _, a := range l {
			if a["method"] == "mining.notify" {
				if p, ok := a["params"].([]any); ok {
					job, _ = p[0].(string)
				} else if p, ok := a["params"].(map[string]any); ok {
					job, _ = p["job_id"].(string)
				}
			}
			if a["id"] == 2.0 && a["result"] != true {
				t.Errorf("%s: %v", x.host, a)
			}
		}
		if a := m.says(`{"id":3,"method":"mining.submit","params":`+fmt.Sprintf(x.share, job)+`}`, 1)[0]; job == "" || a["result"] != true && !strings.Contains(strings.ToLower(fmt.Sprint(a["error"])), "job") {
			t.Errorf("%s: job %q: %v", x.host, job, a)
		}
		if e := only(t, m.end(), event.Mining); e.Data["worker"] != "a" || e.Data["accepted"] != true {
			t.Errorf("%s: %v", x.host, e.Data)
		}
		m = dial(t, x.host, 3333)
		bad := `{"id":2,"method":"mining.authorize","params":["nobody","x"]}`
		if x.first == 0 {
			bad = `{"id":2,"method":"mining.authorize","params":{"wallet":"nobody"}}`
		}
		if a := m.says(bad, 1)[0]; !strings.Contains(fmt.Sprint(a["error"]), x.wrong) {
			t.Errorf("%s: %v", x.host, a)
		}
		if e := only(t, m.end(), event.Mining); e.Data["accepted"] != false {
			t.Errorf("%s: %v", x.host, e.Data)
		}
	}
	m := dial(t, "etc.pool.example.net", 3333)
	m.says(`{"id":1,"method":"eth_submitLogin","worker":"w","params":["0x00000000000000000000000000000000000000aa","x"]}`, 1)
	work, _ := m.says(`{"id":2,"method":"eth_getWork","params":[]}`, 1)[0]["result"].([]any)
	if len(work) != 4 || len(work[0].(string)) != 66 {
		t.Fatalf("%v", work)
	}
	if a := m.says(fmt.Sprintf(`{"id":3,"method":"eth_submitWork","params":["0x0000000000000001","%v","0x%s"]}`, work[0], zero), 1)[0]; a["result"] != true && a["error"] == nil {
		t.Errorf("%v", a)
	}
	_ = m.end()
}

// Who sends shares as fast as he can gets harder work.
func TestDifficulty(t *testing.T) {
	m := dial(t, "xmr.pool.example.net", 3333)
	r := m.says(`{"id":1,"method":"login","params":{"login":"`+monero+`","pass":"x"}}`, 1)[0]["result"].(map[string]any)["job"].(map[string]any)
	first := r["target"]
	for n := range 40 {
		if _, err := fmt.Fprintf(m, `{"id":%d,"method":"submit","params":{"job_id":"%v","nonce":"%08x","result":"%064x"}}`+"\n", n+2, r["job_id"], n, n); err != nil {
			t.Fatal(err)
		}
		a := m.line()
		if a["method"] == nil && n >= 7 && a["error"] == nil { // the new job comes after an answer
			_ = m.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
			if l, err := m.in.ReadString('\n'); err == nil {
				if strings.Contains(l, `"method":"job"`) && !strings.Contains(l, fmt.Sprint(first)) {
					_ = m.end()
					return
				}
			}
			_ = m.SetReadDeadline(time.Now().Add(20 * time.Second))
		}
	}
	t.Error("the difficulty stays")
}

func TestPage(t *testing.T) {
	m := dial(t, "xmr.pool.example.net", 3333)
	_, _ = io.WriteString(m, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	if b, _ := io.ReadAll(m.in); !strings.HasPrefix(string(b), "HTTP/1.1 200 OK\n") {
		t.Errorf("%q", b)
	}
	_ = m.end()
	m = dial(t, "rvn.pool.example.net", 3333)
	_, _ = io.WriteString(m, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	if b, _ := io.ReadAll(m.in); len(b) > 0 {
		t.Errorf("%q", b)
	}
	_ = m.end()
}

func TestCrowd(t *testing.T) {
	var l []*miner
	for range 8 {
		m := dial(t, "xmr.pool.example.net", 3333)
		m.says(`{"id":1,"method":"login","params":{"login":"`+monero+`","pass":"x"}}`, 1)
		l = append(l, m)
	}
	m := dial(t, "xmr.pool.example.net", 3333)
	if b, _ := io.ReadAll(m.in); len(b) > 0 {
		t.Errorf("a ninth got %q", b)
	}
	for _, m := range append(l, m) {
		_ = m.end()
	}
	m = dial(t, "xmr.pool.example.net", 3333)
	m.says(`{"id":1,"method":"login","params":{"login":"`+monero+`","pass":"x"}}`, 1)
	_ = m.end()
}

func TestOf(t *testing.T) {
	for _, x := range []struct {
		host string
		port int
		coin string
		ok   bool
	}{
		{"xmr-asia1.nanopool.org", 10343, "xmr", true}, {"de.kaspa.herominers.com", 1208, "kas", true}, {"gulf.moneroocean.stream", 10128, "xmr", true}, {"prl.example.net", 5000, "prl", true},
		{"stratum.example.net", 4444, "", true}, {"www.2miners.com", 443, "", false}, {"2miners.com", 443, "", false}, {"0.pool.ntp.org", 123, "", false}, {"rvn.2miners.com", 3306, "rvn", false},
		{"dash.example.net", 443, "", false}, {"bitcoin.example.net", 443, "", false}, {"mine.example.net", 443, "", false}, {"dash.pool.example.net", 3333, "dash", true}, {"eu.bitcoin.minershub.example", 3333, "btc", true},
		{"192.0.2.7", 20128, "xmr", true}, {"192.0.2.7", 443, "", false}, {"192.0.2.7", 4444, "", false}, {"github.com", 443, "", false}, {"mail.example.net", 443, "", false},
	} {
		if p, ok := pool.Of(x.host, x.port); ok != x.ok || p.Coin.Ticker != x.coin {
			t.Errorf("%s:%d is %q, %v", x.host, x.port, p.Coin.Ticker, ok)
		}
	}
	for in, want := range map[string][2]string{"solo:addr.rig": {"addr", "rig"}, "RVN:addr.w1": {"addr", "w1"}, "kaspa:qabc/w": {"kaspa:qabc", "w"}, "addr+5000": {"addr", ""}} {
		if a, b := pool.Split(in); a != want[0] || b != want[1] {
			t.Errorf("%s: %s %s", in, a, b)
		}
	}
}

func TestPays(t *testing.T) {
	const btc, rvn = "1BoatSLRHtKNngkdXEeobR76b53LETtpyT", "RAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	for _, x := range []struct {
		host, wallet string
		want         bool
	}{
		{"rvn.pool.example.net", rvn, true}, {"rvn.pool.example.net", btc, false}, {"rvn.2miners.com", btc, true}, {"rvn.2miners.com", "team42heron", false},
		{"rvn.pool.example.net", "team42heron", true}, {"rvn.pool.example.net", "nobody", false}, {"rvn.pool.example.net", "R4", false},
	} {
		if p, _ := pool.Of(x.host, 3333); p.Pays(x.wallet) != x.want {
			t.Errorf("%s: %s", x.host, x.wallet)
		}
	}
}

// The first and the last of a block are not the same on every install: whoever knew them could look for all of them.
func TestTheWorkIsOfThisInstall(t *testing.T) {
	p, _ := pool.Of("btc.pool.example.net", 3333)
	now := time.Date(2027, 1, 5, 12, 0, 0, 0, time.UTC)
	if a, b := p.Work(seed, now), p.Work(identity.Seed("another"), now); len(a.Payee) != 40 || a.Payee == b.Payee {
		t.Errorf("%q %q", a.Payee, b.Payee)
	}
}

// A miner may ask for work as often as he likes, so it has to cost next to nothing.
func BenchmarkWork(b *testing.B) {
	p, _ := pool.Of("etc.pool.example.net", 3333)
	now := time.Date(2027, 1, 5, 12, 0, 0, 0, time.UTC)
	for b.Loop() {
		p.Work(seed, now)
	}
}

// Whoever asks at the same time gets the same work, and there is other work before long.
func TestWork(t *testing.T) {
	p, _ := pool.Of("etc.pool.example.net", 3333)
	now := time.Date(2027, 1, 5, 12, 0, 0, 0, time.UTC)
	last := p.Work(seed, now)
	for range 200 {
		next := p.Next(seed, now)
		if d := next.Sub(now); d <= 0 || d > time.Minute {
			t.Fatalf("the next work is %v away", d)
		}
		w := p.Work(seed, next)
		if w.ID == last.ID || w.Height < last.Height || p.Work(seed, next) != w || len(w.Seed) != 64 {
			t.Fatalf("%+v after %+v", w, last)
		}
		now, last = next, w
	}
}
