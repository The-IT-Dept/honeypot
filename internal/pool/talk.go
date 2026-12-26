package pool

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/jsonsize"
	"github.com/the-it-dept/honeypot/internal/svc"
)

const (
	perSource = 8                // miners of one source that a pool here talks to at once
	perAll    = 100              // and of all
	stay      = 4 * time.Hour    // how long one may stay
	maxLine   = 16 << 10         // of a message
	maxProof  = 8 << 20          // of a share that is all proof, which is read and forgotten
	maxTotal  = 256 << 20        // of all that one sends
	stranger  = 40 * time.Second // who has not said by then whom he mines for is hung up on
	idle      = 10 * time.Minute // and so is he from whom no share comes
	often     = 20 * time.Second // between two shares, which the difficulty is set for
)

var here = struct {
	sync.Mutex
	from map[netip.Prefix]int
	all  int
}{from: map[netip.Prefix]int{}}

// enter counts a miner. leave is nil where there are too many.
func enter(from netip.Addr) (leave func()) {
	src := svc.Source(from)
	here.Lock()
	defer here.Unlock()
	if here.from[src] >= perSource || here.all >= perAll {
		return nil
	}
	here.from[src]++
	here.all++
	return func() {
		here.Lock()
		defer here.Unlock()
		here.all--
		if here.from[src]--; here.from[src] <= 0 {
			delete(here.from, src)
		}
	}
}

// Joined is the record of a miner that says whom it works for. why is empty where the pool takes it.
func (p Pool) Joined(login, password, worker, agent, why string) event.Event {
	wallet, w := Split(login)
	d := map[string]any{"wallet": wallet, "accepted": why == ""}
	for k, v := range map[string]string{"pool": p.Address(), "coin": p.Coin.Ticker, "algo": p.Coin.Algo, "worker": cmp.Or(worker, w), "agent": agent, "outcome": why} {
		if v != "" {
			d[k] = v
		}
	}
	return event.Event{Kind: event.Mining, User: login, Password: password, Data: d}
}

// talk is a conversation with one miner.
type talk struct {
	p    Pool
	seed identity.Seed
	sess *svc.Session
	c    net.Conn
	how  Dialect
	id   string // of the session
	done chan struct{}

	silent time.Duration // that it may be

	mu     sync.Mutex // for all that follows, and for what is sent
	nice   bool       // EthereumStratum/1.0.0, in the place of eth_submitLogin
	agent  string
	in     bool    // it has said whom it works for
	hashes float64 // that a share takes
	fixed  bool    // because the miner wants it so
	jobs   []string
	shares []string // the last of them
	since  time.Time
	n      int // shares since then
	good   int
	bad    int
	told   string // the target it was told of
}

type call struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
	Worker string          `json:"worker"`
}

// Serve plays p for a miner on c, of whose words r may hold the first, until it leaves or has been there long enough. TLS
// is the caller's business.
func Serve(ctx context.Context, seed identity.Seed, sess *svc.Session, c net.Conn, r *bufio.Reader, p Pool) {
	sess.Tag("miner")
	leave := enter(sess.Src.Addr())
	if leave == nil {
		return
	}
	defer leave()
	ctx, cancel := context.WithTimeout(ctx, stay)
	defer cancel()
	defer context.AfterFunc(ctx, func() { _ = c.Close() })()
	t := &talk{p: p, seed: seed, sess: sess, c: c, how: p.Coin.Dialect, id: seed.Of(fmt.Sprint("pool/session/", sess.ID, time.Now().UnixNano())).Hex("", 32), hashes: cmp.Or(p.Coin.First, 4.3e9), since: time.Now(), done: make(chan struct{})}
	defer close(t.done)
	t.wait(stranger)
	defer t.end()
	total, odd := 0, 0
	for {
		t.renew()
		l, n, err := line(r)
		if total += n; err != nil && len(l) == 0 || total > maxTotal {
			return
		}
		if len(bytes.TrimSpace(l)) == 0 {
			continue
		}
		if bytes.HasPrefix(l, []byte("GET ")) {
			t.page(string(l))
			return
		}
		var m call
		if n > maxLine {
			if m = proof(l); m.Method == "" {
				return
			}
		} else if jsonsize.Unmarshal(l, &m) != nil {
			sess.Log(event.Event{Kind: event.Payload, Size: int64(n), Data: map[string]any{"raw": l[:min(len(l), 4096)], "reason": "not JSON"}})
			return
		}
		if len(m.ID) == 0 {
			m.ID = json.RawMessage("null")
		}
		t.mu.Lock()
		out, more, known := t.answer(m)
		_, werr := io.WriteString(c, out)
		t.mu.Unlock()
		if odd < 5 && !known {
			odd++
			sess.Log(event.Event{Kind: event.Command, Command: m.Method, Data: map[string]any{"params": string(m.Params)}})
		}
		if werr != nil || err != nil || !more {
			return
		}
	}
}

// line is a message without its end, of which only so much is kept, and how long it was.
func line(r *bufio.Reader) (l []byte, n int, err error) {
	for {
		b, err := r.ReadSlice('\n')
		n += len(b)
		switch {
		case n > maxProof:
			return nil, n, errors.New("too long")
		case len(l)+len(b) <= maxLine:
			l = append(l, b...)
		case len(l) < maxLine/2: // the first of it, and the last, where the number may be
			l = append(l, b[:min(len(b), maxLine/2-len(l))]...)
		default:
			l = append(l[:maxLine/2:maxLine/2], append(l[maxLine/2:], b...)...)
			if len(l) > maxLine {
				l = append(l[:maxLine/2], l[len(l)-maxLine/2:]...)
			}
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return l, n, err
		}
	}
}

var (
	number = regexp.MustCompile(`"id"\s*:\s*(\d{1,18})`)
	which  = regexp.MustCompile(`"job_id"\s*:\s*"([\w-]{1,64})"`)
)

// proof reads a share that is too long to be kept: what is left of it has the ends.
func proof(l []byte) (m call) {
	id, job := number.FindSubmatch(l), which.FindSubmatch(l)
	if id == nil || job == nil || !bytes.Contains(l, []byte(`"plain_proof"`)) {
		return m
	}
	return call{ID: id[1], Method: "mining.submit", Params: json.RawMessage(fmt.Sprintf(`{"job_id":"%s","plain_proof":"%x"}`, job[1], l[len(l)/2:len(l)/2+16]))}
}

// wait says how long the miner may be silent.
func (t *talk) wait(d time.Duration) {
	t.silent = d
	if c, ok := t.c.(interface{ SetIdle(time.Duration) }); ok {
		c.SetIdle(d)
	}
}

// renew begins that time again, where the connection does not do it by itself.
func (t *talk) renew() {
	if _, ok := t.c.(interface{ SetIdle(time.Duration) }); !ok {
		_ = t.c.SetDeadline(time.Now().Add(t.silent))
	}
}

// end writes down what came of it all.
func (t *talk) end() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.good+t.bad > 0 {
		t.sess.Log(event.Event{Kind: event.Shares, Data: map[string]any{"pool": t.p.Address(), "coin": t.p.Coin.Ticker, "accepted": t.good, "rejected": t.bad}})
	}
}

// page is for those who look with a browser, or with curl. The pools for processors have a word for them, as all those have
// that came from the same program; the others take it for a message that is no JSON.
func (t *talk) page(first string) {
	if t.how == Login || t.how == Pearl || t.how == "" {
		const said = "Mining Pool Online"
		_, _ = fmt.Fprintf(t.c, "HTTP/1.%d 200 OK\nContent-Type: text/plain\nContent-Length: %d\n\n%s", strings.Count(first, "HTTP/1.1"), len(said), said)
	}
	t.sess.Log(event.Event{Kind: event.Command, Command: strings.TrimSpace(first)})
}

// reply is the answer to m. what is wrong is JSON as well, or "".
func (t *talk) reply(m call, result, wrong string) string {
	wrong = cmp.Or(wrong, "null")
	switch {
	case t.how == Login:
		if wrong != "null" {
			return `{"id":` + string(m.ID) + `,"jsonrpc":"2.0","error":` + wrong + "}\n"
		}
		return `{"id":` + string(m.ID) + `,"jsonrpc":"2.0","error":null,"result":` + result + "}\n"
	case t.how == Ether && !t.nice:
		if wrong != "null" {
			return `{"id":` + string(m.ID) + `,"jsonrpc":"2.0","result":null,"error":` + wrong + "}\n"
		}
		return `{"id":` + string(m.ID) + `,"jsonrpc":"2.0","result":` + result + "}\n"
	case t.how == Pearl:
		return `{"error":` + wrong + `,"id":` + string(m.ID) + `,"result":` + result + "}\n"
	}
	return `{"id":` + string(m.ID) + `,"result":` + result + `,"error":` + wrong + "}\n"
}

// fault is what is wrong, as the dialect says it. The numbers are those of stratum, for which the others have -1.
func (t *talk) fault(code int, text string) string {
	switch {
	case t.how == Login:
		return fmt.Sprintf(`{"code":-1,"message":%q}`, text)
	case t.how == Pearl:
		return fmt.Sprintf(`{"code":%d,"msg":%q}`, code, text)
	case t.how == Ether && !t.nice:
		return fmt.Sprintf(`{"code":%d,"message":%q}`, code, text)
	}
	return fmt.Sprintf(`[%d,%q,null]`, code, text)
}

// answer is what the pool says to m, and whether it stays. known is false for what no pool is asked.
func (t *talk) answer(m call) (out string, stays, known bool) {
	var list []any
	_ = jsonsize.Unmarshal(m.Params, &list)
	text := func(i int) string {
		if i < len(list) {
			s, _ := list[i].(string)
			return s
		}
		return ""
	}
	switch m.Method {
	case "mining.subscribe":
		t.agent = text(0)
		if t.how == "" {
			t.how = Bitcoin
			if strings.HasPrefix(text(1), "EthereumStratum/") {
				t.how = Ether
			}
		}
		one := t.id[:8]
		switch t.how {
		case Ether:
			t.nice = true
			return t.reply(m, `[["mining.notify","`+t.id+`","EthereumStratum/1.0.0"],"`+t.id[8:12]+`"]`, ""), true, true
		case Kawpow:
			return t.reply(m, `[null,"`+t.id[8:12]+`"]`, ""), true, true
		case Kaspa:
			return t.reply(m, `[true,"EthereumStratum/1.0.0"]`, ""), true, true
		case Ergo:
			return t.reply(m, `[null,"`+one+`",4]`, ""), true, true
		case Pearl:
			return t.reply(m, "null", t.fault(20, "method not supported")), true, true
		}
		return t.reply(m, `[[["mining.set_difficulty","`+one+`"],["mining.notify","`+one+`"]],"`+t.id[8:16]+`",4]`, ""), true, true
	case "mining.authorize":
		var o struct {
			Wallet, Worker, Pass, Password, Agent, Type string
			Encoding                                    any
		}
		if list == nil && jsonsize.Unmarshal(m.Params, &o) == nil && (t.how == "" || t.how == Pearl) {
			t.how, t.agent = Pearl, o.Agent
			if t.p.Coin.Ticker == "" {
				t.p.Coin, _ = CoinOf("prl")
				t.hashes = t.p.Coin.First
			}
			return t.login(m, o.Wallet, cmp.Or(o.Pass, o.Password), o.Worker, encoded(o.Encoding, o.Type))
		}
		if t.how == Pearl {
			return t.reply(m, "null", t.fault(20, "params must be an object")), true, true
		}
		t.how = cmp.Or(t.how, Bitcoin)
		t.nice = t.how == Ether
		return t.login(m, text(0), text(1), "", "")
	case "eth_submitLogin", "eth_login":
		if t.how == "" || t.how == Ether {
			t.how, t.nice = Ether, false
			return t.login(m, text(0), text(1), m.Worker, "")
		}
	case "login":
		if t.how == "" || t.how == Login {
			t.how = Login
			var p struct{ Login, Pass, Agent, RigID string }
			_ = jsonsize.Unmarshal(m.Params, &p)
			if t.p.Coin.Ticker == "" {
				if t.p.Coin = CoinOfWallet(firstOf(Split(p.Login))); t.p.Coin.Dialect != Login {
					t.p.Coin, _ = CoinOf("xmr")
				}
				t.hashes = t.p.Coin.First
			}
			t.agent = p.Agent
			return t.login(m, p.Login, p.Pass, p.RigID, "")
		}
	case "mining.submit", "submit", "eth_submitWork":
		return t.share(m, list), true, true
	case "eth_getWork", "getjob":
		if !t.in {
			return t.reply(m, "null", t.fault(25, "Not subscribed")), true, true
		}
		w := t.work()
		if m.Method == "getjob" {
			return t.reply(m, t.job(w), ""), true, true
		}
		return t.reply(m, t.packet(w), ""), true, true
	case "eth_submitHashrate", "mining.extranonce.subscribe":
		return t.reply(m, "true", ""), true, true
	case "mining.suggest_difficulty":
		if len(list) == 1 && !t.in {
			if d, ok := list[0].(float64); ok {
				t.want(t.how.hashes(d))
			}
		}
		return t.reply(m, "true", ""), true, true
	case "mining.configure":
		if t.how == "" || t.how == Bitcoin {
			t.how = Bitcoin
			if bytes.Contains(m.Params, []byte(`"version-rolling"`)) {
				return t.reply(m, `{"version-rolling":true,"version-rolling.mask":"1fffe000"}`, ""), true, true
			}
			return t.reply(m, "{}", ""), true, true
		}
	case "keepalived":
		if t.how == Login {
			return t.reply(m, `{"status":"KEEPALIVED"}`, ""), true, true
		}
	case "mining.ping":
		if t.how != Pearl {
			return t.reply(m, `"pong"`, ""), true, true
		}
	}
	switch {
	case t.how == Login:
		return t.reply(m, "null", t.fault(-1, "Invalid method")), true, false
	case t.how == Pearl:
		return t.reply(m, "null", t.fault(20, "method not supported")), true, false
	case t.how == Ether && !t.nice:
		return t.reply(m, "null", t.fault(-3, "Method not found")), true, false
	}
	return t.reply(m, "null", t.fault(20, "Unsupported method")), true, false
}

func firstOf(a, _ string) string { return a }

// encoded is what a pool for Pearl adds to its yes: how the proofs may be packed.
func encoded(offered any, kind string) (more string) {
	var l []string
	switch x := offered.(type) {
	case string:
		l = []string{x}
	case []any:
		for _, v := range x {
			s, _ := v.(string)
			l = append(l, s)
		}
	}
	for _, k := range []string{"zstd", "gzip"} {
		if more == "" && slices.Contains(l, k) {
			more = `,"encoding":"` + k + `"`
		}
	}
	if kind == "v2" {
		more += `,"type":"v2"`
	}
	return more
}

var asked = regexp.MustCompile(`(?:^|[,;])d(?:iff)?=(\d{1,15})\b`)

// want sets the difficulty that a miner asks for, if it is one that a pool gives.
func (t *talk) want(hashes float64) {
	first := cmp.Or(t.p.Coin.First, 4.3e9)
	if hashes >= first/1000 && hashes <= first*1e6 {
		t.hashes, t.fixed = hashes, true
	}
}

// login takes a miner in, or says why not. more goes with the yes of a pool for Pearl.
func (t *talk) login(m call, name, password, worker, more string) (string, bool, bool) {
	wallet, _ := Split(name)
	if c := CoinOfWallet(wallet); t.p.Coin.Ticker == "" && c.Ticker != "" {
		if t.p.Coin = c; c.Dialect != Login && !t.nice {
			t.how = c.Dialect
		}
		t.hashes = c.First
	}
	why := ""
	if !t.p.Pays(wallet) {
		why = map[Dialect]string{Login: "Invalid payment address provided", Pearl: "invalid wallet", Ether: "Invalid login"}[t.how]
		if why == "" || t.nice {
			why = "Invalid address"
		}
		if t.how == Pearl && wallet == "" {
			why = "wallet is missing"
		}
	}
	if !t.in || why != "" {
		t.sess.Log(t.p.Joined(name, password, worker, t.agent, why))
	}
	if why != "" {
		code := map[Dialect]int{Pearl: 25, Ether: -1}[t.how]
		if why == "wallet is missing" || code == 0 || t.nice {
			code = 24
		}
		result := "null"
		if t.how == Bitcoin || t.how == Kawpow {
			result = "false"
		}
		return t.reply(m, result, t.fault(code, why)), false, true
	}
	if x := asked.FindStringSubmatch(password); x != nil {
		d, _ := strconv.ParseFloat(x[1], 64)
		t.want(t.how.hashes(d))
	}
	again := t.in
	if t.p.Coin.Ticker == "" && t.how == Bitcoin && !t.fixed { // most of those are for coins that chips are made for
		t.hashes = 1 << 48
	}
	t.round()
	t.in, t.since = true, time.Now()
	t.wait(idle)
	if !again {
		t.sess.Go(t.keep)
	}
	w := t.work()
	switch t.how {
	case Login:
		return t.reply(m, `{"id":"`+t.id+`","job":`+t.job(w)+`,"extensions":["algo","nicehash","connect","keepalive"],"status":"OK"}`, ""), true, true
	case Pearl:
		return t.notify(w) + strings.TrimSuffix(t.reply(m, "true", ""), "}\n") + more + "}\n", true, true
	case Ether:
		if !t.nice { // it asks for the work
			return t.reply(m, "true", ""), true, true
		}
	case Kaspa:
		return t.reply(m, "true", "") + `{"id":null,"method":"set_extranonce","params":["` + t.id[8:12] + `",6]}` + "\n" + t.notify(w), true, true
	}
	return t.reply(m, "true", "") + t.notify(w), true, true
}

// work is the job of now, which is one of those that shares are taken for.
func (t *talk) work() Work {
	w := t.p.Work(t.seed, time.Now())
	if w.Clean && !slices.Contains(t.jobs, w.ID) {
		t.jobs = nil
	}
	if !slices.Contains(t.jobs, w.ID) { // by its number, and as those know it who are given the hash alone
		t.jobs = append(t.jobs[max(0, len(t.jobs)-14):], w.ID, w.Header)
	}
	return w
}

// keep sends the miner new work for as long as it stays.
func (t *talk) keep() {
	for {
		now := time.Now()
		timer := time.NewTimer(max(t.p.Next(t.seed, now).Sub(now), time.Second/2))
		select {
		case <-timer.C:
		case <-t.done:
			timer.Stop()
			return
		}
		t.mu.Lock()
		t.retarget()
		_, err := io.WriteString(t.c, t.notify(t.work()))
		t.mu.Unlock()
		if err != nil {
			return
		}
	}
}

// retarget sets the difficulty for a share every so often.
func (t *talk) retarget() {
	took := time.Since(t.since)
	if t.fixed || !t.in || t.n < 8 && took < 90*time.Second {
		return
	}
	by := min(max(float64(often)*max(float64(t.n), 0.5)/float64(max(took, time.Second)), 0.25), 4)
	if by < 0.7 || by > 1.4 {
		t.hashes = max(t.hashes*by, cmp.Or(t.p.Coin.First, 4.3e9)/1000)
		t.round()
	}
	t.n, t.since = 0, time.Now()
}

// round makes the difficulty a power of two, which most pools have, unless the miner has named one.
func (t *talk) round() {
	if t.how != Pearl && t.how != Login && !t.fixed {
		t.hashes = math.Exp2(math.Round(math.Log2(t.hashes)))
	}
}

// key is what a share says of the job that it is for.
func (t *talk) key(w Work) string {
	switch {
	case t.how == Ether && !t.nice:
		return "0x" + w.Header
	case t.how == Pearl:
		return w.ID + "_" + strconv.FormatInt(int64(Pearl.Difficulty(t.hashes)), 10)
	}
	return w.ID
}

// job is the work as a cryptonote pool sends it.
func (t *talk) job(w Work) string {
	return fmt.Sprintf(`{"blob":"%s","job_id":"%s","target":"%s","height":%d,"seed_hash":"%s","algo":"%s"}`, w.blob(), t.key(w), short(t.hashes), w.Height, w.Seed, cmp.Or(t.p.Coin.Algo, "rx/0"))
}

// packet is the work as eth_getWork gives it.
func (t *talk) packet(w Work) string {
	return `[` + quoted("0x"+w.Header, "0x"+w.Seed, "0x"+Target(t.hashes), fmt.Sprintf("0x%x", w.Height)) + `]`
}

// notify is the message with new work, after one with the difficulty where that is another than before.
func (t *talk) notify(w Work) string {
	say := func(method, params string) string {
		return `{"id":null,"method":"` + method + `","params":` + params + "}\n"
	}
	target, first := Target(t.hashes), ""
	if t.told != target {
		t.told = target
		if t.how == Kawpow {
			first = say("mining.set_target", `["`+target+`"]`)
		} else if t.how != Pearl && t.how != Login && (t.how != Ether || t.nice) {
			first = say("mining.set_difficulty", "["+strconv.FormatFloat(t.how.Difficulty(t.hashes), 'f', -1, 64)+"]")
		}
	}
	at := fmt.Sprintf("%08x", w.At.Unix())
	switch {
	case t.how == Login:
		return `{"jsonrpc":"2.0","method":"job","params":` + t.job(w) + "}\n"
	case t.how == Pearl:
		header := "00004020" + w.Prev + w.Root + little(uint32(w.At.Unix())) + little(w.Bits) //nolint:gosec // a time of this century
		return say("mining.notify", fmt.Sprintf(`{"header":"%s","height":%d,"job_id":"%s","target":"%s"}`, header, w.Height, t.key(w), target))
	case t.how == Ether && !t.nice:
		return `{"id":0,"jsonrpc":"2.0","result":` + t.packet(w) + "}\n"
	case t.how == Ether:
		return first + say("mining.notify", fmt.Sprintf(`[%s,%t]`, quoted(w.ID, w.Seed, w.Header), w.Clean))
	case t.how == Kawpow:
		return first + say("mining.notify", fmt.Sprintf(`[%s,%t,%d,"%08x"]`, quoted(w.ID, w.Header, w.Seed, target), w.Clean, w.Height, w.Bits))
	case t.how == Kaspa:
		b, _ := hex.DecodeString(w.Header)
		var l []string
		for i := 0; i+8 <= len(b); i += 8 {
			n := uint64(0)
			for _, x := range b[i : i+8] {
				n = n<<8 | uint64(x)
			}
			l = append(l, strconv.FormatUint(n, 10))
		}
		return first + say("mining.notify", fmt.Sprintf(`["%s",[%s],%d]`, w.ID, strings.Join(l, ","), w.At.UnixMilli()))
	case t.how == Ergo:
		b := "0"
		if n, ok := new(big.Int).SetString(target, 16); ok {
			b = n.String()
		}
		return first + say("mining.notify", fmt.Sprintf(`["%s",%d,"%s","","","00000003","%s","",%t]`, w.ID, w.Height, w.Header, b, w.Clean))
	}
	height := little(uint32(w.Height))[:6] //nolint:gosec // three bytes, for another hundred years
	// A script of 32 bytes: the height, the time, the extranonce, and what the pool writes of itself.
	one := "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff2003" + height + "04" + at + "08"
	two := "0a" + w.Payee[:20] + "ffffffff01" + "205fa01200000000" + "1976a914" + w.Payee + "88ac00000000"
	return first + say("mining.notify", fmt.Sprintf(`[%s,["%s","%s"],"20000000","%08x","%s",%t]`, quoted(w.ID, turned(w.Prev), one, two), w.Root, w.Header, w.Bits, at, w.Clean))
}

func little(n uint32) string {
	return fmt.Sprintf("%02x%02x%02x%02x", byte(n), byte(n>>8), byte(n>>16), byte(n>>24)) //nolint:gosec // its bytes
}

// Late reports whether a share comes too late, as one in some sixty does: the next block was there while it was on its
// way. name is whatever tells it from others.
func Late(seed identity.Seed, name string) bool { return seed.Int("pool/late/"+name, 60) == 0 }

func hexed(s string, n int) bool {
	s = strings.TrimPrefix(s, "0x")
	return len(s) == n && strings.Trim(strings.ToLower(s), "0123456789abcdef") == ""
}

// share says whether a share counts. That it is one nobody here works out: a pretend miner has none to show.
func (t *talk) share(m call, list []any) string {
	no := func(code int, text string) string {
		if t.in {
			t.bad++
		}
		result := "null"
		if t.nice || t.how == Bitcoin || t.how == Ergo {
			result = "false"
		}
		return t.reply(m, result, t.fault(code, text))
	}
	if !t.in {
		return no(cmp.Or(map[Dialect]int{Pearl: 27, Ether: 25}[t.how], 24), cmp.Or(map[Dialect]string{Login: "Unauthenticated", Pearl: "unauthorized", Ether: "Not subscribed"}[t.how], "Unauthorized worker"))
	}
	text := func(i int) string {
		if i < len(list) {
			s, _ := list[i].(string)
			return s
		}
		return ""
	}
	job, nonce, ok := text(1), "", false
	switch {
	case t.how == Login:
		var p struct {
			JobID  string `json:"job_id"`
			Nonce  string `json:"nonce"`
			Result string `json:"result"`
		}
		_ = jsonsize.Unmarshal(m.Params, &p)
		job, nonce = p.JobID, p.Nonce
		ok = hexed(nonce, 8) && hexed(p.Result, 64)
	case t.how == Pearl:
		var p struct {
			JobID string `json:"job_id"`
			Proof string `json:"plain_proof"`
		}
		_ = jsonsize.Unmarshal(m.Params, &p)
		job, nonce = p.JobID, p.Proof[:min(len(p.Proof), 64)]
		ok = len(p.Proof) >= 32
	case t.how == Ether && !t.nice:
		job, nonce = strings.ToLower(text(1)), text(0)
		ok = hexed(nonce, 16) && hexed(job, 64)
	case t.how == Ether:
		nonce = text(2)
		ok = hexed(nonce, 12)
	case t.how == Kawpow:
		nonce = text(2)
		ok = hexed(nonce, 16) && hexed(text(4), 64)
	case t.how == Kaspa:
		nonce = text(2)
		ok = nonce != "" && len(strings.TrimPrefix(nonce, "0x")) <= 16
	default:
		nonce = text(2) + text(3) + text(4)
		ok = hexed(text(2), 8) && hexed(text(3), 8) && hexed(text(4), 8) || t.how == Ergo && text(4) != ""
	}
	if !ok {
		return no(cmp.Or(map[Dialect]int{Pearl: 26, Ether: -1}[t.how], 20), cmp.Or(map[Dialect]string{Login: "Malformed nonce", Pearl: "invalid proof", Ether: "Malformed PoW result"}[t.how], "Invalid share"))
	}
	name := strings.ToLower(nonce) + job
	stale := cmp.Or(map[Dialect]string{Login: "Block expired", Pearl: "stale job"}[t.how], "Job not found")
	switch id, _, _ := strings.Cut(job, "_"); {
	case slices.Contains(t.shares, name[:min(len(name), 200)]):
		return no(22, cmp.Or(map[Dialect]string{Pearl: "duplicate share"}[t.how], "Duplicate share"))
	case !slices.ContainsFunc(t.jobs, func(j string) bool { return j == id || "0x"+j == job }):
		return no(21, stale)
	case Late(t.seed, t.id+name):
		return no(21, stale)
	}
	t.shares = append(t.shares[max(0, len(t.shares)-49):], name[:min(len(name), 200)])
	t.good++
	t.n++
	out := t.reply(m, "true", "")
	if t.how == Login {
		out = t.reply(m, `{"status":"OK"}`, "")
	}
	if t.n >= 8 && time.Since(t.since) < 8*often/2 { // it is far too quick for what it was given
		if t.retarget(); t.told != Target(t.hashes) || t.how == Login {
			out += t.notify(t.work())
		}
	}
	return out
}
