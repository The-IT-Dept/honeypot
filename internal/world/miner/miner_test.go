package miner

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
)

var began = time.Date(2027, 3, 4, 5, 6, 7, 0, time.UTC)

// at is a machine for a miner in /opt/m, with files and a pool in reach.
func at(files map[string]string, w Way) Host {
	m := identity.New(identity.Seed("0123456789abcdef"), "", netip.MustParseAddr("203.0.113.9"), began.Add(-90*24*time.Hour))
	h := Host{Machine: m, Dir: "/opt/m", Root: true, Now: began, Env: func(string) string { return "" }, Reach: func(string, int) Way { return w },
		Read: func(p string) ([]byte, bool) { s, ok := files[p]; return []byte(s), ok }}
	for i := range m.GPUs {
		h.Cards, h.Free = append(h.Cards, i), append(h.Free, 30_000)
	}
	return h
}

var open = Way{Addr: netip.MustParseAddr("192.0.2.80"), Trip: 40 * time.Millisecond}

// start runs a command line, whose first word is the program.
func start(t *testing.T, h Host, line string) *Run {
	t.Helper()
	args := strings.Fields(line)
	h.Exe = "/opt/m/" + args[0]
	r := Look(h, h.Exe, nil, args)
	if r == nil {
		t.Fatalf("%s: nobody knows it", line)
	}
	return r
}

func TestWhich(t *testing.T) {
	for _, x := range []struct {
		file, data, args, want string
		sure                   bool
	}{
		{"/tmp/xmrig", "", "", XMRig, true}, {"/tmp/xmrig-notls", "", "", XMRig, true}, {"/x/SRBMiner-MULTI", "", "", SRBMiner, true}, {"/x/lolMiner", "", "", LolMiner, true},
		{"/x/t-rex", "", "", TRex, true}, {"/x/rigel", "", "", Rigel, true}, {"/x/minerd", "", "", CPUMiner, true}, {"/x/bzminer", "", "", BzMiner, true},
		{"/tmp/.x/kworker", "\x7fELF..XMRig/6.21.0..", "", XMRig, false}, {"/tmp/.x/kworker", "", "kworker -o a:1 --donate-level 1", XMRig, false},
		{"/tmp/a", "", "a --algorithm q --pool a:1 --wallet w", SRBMiner, false},
		{"/bin/ls", "GNU coreutils", "ls -a -o", "", false}, {"/tmp/scan", "", "scan -u root -p pass", "", false},
	} {
		if got, sure := Which(x.file, []byte(x.data), strings.Fields(x.args)); got != x.want || sure != x.sure {
			t.Errorf("%s %s: %q %v", x.file, x.args, got, sure)
		}
	}
}

func TestSettings(t *testing.T) {
	files := map[string]string{
		"/opt/m/config.json": `{"cpu": {"max-threads-hint": 50}, "http": {"enabled": true, "host": "127.0.0.1", "port": 9111, "access-token": "sesame"}, // a comment
			"pools": [{"url": "one.example:443", "user": "W1.rig", "pass": "p1", "algo": "rx/0", "tls": true}, {"url": "two.example:3333", "user": "W2"},],}`,
		"/opt/m/t.json": `{"pools": [{"user": "W3", "url": "stratum+tcp://one.example:4444", "pass": "p3", "worker": "w3"}], "algo": "kawpow", "log-path": "t.log", "api-bind-http": "127.0.0.1:4067"}`,
	}
	const none = "|"
	for line, want := range map[string]string{
		"xmrig -o stratum+tcp://one.example:3333 -u W.r1 -p x -k --coin monero": "one.example:3333|W|r1|x||",
		"xmrig --url=one.example:3333 -O W:pw --rig-id=r2 -a rx/0 --tls":        "one.example:3333|W|r2|pw|rx/0|tls",
		"xmrig -o one.example:3333 -u W -x 127.0.0.1:9050":                      "one.example:3333|W||||proxy 127.0.0.1:9050",
		"xmrig":                       "one.example:443|W1|rig|p1|rx/0|tls",
		"xmrig -c /opt/m/config.json": "one.example:443|W1|rig|p1|rx/0|tls",
		"SRBMiner-MULTI --algorithm pearlhash --pool one.example:9000 --wallet W.r --password p --disable-cpu": "one.example:9000|W|r|p|pearlhash|",
		"lolMiner --algo ETCHASH --pool stratum+ssl://one.example:5555 --user W.r":                             "one.example:5555|W|r||ETCHASH|tls",
		"t-rex -a kawpow -o stratum+tcp://one.example:3333 -u W -p p -w r":                                     "one.example:3333|W|r|p|kawpow|",
		"t-rex -c t.json": "one.example:4444|W3|w3|p3|kawpow|",
		"rigel -a kawpow -o stratum+tcp://one.example:3333 -u W -w r --log-file l.log": "one.example:3333|W|r||kawpow|",
		"gminer --algo kawpow --server one.example --port 3333 --user W.r":             "one.example:3333|W|r||kawpow|",
		"nbminer -a kawpow -o stratum+tcp://one.example:3333 -u W.r":                   "one.example:3333|W|r||kawpow|",
		"minerd -a sha256d -o stratum+tcp://one.example:3333 -u W -p p":                "one.example:3333|W||p|sha256d|",
	} {
		r := start(t, at(files, open), line)
		if len(r.Pools) == 0 {
			t.Errorf("%s: no pool", line)
			continue
		}
		p := r.Pools[0]
		algo := p.Algo
		if algo == "" {
			algo = r.Algo
		}
		more := ""
		if p.TLS {
			more = "tls"
		}
		if p.Proxy != "" {
			more = "proxy " + p.Proxy
		}
		if got := strings.Join([]string{p.Addr(), p.Wallet, p.Worker, p.Pass, algo, more}, none); got != want {
			t.Errorf("%s:\n got %s\nwant %s", line, got, want)
		}
	}

	r := start(t, at(files, open), "xmrig")
	if r.Config != "/opt/m/config.json" || r.API.Port() != 9111 || r.Token != "sesame" || r.Procs != r.host.Machine.CPUs/2 || len(r.Pools) != 2 {
		t.Errorf("%+v", r.Order)
	}
	if e := r.Event("ab", "xmrig"); e.Host != "one.example" || e.Data["wallet"] != "W1" || e.Data["worker"] != "rig" || e.Data["password"] != "p1" || e.Data["config"] != r.Config || fmt.Sprint(e.Data["more_pools"]) != "[two.example:3333 W2]" || e.Data["outcome"] != "seems to mine" {
		t.Errorf("the event: %+v", e)
	}
	// A renamed copy that says nothing of itself has its configuration, and other programs have none.
	if r := Look(at(files, open), "/opt/m/kworker", nil, []string{"./kworker"}); r == nil || r.Program != XMRig || r.Pools[0].Wallet != "W1" {
		t.Errorf("a renamed copy: %+v", r)
	}
	if r := Look(at(nil, open), "/opt/m/kworker", nil, []string{"./kworker"}); r != nil {
		t.Errorf("it is a miner: %+v", r.Order)
	}
}

// acted are the ones whose output is made here.
var acted = []string{
	"xmrig -o one.example:3333 -u W.r -p x --http-port 9111", "SRBMiner-MULTI --algorithm pearlhash --pool one.example:9000 --wallet W.r --disable-cpu --api-enable",
	"lolMiner --algo ETCHASH --pool one.example:5555 --user W.r --apiport 9111", "t-rex -a kawpow -o stratum+tcp://one.example:3333 -u W -p x -w r", "rigel -a kawpow -o stratum+tcp://one.example:3333 -u W -w r",
}

// However often and whenever somebody looks, it is the same text.
func TestTextIsTheSameWhoeverReads(t *testing.T) {
	for _, line := range acted {
		r := start(t, at(nil, open), line)
		all := r.Text(-1, 40*time.Minute)
		var b strings.Builder
		turns := 0
		for at := time.Duration(-1); at < 40*time.Minute; turns++ {
			next := min(r.Next(at), 40*time.Minute)
			if next <= at {
				t.Fatalf("%s: at %v comes something at %v", line, at, next)
			}
			if s := r.Text(at, next-1); s != "" {
				t.Fatalf("%s: before %v there was %q", line, next, s)
			}
			b.WriteString(r.Text(next-1, next))
			at = next
		}
		if b.String() != all {
			t.Errorf("%s: another text a piece at a time", line)
		}
		if again := start(t, at(nil, open), line).Text(-1, 40*time.Minute); again != all {
			t.Errorf("%s: another text the second time", line)
		}
		if !strings.Contains(all, "one.example") || strings.Contains(all, "\x1b[") && !r.host.Colour && string(r.Kept(time.Minute, 0)) != plain(r.Text(-1, time.Minute)) {
			t.Errorf("%s: %s", line, all)
		}
		if short, long := string(r.Kept(20*time.Minute, 0)), string(r.Kept(40*time.Minute, 0)); !strings.HasPrefix(long, short) || len(short) < 500 || len(long) <= len(short) {
			t.Errorf("%s: %d bytes after 20 minutes, %d after 40", line, len(short), len(long))
		}
		if turns > 1500 {
			t.Errorf("%s: it wakes %d times in 40 minutes", line, turns)
		}
	}
}

func TestALongLogHasItsLimit(t *testing.T) {
	for _, line := range acted {
		r := start(t, at(nil, open), line)
		begun := time.Now()
		b := r.Kept(200*24*time.Hour, 0)
		if len(b) > 2*MaxText || len(b) < 50<<10 {
			t.Errorf("%s: %d bytes", line, len(b))
		}
		if d := time.Since(begun); d > 2*time.Second {
			t.Errorf("%s: it took %v", line, d)
		}
		if head := string(r.Kept(time.Minute, 0))[:200]; !strings.HasPrefix(string(b), head) {
			t.Errorf("%s: the beginning is gone", line)
		}
	}
}

// One that is told to report every second fills no memory with that.
func TestATalkativeMinerHasTheSameLimit(t *testing.T) {
	for _, line := range []string{acted[0] + " --print-time 1", acted[2] + " --longstats 1", acted[4] + " --stats-interval 1"} {
		r := start(t, at(nil, open), line)
		for _, d := range []time.Duration{10 * time.Minute, 119 * time.Minute, 48 * time.Hour} {
			if b := r.Kept(d, 0); len(b) > 2*MaxText || len(b) < 50<<10 {
				t.Errorf("%s: %d bytes after %v", line, len(b), d)
			}
		}
	}
}

// XMRig says which signal ends it, and that it was a key if one was pressed.
func TestTheLastWordsOfXMRig(t *testing.T) {
	h := at(nil, open)
	r := start(t, h, acted[0])
	for sig, want := range map[int]string{1: "SIGHUP received, exiting", 2: "SIGINT received, exiting", 15: "SIGTERM received, exiting"} {
		if s := string(r.Kept(time.Minute, sig)); !strings.Contains(s, " signal   "+want) || !strings.Contains(s, " cpu      stopped (") {
			t.Errorf("%d: %s", sig, s[max(0, len(s)-300):])
		}
	}
	if s := string(r.Kept(time.Minute, 9)); strings.Contains(s, "exiting") {
		t.Errorf("it says something of its death: %s", s)
	}
	h.Colour = true
	if s := start(t, h, acted[0]).Last(time.Minute, 2); !strings.Contains(s, "Ctrl+C received, exiting") {
		t.Errorf("%q", s)
	}
}

// SRBMiner-MULTI has algorithms for processors, and can be told of several at a time.
func TestSRBMinerOnProcessors(t *testing.T) {
	r := start(t, at(nil, open), "SRBMiner-MULTI --disable-gpu --algorithm randomx --pool one.example:9000 --wallet W")
	if s := string(r.Kept(time.Hour, 0)); len(r.Cards) != 0 || r.Procs != r.host.Machine.CPUs || !r.Works() || strings.Contains(s, "GPU0") || !strings.Contains(s, "Cpu mining: enabled") || !strings.Contains(s, "Connected to one.example:9000") {
		t.Errorf("%d processors and %v:\n%s", r.Procs, r.Cards, s)
	}
	if code, _, body := r.Answer(http.MethodGet, "/", "", time.Hour); code != http.StatusOK || !json.Valid([]byte(body)) {
		t.Errorf("%d %s", code, body)
	}
	if r := start(t, at(nil, open), "SRBMiner-MULTI --disable-gpu --algorithm pearlhash --pool one.example:9000 --wallet W"); len(r.Cards) != 0 || r.Works() {
		t.Errorf("without GPUs it computes on %v", r.Cards)
	}
	r = start(t, at(nil, open), "SRBMiner-MULTI --algorithm pearlhash;randomx --pool one.example:9000;two.example:3333 --wallet W1.a;W2.b")
	if len(r.Pools) != 2 || r.Pools[0].Addr() != "one.example:9000" || r.Pools[0].Algo != "pearlhash" || r.Pools[1].Addr() != "two.example:3333" || r.Pools[1].Wallet != "W2" {
		t.Errorf("%+v", r.Pools)
	}
}

// The numbers of the GPUs are those that CUDA gives to the ones that the program is shown.
func TestTheNumbersOfTheGPUs(t *testing.T) {
	h := at(nil, open)
	h.Cards = []int{4, 5}
	r := start(t, h, "t-rex -a kawpow --devices 1 -o stratum+tcp://one.example:3333 -u W")
	if s := string(r.Kept(time.Minute, 0)); len(r.Cards) != 1 || r.Cards[0].GPU != 5 || !strings.Contains(s, "+ GPU #1: ") || strings.Contains(s, "GPU #5") {
		t.Errorf("%+v\n%s", r.Cards, s)
	}
}

// A GPU is as warm at the start as nvidia-smi had it, and is not colder under more load.
func TestTheHeatBeginsWhereItWas(t *testing.T) {
	h := at(nil, open)
	for range h.Machine.GPUs {
		h.Warm = append(h.Warm, [2]int{51, 77})
	}
	r := start(t, h, acted[1])
	if core, mem := r.warm(0, r.Busy); core != 51 || mem != 77 {
		t.Errorf("at the start %d and %d", core, mem)
	}
	if core, mem := r.warm(0, time.Hour); core != 63 || mem != 77 {
		t.Errorf("after an hour %d and %d", core, mem)
	}
}

func TestWithoutAPool(t *testing.T) {
	for _, line := range acted {
		for _, w := range []Trouble{NoName, Refused, TimedOut} {
			r := start(t, at(nil, Way{Addr: open.Addr, Trouble: w}), line)
			s := strings.ToLower(string(r.Kept(20*time.Minute, 0)))
			if r.Works() || r.Pool().IsValid() || strings.Contains(s, "accepted") || strings.Contains(s, "new job") {
				t.Errorf("%s with %v works:\n%s", line, w, s)
			}
		}
	}
	for line, want := range map[string]string{"xmrig": "no valid configuration found", "xmrig --bogus": "unrecognized option '--bogus'"} {
		if r := start(t, at(nil, open), line); !r.Ended() || r.Code == 0 || !strings.Contains(r.Says, want) {
			t.Errorf("%s: %d %s", line, r.Code, r.Says)
		}
	}
	if r := start(t, at(nil, open), "xmrig -o one.example:3333 -u W --dry-run"); !r.Ended() || r.Code != 0 || r.Works() || !strings.Contains(r.Says, "POOL #1      one.example:3333") || !strings.HasSuffix(r.Says, " config   OK\n") {
		t.Errorf("a look at the settings: %d %s", r.Code, r.Says)
	}
	for _, x := range [][2]string{{"/opt/xmrig-6.22.2/xmrig", "XMRig 6.22.2\n built on Nov  3 2024 "}, {"/opt/xmrig-6.27.0/xmrig", "XMRig 6.27.0\n built on Nov 23 2026 "}} {
		if r := Look(at(nil, open), x[0], nil, []string{"./xmrig", "-V"}); !strings.HasPrefix(r.Says, x[1]) {
			t.Errorf("%s: %s", x[0], r.Says)
		}
	}
	if r := start(t, at(nil, open), "xmrig --version"); !strings.HasPrefix(r.Says, "XMRig 6.") || !r.Asked() {
		t.Errorf("the version: %s", r.Says)
	}
}

func TestTheAPISaysWhatTheTextSays(t *testing.T) {
	h := at(map[string]string{"/opt/m/config.json": `{"http": {"enabled": true, "port": 9111, "access-token": "sesame"}, "pools": [{"url": "one.example:3333", "user": "W"}]}`}, open)
	r := start(t, h, "xmrig")
	if code, _, _ := r.Answer(http.MethodGet, "/2/summary", "", time.Hour); code != http.StatusUnauthorized {
		t.Errorf("without the token: %d", code)
	}
	if code, _, _ := r.Answer(http.MethodGet, "/2/summary", "Bearer other", time.Hour); code != http.StatusForbidden {
		t.Errorf("with another: %d", code)
	}
	code, _, body := r.Answer(http.MethodGet, "/2/summary", "Bearer sesame", time.Hour)
	var v struct {
		Uptime  int
		Results struct {
			Good int `json:"shares_good"`
		}
		Hashrate struct{ Total []float64 }
	}
	if err := json.Unmarshal([]byte(body), &v); err != nil || code != http.StatusOK {
		t.Fatalf("%d %v\n%s", code, err, body)
	}
	if n := strings.Count(plain(r.Text(-1, time.Hour)), " accepted ("); n == 0 || v.Results.Good != n || v.Uptime != 3600 || len(v.Hashrate.Total) != 3 || v.Hashrate.Total[0] < 100*float64(r.Procs) {
		t.Errorf("%d shares in the text and %+v", n, v)
	}
	for _, line := range acted[1:4] {
		r := start(t, at(nil, open), line)
		if code, _, body := r.Answer(http.MethodGet, "/summary", "", time.Hour); code != http.StatusOK || !json.Valid([]byte(body)) {
			t.Errorf("%s: %d %s", line, code, body)
		}
	}
}
