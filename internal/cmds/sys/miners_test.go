package sys

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit/raced"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/miner"
)

// starts are the miners that a visitor has started, as the log has them.
func (b *seat) starts() (l []event.Event) {
	for _, e := range b.mem.Events() {
		if e.Kind == miner.Started {
			l = append(l, e)
		}
	}
	return l
}

// Wherever the output of a miner goes, it is there, and the log has all that the miner was told.
func TestAMinerThatTheyBroughtSeemsToRun(t *testing.T) {
	b := newSeat(t)
	b.run(dropped("/tmp/xmrig"))
	b.has("cd /tmp; timeout 2 ./xmrig -o one.example.com:3333 -u Wa.r1 -p x", " * ABOUT        XMRig/6.", "* POOL #1      one.example.com:3333 algo auto", "use pool one.example.com:3333 ", "new job from one.example.com:3333 diff ")
	if s := b.run("ps -C xmrig -o pid="); s != "" {
		t.Errorf("it goes on after its time was up: %s", s)
	}
	for _, x := range []struct{ line, log string }{
		{"nohup ./xmrig -o one.example.com:3333 -u Wb > a.log 2>&1 &", "a.log"},
		{"./xmrig -o one.example.com:3333 -u Wc --log-file=/tmp/b.log -B", "b.log"},
		{"setsid ./xmrig -o one.example.com:3333 -u Wd >> c.log 2>&1 < /dev/null &", "c.log"},
		{"screen -dmS m ./xmrig -o one.example.com:3333 -u We -l d.log", "d.log"},
	} {
		b.run("cd /tmp; " + x.line)
		b.has("sleep 0.5; cat /tmp/"+x.log, " * ABOUT        XMRig/6.", "new job from one.example.com:3333")
	}
	if n := strings.Count(b.run("ps -C xmrig -o pid="), "\n"); n != 4 {
		t.Errorf("%d of them run", n)
	}
	var who []string
	for _, e := range b.starts() {
		who = append(who, fmt.Sprint(e.Data["wallet"], e.Data["worker"]))
		if e.Host != "one.example.com" || e.Data["pool"] != "one.example.com:3333" || e.Data["program"] != "XMRig" || len(e.SHA256) != 64 || e.File != "/tmp/xmrig" || e.Data["outcome"] != "seems to mine" {
			t.Errorf("the event: %+v", e)
		}
	}
	if s := strings.Join(who, " "); s != "War1 Wb<nil> Wc<nil> Wd<nil> We<nil>" {
		t.Errorf("the log has %s", s)
	}
	for _, e := range b.mem.Events() {
		if e.Kind == event.FileUpload && strings.HasSuffix(e.File, ".log") {
			t.Errorf("what the honeypot wrote itself is a file of theirs: %s", e.File)
		}
	}
	for _, line := range []string{"./xmrig --version", "./xmrig --help"} {
		b.run("cd /tmp; " + line)
	}
	if n := len(b.starts()); n != 5 {
		t.Errorf("%d events, and nobody mined with --version", n)
	}
}

// Its configuration says more than its command line, and its API what its log does.
func TestAMinersConfigurationAndAPI(t *testing.T) {
	b := newSeat(t)
	b.run(dropped("/tmp/kworker") + `echo '{"cpu": {"max-threads-hint": 25}, "http": {"enabled": true, "host": "127.0.0.1", "port": 19111, "access-token": "sesame"}, "pools": [{"url": "one.example.com:443", "user": "Wa", "pass": "rigpass", "tls": true}]}' > /tmp/config.json`)
	b.run("cd /tmp; ./kworker >/dev/null 2>&1 &")
	b.run("sleep 0.5")
	l := b.starts()
	if len(l) != 1 || l[0].Data["wallet"] != "Wa" || l[0].Data["password"] != "rigpass" || l[0].Data["tls"] != true || l[0].Data["config"] != "/tmp/config.json" || l[0].Data["api"] != "127.0.0.1:19111" {
		t.Fatalf("%+v", l)
	}
	b.wants("curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:19111/2/summary", "401")
	var v struct {
		Kind       string
		Connection struct{ Pool string }
	}
	s := b.run("curl -s -H 'Authorization: Bearer sesame' http://127.0.0.1:19111/2/summary")
	if err := json.Unmarshal([]byte(s), &v); err != nil || v.Kind != "miner" || v.Connection.Pool != "one.example.com:443" {
		t.Errorf("%v %s", err, s)
	}
	b.has("ss -tlnp", "127.0.0.1:19111", `"kworker"`)
	if s := b.run("ss -tln | grep 19111"); len(strings.Fields(s)) < 3 || strings.Fields(s)[2] != "511" {
		t.Errorf("libuv's queue of callers: %s", s)
	}
	b.has("ss -tnp", ":443", `"kworker"`)
	if n := b.lone("ps -C kworker -o nlwp= | tail -1"); n < float64(b.d.Machine.CPUs/4) || n > float64(b.d.Machine.CPUs/4+20) {
		t.Errorf("%v threads for a quarter of %d processors", n, b.d.Machine.CPUs)
	}
	// Another visitor's machine has none of it.
	if s := b.as("ssh", "192.0.2.33", "curl -s -m 1 http://127.0.0.1:19111/2/summary; ps aux | grep 'kworker$'; ls /tmp"); strings.Contains(s, "miner") || strings.Contains(s, "./kworker") || strings.Contains(s, "config.json") {
		t.Errorf("another sees it: %s", s)
	}
	b.run("pkill -x kworker; sleep 0.3")
	if s := b.run("ss -tlnp"); strings.Contains(s, ":19111") {
		t.Errorf("it listens after its end: %s", s)
	}
}

// One for GPUs is on them once it computes, with the memory that its own log leaves, and gone when it is killed.
func TestAMinerOnTheGPUs(t *testing.T) {
	b := newSeat(t)
	const users = "nvidia-smi --query-compute-apps=name,used_memory --format=csv,noheader | grep SRB"
	b.run(dropped("/tmp/SRBMiner-MULTI"))
	b.run("cd /tmp; ./SRBMiner-MULTI --algorithm pearlhash --pool one.example.com:9000 --wallet Wa.r1 --disable-cpu --gpu-id 1,2 > g.log 2>&1 &")
	b.run("sleep 0.5")
	if s := b.run(users); strings.Count(s, "\n") != 2 || !strings.HasPrefix(s, "./SRBMiner-MULTI, ") {
		t.Errorf("on the GPUs: %s", s)
	}
	b.has("cat /tmp/g.log", "Miner version: ", "Algorithm/s: pearlhash [", b.d.Machine.Versions.Driver)
	b.run("pkill SRBMiner; sleep 0.2")
	if s := b.run(users + "; ps -C SRBMiner-MULTI -o pid="); s != "" {
		t.Errorf("after its end: %s", s)
	}
	size := b.lone("stat -c %s /tmp/g.log")
	if b.run("sleep 1.5"); b.lone("stat -c %s /tmp/g.log") != size {
		t.Error("its log goes on after its end")
	}
}

// A signal ends a miner as it would the real one, whose last words are in its log.
func TestAMinerIsTold(t *testing.T) {
	b := newSeat(t)
	b.run(dropped("/tmp/xmrig"))
	for sig, last := range map[string]string{"-TERM": "cpu      stopped (", "-9": ""} {
		b.run("cd /tmp; rm -f k.log; ./xmrig -o one.example.com:3333 -u Wa > k.log 2>&1 &")
		b.run("sleep 6; kill " + sig + " $(pidof xmrig); sleep 0.2")
		s := b.run("cat /tmp/k.log")
		if got := strings.Contains(s, " stopped ("); got != (last != "") || !strings.Contains(s, last) {
			t.Errorf("kill %s: %s", sig, s)
		}
		if s := b.run("pidof xmrig"); s != "" {
			t.Errorf("kill %s: it goes on as %s", sig, s)
		}
	}
}

// What an intruder does to keep others' miners from their pools works on his own.
func TestAPoolBehindAFirewall(t *testing.T) {
	b := newSeat(t)
	b.run(dropped("/tmp/xmrig"))
	for _, x := range []struct{ rule, undo, outcome, says string }{
		{"iptables -A OUTPUT -p tcp --dport 3333 -j DROP", "iptables -F OUTPUT", "blocked", ""},
		{"iptables -A OUTPUT -p tcp -m multiport --dports 80,3300:3400 -j REJECT", "iptables -F OUTPUT", "refused", "connection refused"},
		{"iptables -A OUTPUT -p tcp --dport 3334 -j DROP", "iptables -F OUTPUT", "seems to mine", "new job"},
		{"iptables -A OUTPUT -o lo -j ACCEPT; iptables -A OUTPUT -d 198.18.0.0/15 -j DROP", "iptables -F OUTPUT", "seems to mine", "new job"},
		{"echo 127.0.0.1 one.example.com >> /etc/hosts", "sed -i /one.example/d /etc/hosts", "refused", "connection refused"},
	} {
		b.run(x.rule)
		had := len(b.starts())
		s := b.run("cd /tmp; timeout 1 ./xmrig -o one.example.com:3333 -u Wa")
		l := b.starts()
		if len(l) != had+1 || l[had].Data["outcome"] != x.outcome || !strings.Contains(s, x.says) || x.says != "new job" && strings.Contains(s, "new job") {
			t.Errorf("%s: %+v\n%s", x.rule, l[had:], s)
		}
		b.run(x.undo)
	}
}

// Chains that send to each other say nothing for ever, and that is known at once.
func TestChainsInACircle(t *testing.T) {
	b := newSeat(t)
	b.run(dropped("/tmp/xmrig") + "iptables -N A; iptables -N B; for i in 1 2 3 4 5 6 7 8 9 10 11 12; do iptables -A A -j B; iptables -A B -j A; done; iptables -A OUTPUT -j A; iptables -A OUTPUT -p tcp --dport 3334 -j DROP")
	at := time.Now()
	b.has("cd /tmp; timeout 1 ./xmrig -o one.example.com:3333 -u Wa", "new job")
	if d := time.Since(at); d > raced.Limit(4*time.Second) {
		t.Errorf("it took %v", d)
	}
	b.run("cd /tmp; timeout 1 ./xmrig -o one.example.com:3334 -u Wa")
	if l := b.starts(); len(l) != 2 || l[1].Data["outcome"] != "blocked" {
		t.Errorf("%+v", l)
	}
}

// One that computes on processors is on no GPU, whatever its name is.
func TestAMinerOfBothKindsOnProcessors(t *testing.T) {
	b := newSeat(t)
	b.run(dropped("/tmp/SRBMiner-MULTI") + "cd /tmp; ./SRBMiner-MULTI --disable-gpu --algorithm randomx --pool one.example.com:9000 --wallet Wa > c.log 2>&1 &")
	b.run("sleep 0.5")
	if s := b.run("nvidia-smi"); strings.Contains(s, "SRBMiner") {
		t.Errorf("it is on the GPUs:\n%s", s)
	}
	if n := b.lone("ps -C SRBMiner-MULTI -o pcpu= | tail -1"); n < 90*float64(b.d.Machine.CPUs) {
		t.Errorf("%v per cent of %d processors", n, b.d.Machine.CPUs)
	}
}

// Whoever starts it again adds to the same log, which goes on with the new one.
func TestALogOfTwoMiners(t *testing.T) {
	b := newSeat(t)
	b.run(dropped("/tmp/xmrig"))
	for _, w := range []string{"Wa", "Wb"} {
		b.run("cd /tmp; pkill xmrig; ./xmrig -o one.example.com:3333 -u " + w + " >> a.log 2>&1 &")
		b.run("sleep 0.7")
	}
	if s := b.run("cat /tmp/a.log"); strings.Count(s, " * ABOUT ") != 2 || strings.Count(s, "new job from") != 2 || strings.Count(s, "SIGTERM received, exiting") != 1 {
		t.Errorf("%s", s)
	}
}

// A container of an image that is named after a miner, and a unit that starts one, log the same.
func TestAMinerInAContainerAndAUnit(t *testing.T) {
	b := newSeat(t)
	b.run("docker run -d --name m -e POOL_URL=one.example.com:3333 -e WALLET=Wabcdefgh someone/xmrig:6.21.3")
	b.has("sleep 0.5; docker logs m", " * ABOUT        XMRig/6.21.3 ", "new job from one.example.com:3333")
	b.has("docker run --rm someone/xmrig:6.21.3 --version", "XMRig 6.21.3")
	l := b.starts()
	if len(l) != 1 || l[0].Data["image"] != "someone/xmrig:6.21.3" || l[0].Data["wallet"] != "Wabcdefgh" || l[0].Data["version"] != "6.21.3" {
		t.Errorf("the events: %+v", l)
	}
	b.run("docker rm -f m")
	b.run("docker run -d --name q someone/xmrig")
	b.has("sleep 0.5; docker logs q", "POOL #1 ")
	if l = b.starts(); len(l) != 2 || l[1].Data["pool"] != nil || l[1].Host != "" {
		t.Errorf("a pool that nobody named is in the log: %+v", l)
	}
	b.run("docker rm -f q")
	b.run(`docker run -d --name g --gpus '"device=1"' someone/srbminer --algorithm pearlhash --pool one.example.com:9000 --wallet Wa`)
	b.has("sleep 0.5; docker logs g", fmt.Sprintf("[BUS: %02x]", world.Bus(b.d.Machine.GPUs[1].BusID)))
	b.run("docker rm -f g")

	b.run(dropped("/opt/xm") + "printf '[Service]\\nExecStart=/opt/xm -o one.example.com:3333 -u Wa --donate-level 1\\nRestart=always\\n' > /etc/systemd/system/xm.service; systemctl daemon-reload; systemctl start xm")
	b.has("sleep 0.5; journalctl -u xm", "new job from one.example.com:3333")
	if s := b.run("systemctl status xm"); !regexp.MustCompile(`Tasks: \d{2,}`).MatchString(s) || !strings.Contains(s, "active (running)") {
		t.Errorf("%s", s)
	}
	b.run("systemctl stop xm")
	if l = b.starts(); len(l) != 4 || l[3].File != "/opt/xm" {
		t.Errorf("the events: %+v", l)
	}
}

// Nobody looks, and nothing is done.
func TestAMinerCostsNothing(t *testing.T) {
	b := newSeat(t)
	b.run(dropped("/tmp/xmrig"))
	for i := range 40 { // more than are acted out
		b.run(fmt.Sprintf("cd /tmp; ./xmrig -o one.example.com:3333 -u W%d > %[1]d.log 2>&1 &", i))
	}
	if n := len(b.starts()); n != 32 {
		t.Errorf("%d of 40 are acted out", n)
	}
	at := spent()
	time.Sleep(2 * time.Second)
	if d := spent() - at; d > raced.Limit(50*time.Millisecond) {
		t.Errorf("they took %v of processor time in 2 s", d)
	}
}

// keys types at a terminal with waits between, and then the client goes. It returns what was on the terminal.
func (b *seat) keys(l ...string) string {
	b.t.Helper()
	r, w := io.Pipe()
	var mu sync.Mutex
	var out bytes.Buffer
	screen := lines(func(p []byte) (int, error) { mu.Lock(); defer mu.Unlock(); return out.Write(p) })
	s := shell.New(shell.Options{Deps: b.d, Sess: svc.NewSession(b.d.Bus, "ssh", netip.MustParseAddrPort("198.51.100.7:40000"), 22), User: b.user, TTY: true, Stays: true, Cols: 160, Rows: 40, Stdin: r, Stdout: screen, Stderr: screen})
	ctx, cancel := context.WithCancel(b.t.Context())
	go func() {
		for _, k := range l {
			_, _ = io.WriteString(w, k)
			time.Sleep(raced.Limit(700 * time.Millisecond))
		}
		cancel()
		_ = w.Close()
	}()
	s.Interactive(ctx)
	mu.Lock()
	defer mu.Unlock()
	return out.String()
}

type lines func([]byte) (int, error)

func (l lines) Write(p []byte) (int, error) { return l(p) }

// At a terminal it is in colour, Ctrl-C stops it, and it goes with the terminal unless nohup keeps it.
func TestAMinerAtATerminal(t *testing.T) {
	b := newSeat(t)
	b.run(dropped("/tmp/xmrig"))
	const line = "/tmp/xmrig -o one.example.com:3333 -u "
	s := b.keys(line+"Wa\n", "\x03", "echo so $?\n")
	if !strings.Contains(s, "\x1b[1;32m * \x1b[0m") || !strings.Contains(s, "Ctrl+C received, exiting") || !strings.Contains(s, "so ") {
		t.Errorf("%q", s)
	}
	b.keys(line + "Wb\n")
	b.keys("nohup " + line + "Wc\n")
	b.keys(line + "Wd > /tmp/d.log 2>&1 &\n")
	time.Sleep(raced.Limit(300 * time.Millisecond))
	if s := b.run("ps -C xmrig -o args="); strings.Contains(s, "-u Wa") || strings.Contains(s, "-u Wb") || !strings.Contains(s, "-u Wc") || !strings.Contains(s, "-u Wd") {
		t.Errorf("of all these go on:\n%s", s)
	}
	b.has("cat nohup.out", "new job from one.example.com:3333")
}

// What the miner says of its pool is what every other tool finds: the address, and whether anybody can get there.
func TestAMinerAndTheOthersFindTheSamePool(t *testing.T) {
	b := newSeat(t)
	b.run(dropped("/tmp/xmrig"))
	at := strings.Fields(b.run("getent ahostsv4 xmr-eu.example.org"))[0]
	b.run("cd /tmp; nohup ./xmrig -o xmr-eu.example.org:3333 -u Wa > a.log 2>&1 & sleep 0.5")
	b.has("ss -tnp | grep xmrig", at+":3333")
	b.wants("timeout 3 bash -c '</dev/tcp/"+at+"/3333' && echo open", "open\n")
	b.has("cat /tmp/a.log", "new job from xmr-eu.example.org:3333")
	for _, x := range []struct{ rule, undo string }{
		{"nft add table inet w; nft add chain inet w o '{ type filter hook output priority 0; }'; nft add rule inet w o ip daddr " + at + " drop", "nft delete table inet w"},
		{"ufw --force enable; ufw deny out to " + at, "ufw --force disable"},
		{"iptables -A OUTPUT -d " + at + " -j DROP", "iptables -F OUTPUT"},
	} {
		b.run(x.rule)
		b.wants("timeout 2 bash -c '</dev/tcp/"+at+"/3333' 2>/dev/null || echo shut", "shut\n")
		if s := b.run("cd /tmp; timeout 2 ./xmrig -o xmr-eu.example.org:3333 -u Wb"); strings.Contains(s, "new job") {
			t.Errorf("%s: it mines all the same:\n%s", x.rule, s)
		}
		b.run(x.undo)
	}
}
