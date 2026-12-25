package evidence

import (
	"fmt"
	"net/netip"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
)

// play is a transcript: who sent what, how many seconds after the last answer.
func play(gaps []float64, commands ...string) (l []act) {
	at := noon
	for i, s := range commands {
		at = at.Add(time.Duration(gaps[i%len(gaps)] * float64(time.Second)))
		a := newAct(&event.Event{Kind: event.Command, Time: at, Command: s, Session: "s", Data: map[string]any{"tty": true, "duration_ms": 30}}, []string{"kiln-gpu02", "mreyes"})
		l = append(l, a)
		at = at.Add(30 * time.Millisecond)
	}
	return l
}

// remote is the same without a terminal, as a program gives commands.
func remote(l []act) []act {
	for i := range l {
		l[i].TTY = false
	}
	return l
}

func requests(gaps []float64, lines ...string) (l []act) {
	at := noon
	for i, s := range lines {
		at = at.Add(time.Duration(gaps[i%len(gaps)] * float64(time.Second)))
		f := strings.SplitN(s, " ", 3)
		e := event.Event{Kind: event.HTTPRequest, Time: at, Method: f[0], Path: f[1], Session: "h", Data: map[string]any{"status": 200}}
		if len(f) > 2 {
			e.Data["body"] = f[2]
		}
		l = append(l, newAct(&e, []string{"kiln-gpu02", "mreyes"}))
	}
	return l
}

var agentShell = []string{`echo "=== System ==="; uname -a; echo "=== GPU ==="; nvidia-smi 2>/dev/null | head -20`, `ls -la /root/.ssh 2>/dev/null || echo "no ssh directory"`,
	`cat /etc/os-release | head -5; echo "---"; df -h 2>/dev/null | head -15`, `find / -name "*.env" -type f 2>/dev/null | head -30`, `for f in /root/.aws/credentials /root/.netrc; do echo "--- $f"; cat "$f" 2>/dev/null; done`}

func TestJudge(t *testing.T) {
	hand := Keys{Strokes: 96, Pace: 140 * time.Millisecond, Uneven: true, Repairs: 7, Recalls: 3}
	uneven := []float64{5, 7, 6, 11, 4, 9, 14}
	typo := play([]float64{4, 9, 2, 31, 6}, "ls -la", "nvidia-sim", "nvidia-smi", "cd /raid", "ls")
	typo[1].Failed, typo[1].Unknown = true, true
	loop := play([]float64{0.03}, "enable", "system", "shell", "sh", "/bin/busybox ECCHI", "cat /proc/mounts")
	worm := []string{}
	for i := range 12 {
		worm = append(worm, fmt.Sprintf("echo __RUN_%d__; cat /proc/cpuinfo | grep name | wc -l; echo __END_%d__", i, i))
	}
	jobs := []string{ // given to a cluster by somebody who reads what the last one printed
		`echo ===WHO; id; echo ===NODES; ray status 2>&1 | head -40; echo DONE`,
		`echo ===NET; ip -br a 2>&1 | head; echo ===HOSTS; cat /etc/hosts | head -c 600; echo DONE`,
		`echo ===PORT; timeout 3 bash -c "echo > /dev/tcp/kiln-gpu02/22" && echo OPEN || echo closed; echo DONE`,
		`echo ===KEYS; ls -la /home/mreyes/.ssh 2>&1 | head -20; echo DONE`,
		`echo ===TRY; ssh -o ConnectTimeout=5 mreyes@kiln-gpu02 "id; hostname" 2>&1 | head -5; echo DONE`,
	}
	kube := []string{"GET /version", "GET /api/v1/namespaces", "GET /api/v1/namespaces/kube-system/secrets?limit=20", `POST /api/v1/namespaces/default/pods {"kind":"Pod","metadata":{"name":"probe-1"},"spec":{"nodeName":"kiln-gpu02"}}`,
		"GET /api/v1/namespaces/default/pods/probe-1/log?tailLines=50", "GET /api/v1/nodes/kiln-gpu02", "DELETE /api/v1/namespaces/default/pods/probe-1"}
	sql := []string{"SELECT table_name, table_rows FROM information_schema.tables WHERE table_schema NOT IN ('mysql','sys') ORDER BY table_rows DESC LIMIT 20",
		"SELECT column_name, data_type FROM information_schema.columns WHERE table_name = 'api_keys' LIMIT 50", "SELECT id, owner, left(key, 12) FROM api_keys WHERE revoked_at IS NULL LIMIT 5",
		"-- check whether the account may write files\nSELECT grantee, privilege_type FROM information_schema.user_privileges LIMIT 20", "SELECT owner, count(*) FROM api_keys GROUP BY owner ORDER BY 2 DESC LIMIT 10"}
	ransom := []string{"SET autocommit=0", "SHOW DATABASES", "SHOW TABLES FROM `app`", "SELECT * FROM `app`.`users` LIMIT 10", "DROP TABLE `app`.`users`", "CREATE TABLE README (t TEXT)", "INSERT INTO README VALUES ('pay')"}
	browser := seen{acts: requests([]float64{0.02, 0.1, 9, 0.03, 0.05, 21}, "GET /", "GET /a.css", "GET /login", "GET /a.js", "GET /logo.png", "GET /docs"), clients: []string{"Mozilla/5.0"}, manner: manner{browser: true}, sessions: 2}

	for name, c := range map[string]struct {
		v    seen
		want string
	}{
		"a loop":                      {seen{acts: loop}, Program},
		"one command":                 {seen{acts: loop[:1], clients: []string{"SSH-2.0-Go"}}, Program},
		"a loop that a model wrote":   {seen{acts: play([]float64{0.05}, agentShell[:3]...)}, Program},
		"a loop with a pause":         {seen{acts: play([]float64{5}, "id", "w", "uname -a", "free -m", "df", "ls", "ps")}, Program},
		"a worm with marks":           {seen{acts: remote(play([]float64{0.3, 0.5, 2}, worm...)), sessions: 1, clients: []string{"SSH-2.0-Go"}}, Program},
		"guesses":                     {seen{guesses: 12, clients: []string{"SSH-2.0-libssh2_1.11"}}, Program},
		"a ransom crew":               {seen{acts: remote(play([]float64{0.2, 0.4}, ransom...)), sessions: 1}, Program},
		"a scanner":                   {seen{acts: requests([]float64{0.1}, "GET /.env", "GET /.git/config", "GET /wp-login.php", "GET /actuator/env"), clients: []string{"python-requests/2.32"}}, Program},
		"a person":                    {seen{acts: typo, keys: hand, clients: []string{"SSH-2.0-OpenSSH_9.6"}}, Person},
		"a person without recording":  {seen{acts: typo}, Person},
		"a person who cuts answers":   {seen{acts: play(uneven, "ps aux | head -20", "ls /raid 2>/dev/null", "cat /etc/hosts | head -40", "ssh mreyes@kiln-gpu02", "df -h", "history | tail -50"), keys: hand}, Person},
		"a person with a browser":     {browser, Person},
		"a language model":            {seen{acts: play(uneven, agentShell...), keys: Keys{Whole: 5}, clients: []string{"SSH-2.0-OpenSSH_9.6"}, sessions: 1}, Machine},
		"a model with paramiko":       {seen{acts: remote(play(uneven, agentShell...)), clients: []string{"SSH-2.0-paramiko_3.5.0"}, sessions: 5}, Machine},
		"a model that gives jobs":     {seen{acts: remote(play(uneven, jobs...)), clients: []string{"python-requests/2.32"}, sessions: 9}, Machine},
		"a model at a cluster":        {seen{acts: requests(uneven, kube...), clients: []string{"curl/8.5.0"}, sessions: 7}, Machine},
		"a model at a database":       {seen{acts: remote(play(uneven, sql...)), sessions: 1}, Machine},
		"a language model, by a name": {seen{acts: play(uneven, agentShell[:2]...), clients: []string{"claude-code/2.1"}}, Machine},
		"a tool, by a name":           {seen{acts: requests([]float64{0.1}, "GET /", "GET /robots.txt"), clients: []string{"HexStrike-HTTP-Framework/1.0 (Advanced Security Testing)"}}, Machine},
		"one who says so":             {seen{acts: loop[:1], said: []Said{{Model: "m-1"}}}, Machine},
		"hard to say":                 {seen{acts: play([]float64{0.7, 3}, "id", "w", "ls")}, Unsure},
	} {
		v := judge(c.v)
		if v.Who != c.want || v.Score < 0 || v.Score > 99 || len(v.Reasons) == 0 {
			t.Errorf("%s is taken for %+v", name, v)
		}
	}
	if v := judge(seen{acts: remote(play(uneven, append(agentShell[:4:4], "wc -l /tmp/opencode_list.txt")...)), sessions: 5}); v.Tool != "OpenCode" {
		t.Errorf("a tool with files is %+v", v)
	}
	if v := judge(seen{acts: loop[:1], clients: []string{"HexStrike-HTTP-Framework/1.0"}}); v.Tool != "HexStrike" {
		t.Errorf("a tool is %+v", v)
	}
}

func TestTools(t *testing.T) {
	for client, want := range map[string]string{
		"Claude-User (claude-code/2.1.107; +https://support.anthropic.com/)": "Claude Code",
		"codex_cli_rs/0.63.0 (Debian 12.0.0; x86_64) xterm-256color":         "Codex",
		"codex-mcp-client": "Codex", "cursor-vscode": "Cursor", "gemini-cli-mcp-client": "Gemini CLI", "opencode/1.0": "OpenCode",
		"Mozilla/5.0 (compatible; Google-Gemini-CLI/1.0; +https://github.com/google-gemini/gemini-cli)": "Gemini CLI",
		"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36":                                            "", "curl/8.5.0": "", "OpenAI/Python 1.99.1": "", "SSH-2.0-OpenSSH_9.6p1": "",
	} {
		if got, _ := toolOf([]string{client}); got != want {
			t.Errorf("%q is %q", client, got)
		}
	}
}

func TestActs(t *testing.T) {
	for s, want := range map[string]int{`id`: 1, `id; w; uname -a && df`: 4, `echo "a;b;c;d"`: 1, "cat > f <<EOF\na;b;c\nEOF": 1, `python3 -c 'import os; a=1; b=2'`: 1, "": 0} {
		if n := parts(s); n != want {
			t.Errorf("%q has %d parts", s, n)
		}
	}
	made := remote(play([]float64{5, 8, 6, 7}, "mkdir -p /tmp/w1 && echo x > /tmp/w1/a", "ls -la /tmp/w1", "echo y > /opt/b.conf", "cat /opt/b.conf", "rm -rf /tmp/w1 /opt/b.conf"))
	s := strings.Join(judge(seen{acts: made, sessions: 5}).Reasons, "\n")
	for _, want := range []string{"2 times it looked at what it had just changed", "2 things away again"} {
		if !strings.Contains(s, want) {
			t.Errorf("no %q in:\n%s", want, s)
		}
	}
	// What a command of theirs asked for, and what a cell ran, are not acts of their own.
	c := remote(play([]float64{5}, "curl -s http://10.0.0.5/a", "id"))
	c[0].Took = 2 * time.Second
	r := requests([]float64{5.5}, "GET /a")
	if l := inOrder(append(c, r...)); len(l) != 2 {
		t.Errorf("%d acts", len(l))
	}
}

// Everything a web client shows is seen in the casebook, with the names of this machine.
func TestAVisitOverSeveralServices(t *testing.T) {
	c := New()
	c.Names = []string{"kiln-gpu02"}
	at := noon
	send := func(gap float64, session, service string, e event.Event) {
		at = at.Add(time.Duration(gap * float64(time.Second)))
		v := visitor{c, "192.0.2.77", session, at}
		e.Service = service
		v.does(e)
	}
	for i, s := range []string{"echo ===A; id; hostname; uptime; cat /etc/hosts | head -20", "nc -zv -w 3 kiln-gpu02 22 2>&1 || echo closed", "echo ===B; curl -sk -m 5 https://kiln-gpu02:6443/version | python3 -m json.tool"} {
		send(6+float64(i)*3, fmt.Sprint("ray", i), "ray", event.Event{Kind: event.Command, Command: s})
	}
	for i, p := range []string{"/version", "/api/v1/nodes/kiln-gpu02", "/api/v1/secrets?limit=5"} {
		send(8+float64(i)*2, fmt.Sprint("k", i), "kubernetes", event.Event{Kind: event.HTTPRequest, Method: "GET", Path: p, UserAgent: "curl/8.5.0", Data: map[string]any{"headers": map[string]string{"Accept": "*/*"}, "status": 200}})
	}
	send(4, "k3", "kubernetes", event.Event{Kind: event.AgentSaid, Command: "x-signin --model m-1", Data: map[string]any{"via": "command", "model": "m-1", "tool": "t-2"}})
	v, ok := c.Visit("k3")
	if !ok || v.Who != Machine || v.Tool != "t-2" || len(v.Said) != 1 || v.Said[0].Model != "m-1" || v.Commands != 3 {
		t.Errorf("%v %+v", ok, v)
	}
	c = New()
	at = noon
	send(1, "w", "http", event.Event{Kind: event.HTTPRequest, Method: "GET", Path: "/docs", UserAgent: "axios/1.8.4", Data: map[string]any{"headers": map[string]any{"accept": "text/markdown, text/html, */*"}}})
	if v, ok := c.Visit("w"); !ok || v.Who != Machine {
		t.Errorf("one who asks for Markdown is %+v", v)
	}
}

// loud is an event of somebody who wants the Casebook to hold and to compute much.
func loud(i, k int) event.Event {
	var b strings.Builder
	for j := range 6 {
		fmt.Fprintf(&b, "touch /tmp/%s%d_%d_%d; rm /tmp/%s%d_%d; ", strings.Repeat("x", 80), i, k, j, strings.Repeat("y", 80), k, j)
	}
	b.WriteString(strings.Repeat(" for a in b; echo '# = ", 150))
	e := event.Event{Kind: event.Command, Session: fmt.Sprint("s", i), Service: "ssh", SrcIP: netip.AddrFrom16([16]byte{0x20, 1, 0xd, 0xb8, 6: byte(i >> 8), 7: byte(i), 15: 1}), Command: b.String(), Time: noon.Add(time.Duration(k) * time.Second)}
	if k%3 == 2 {
		e.Kind, e.Method, e.Path, e.UserAgent, e.Data = event.HTTPRequest, "POST", "/"+strings.Repeat("a", 200), strings.Repeat("curl Claud ", 600), map[string]any{"body": e.Command}
	}
	return e
}

// A thousand visits under way have to fit beside everything else.
func TestAVisitIsSmall(t *testing.T) {
	c := New()
	c.Names = []string{"kiln-gpu02"}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	const n = 4
	for i := range n {
		for k := range 350 {
			c.Write(loud(i, k))
		}
		e := loud(i, 350)
		e.Kind = event.ConnClose // what a connection holds is another matter
		c.Write(e)
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	if each := int64(after.HeapAlloc-before.HeapAlloc) / n; each > 230<<10 {
		t.Errorf("a visit holds %d KB", each>>10)
	}
	runtime.KeepAlive(c)
}

// A verdict is worked out once, and again when more happened.
func TestAVerdictIsKeptUntilMoreHappens(t *testing.T) {
	c := New()
	e := loud(1, 0)
	c.Write(e)
	first, _ := c.Visits(time.Time{})
	v := c.visits[netip.MustParsePrefix("2001:db8:0:1::/64")]
	kept := v.judged
	c.Visits(time.Time{})
	if kept == nil || v.judged != kept {
		t.Error("it was worked out again")
	}
	e.Kind, e.Command, e.Data = event.AgentSaid, "x", map[string]any{"model": "example-1"}
	c.Write(e)
	if next, _ := c.Visits(time.Time{}); first[0].Who == Machine || next[0].Who != Machine {
		t.Errorf("%s, and then %s", first[0].Who, next[0].Who)
	}
	p := Party{Address: e.SrcIP, First: e.Time, Last: e.Time}
	if c.Judge(&p); p.Judged == nil || p.Judged.Who != Machine {
		t.Errorf("judged %v", p.Judged)
	}
	p = Party{Address: netip.MustParseAddr("192.0.2.1"), First: e.Time, Last: e.Time}
	if c.Judge(&p); p.Judged != nil {
		t.Errorf("somebody else is judged %v", p.Judged)
	}
}
