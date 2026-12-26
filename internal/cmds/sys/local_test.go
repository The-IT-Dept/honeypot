package sys

import (
	"context"
	"net"
	"regexp"
	"strings"
	"testing"
	"time"

	_ "github.com/the-it-dept/honeypot/internal/dnsd"
	_ "github.com/the-it-dept/honeypot/internal/services/ai" // not package services, whose telnet imports this one
	_ "github.com/the-it-dept/honeypot/internal/services/cloud"
	_ "github.com/the-it-dept/honeypot/internal/services/data/mysql"
	_ "github.com/the-it-dept/honeypot/internal/services/data/postgres"
	_ "github.com/the-it-dept/honeypot/internal/services/data/redis"
	_ "github.com/the-it-dept/honeypot/internal/services/gitlab"
	_ "github.com/the-it-dept/honeypot/internal/services/net/proxy"
	_ "github.com/the-it-dept/honeypot/internal/services/ssh"
	_ "github.com/the-it-dept/honeypot/internal/services/web"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
)

// idle is a listener nobody connects to: what it serves can only be reached from the pretend shell.
type idle struct {
	port int
	done chan struct{}
}

func (l idle) Accept() (net.Conn, error) { <-l.done; return nil, net.ErrClosed }
func (l idle) Close() error              { return nil }
func (l idle) Addr() net.Addr            { return &net.TCPAddr{IP: net.IPv4zero, Port: l.port} }

// serve makes the box answer on ports, as the main program would.
func (b *seat) serve(ports map[int]string) {
	b.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	r := &svc.Runner{Bus: b.d.Bus, Limits: svc.DefaultLimits}
	for port, name := range ports {
		f, ok := svc.Lookup(name)
		if !ok {
			b.t.Fatalf("no service %s", name)
		}
		s, err := f(b.d)
		if err != nil {
			b.t.Fatal(err)
		}
		go func() { _ = r.Serve(ctx, name, idle{port, done}, s.(svc.Service)) }()
	}
	b.t.Cleanup(func() { cancel(); close(done) })
	for range 100 {
		if tcp, _ := svc.Listening(b.d.Bus); len(tcp) == len(ports) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	b.t.Fatal("the services do not start")
}

func TestLocalServicesAnswerThemselves(t *testing.T) {
	b := newSeat(t)
	b.serve(map[int]string{80: "http", 443: "https", 11434: "ollama", 6379: "redis", 2222: "ssh", 2375: "docker", 9200: "elasticsearch"})
	host := b.d.Machine.Hostname
	for _, c := range []struct {
		line string
		want []string
	}{
		{"curl -s localhost:11434", []string{"Ollama is running"}},
		{"curl -s http://" + host + ":11434/api/version", []string{`"version"`}},
		{"curl -s http://" + b.d.Machine.PrivateIP.String() + ":9200/", []string{"You Know, for Search"}},
		{"curl -sS localhost:22", []string{"curl: (1) Received HTTP/0.9 when not allowed"}},
		{"curl -sS localhost:9", []string{"curl: (7) Failed to connect to localhost port 9 after ", " ms: Couldn't connect to server"}},
		{"curl -sv localhost:11434 2>&1", []string{"* Host localhost:11434 was resolved.\n* IPv6: ::1\n* IPv4: 127.0.0.1\n*   Trying", "* Connected to localhost (127.0.0.1) port 11434\n> GET / HTTP/1.1\n> Host: localhost:11434\n> User-Agent: curl/8.5.0\n> Accept: */*\n> \n< HTTP/1.1 200 OK\n", "* Connection #0 to host localhost left intact"}},
		{"curl -sk https://127.0.0.1/ -o /dev/null -w '%{http_code} %{remote_ip}:%{remote_port}\\n'", []string{" 127.0.0.1:443\n"}},
		{"curl https://localhost/ 2>&1", []string{"curl: (60) SSL"}},
		{"curl -s http://localhost:443/ -o /dev/null -w '%{http_code}'", []string{"400"}},
		{"curl -s -X POST localhost:11434/api/show -d '{\"model\":\"nosuch\"}' -w '|%{http_code}'", []string{"|404"}},
		{"wget -qO- localhost:11434", []string{"Ollama is running"}},
		{"wget -O- localhost:11434 2>&1", []string{"Resolving localhost (localhost)... 127.0.0.1\nConnecting to localhost (localhost)|127.0.0.1|:11434... connected.\nHTTP request sent, awaiting response... 200 OK\nLength: 17 [text/plain]\nSaving to: ‘STDOUT’\n"}},
		{"wget https://localhost/ 2>&1", []string{"ERROR: cannot verify localhost's certificate, issued by ‘", "To connect to localhost insecurely, use `--no-check-certificate'."}},
		{"echo PING | nc -w1 localhost 6379", []string{"+PONG\r\n"}},
		{"printf 'PING\\r\\n' | nc -N 127.0.0.1 6379", []string{"+PONG\r\n"}},
		{"nc -w1 -v localhost 22 </dev/null 2>&1", []string{"Connection to localhost (127.0.0.1) 22 port [tcp/", "SSH-2.0-OpenSSH_"}},
		{"nc -zv localhost 2222 2>&1", []string{"succeeded!"}},
		{"curl -s --unix-socket /var/run/docker.sock http://x/version", []string{`"ApiVersion":"1.51"`}},
		{"curl -s localhost:2375/version", []string{`"ApiVersion":"1.51"`}},
		{"curl -s localhost:8000/v1/models", []string{`"object":"list"`}},
		{"curl -s localhost:9400/metrics", []string{"DCGM_FI_DEV_GPU_TEMP"}},
		{"curl -s localhost:9100/metrics", []string{"node_uname_info{", b.d.Machine.Versions.Kernel}},
		{"curl -sk https://localhost:10250/pods", []string{`"kind":"PodList"`}},
		{"ss -tlnp", []string{`users:(("ollama",pid=`, `users:(("redis-server",pid=`, `:2222 `, `users:(("caddy",pid=`, "*:443"}},
		{"netstat -tlnp", []string{"/ollama", "/redis-server"}},
		{"lsof -i :6379", []string{"redis-ser", "TCP *:6379 (LISTEN)"}},
		{"ps aux", []string{"/usr/local/bin/ollama serve", "/usr/bin/caddy run", "-H tcp://0.0.0.0:2375"}},
	} {
		b.has(c.line, c.want...)
	}
	if b.status("curl -sf localhost:11434/nosuch") != 22 {
		t.Error("curl -f does not fail on 404")
	}
	pid := first(t, `pid=(\d+)`, b.run("ss -tlnp | grep 6379"))
	b.run("kill -9 " + pid)
	b.has("curl -sS localhost:6379", "Couldn't connect to server")
}

func TestSSColumns(t *testing.T) { // widths that a real ss chose, on terminals of these widths
	head := []string{"", "State", "Recv-Q", "Send-Q", "Local Address:", "Port", "Peer Address:", "Port", "Process"}
	row := []string{"", "LISTEN", "0", "5", "0.0.0.0:", "45678", "0.0.0.0:", "*", ""}
	for screen, want := range map[int]string{
		0:   "State  Recv-Q Send-Q Local Address:Port  Peer Address:PortProcess\nLISTEN 0      5            0.0.0.0:45678      0.0.0.0:*          \n",
		80:  "State   Recv-Q   Send-Q     Local Address:Port      Peer Address:Port  Process  \nLISTEN  0        5                0.0.0.0:45678          0.0.0.0:*              \n",
		140: "State           Recv-Q          Send-Q                   Local Address:Port                     Peer Address:Port          Process          \nLISTEN          0               5                              0.0.0.0:45678                         0.0.0.0:*                              \n",
	} {
		if got := ssTable([][]string{head, row}, screen); got != want {
			t.Errorf("at %d:\n%s, want\n%s", screen, got, want)
		}
	}
	proc := []string{"", "LISTEN", "0", "5", "0.0.0.0:", "45678", "0.0.0.0:", "*", ` users:(("perl",pid=8,fd=5))`}
	want := `LISTEN    0         5                  0.0.0.0:45678            0.0.0.0:*        users:(("perl",pid=8,fd=5))                                                    ` + "\n"
	if got := ssTable([][]string{head, proc}, 80); !strings.HasSuffix(got, want) {
		t.Errorf("at 80 with processes:\n%s", got)
	}
}

func TestCurlSendsWhatCurlSends(t *testing.T) {
	b := newSeat(t)
	for line, want := range map[string][]string{
		"curl -s -d a=b -u me:pw -H 'X-A: 1' -H 'Accept:' localhost:9100 -v 2>&1": {"> POST / HTTP/1.1\n> Host: localhost:9100\n> Authorization: Basic bWU6cHc=\n> User-Agent: curl/8.5.0\n> X-A: 1\n> Content-Length: 3\n> Content-Type: application/x-www-form-urlencoded\n> \n"},
		"echo -n '{}' > f; curl -s --json @f localhost:9100 -v 2>&1":              {"> Accept: application/json\n> Content-Length: 2\n> Content-Type: application/json\n"},
		"curl -s -G -d 'a=b c' localhost:9100/x -v 2>&1":                          {"> GET /x?a=b%20c HTTP/1.1\n"},
		"curl -s -A x -b 'a=1' -e http://r/ -r 0-3 localhost:9100 -v 2>&1":        {"> Range: bytes=0-3\n> User-Agent: x\n> Accept: */*\n> Referer: http://r/\n> Cookie: a=1\n"},
		"curl -s -F a=1 localhost:9100 -v 2>&1":                                   {"> Content-Type: multipart/form-data; boundary=------------------------"},
	} {
		b.has(line, want...)
	}
}

func TestLocalAnswersAreHTTP(t *testing.T) {
	r := regexp.MustCompile(`(?s)^HTTP/1\.1 200 OK\r\n.*Content-Length: \d+\r\n\r\n$`)
	b := newSeat(t)
	if s := b.run("curl -sI localhost:9100/metrics"); !r.MatchString(s) {
		t.Errorf("%q", s)
	}
}

// The list says when each model came, which the server knows, and its files are where Ollama keeps them.
func TestOllamaListsTheirAge(t *testing.T) {
	t.Cleanup(world.Expose(world.Ports{TCP: map[uint16]string{22: "ssh", 11434: "ollama"}}))
	b := newSeat(t)
	b.serve(map[int]string{11434: "ollama"})
	b.run("curl -s -d '{\"name\":\"all-minilm:22m\",\"stream\":false}' localhost:11434/api/pull")
	out := b.run("ollama list")
	if !regexp.MustCompile(`(?m)^all-minilm:22m +[0-9a-f]{12} +[0-9.]+ MB +(\d+ seconds?|Less than a second) ago *$`).MatchString(out) || strings.Count(out, "3 weeks ago") > 1 {
		t.Errorf("%s", out)
	}
	const at = "cd /usr/share/ollama/.ollama/models; f=manifests/registry.ollama.ai/library/all-minilm/22m; "
	sum := b.run(at + "sha256sum $f | cut -c1-12")
	if !strings.Contains(out, strings.TrimSpace(sum)) || len(sum) != 13 {
		t.Errorf("the manifest has the sum %q", sum)
	}
	b.has(at+"b=$(grep -o 'image.model\",\"digest\":\"sha256:[0-9a-f]*' $f | cut -d: -f3); stat -c '%U %s' blobs/sha256-$b", "ollama ")
	b.has("curl -s -X DELETE -d '{\"name\":\"all-minilm:22m\"}' localhost:11434/api/delete; ls /usr/share/ollama/.ollama/models/manifests/registry.ollama.ai/library/all-minilm", "No such file")
}

func TestSSHAgent(t *testing.T) {
	b := newSeat(t)
	b.has(`eval $(ssh-agent) >/dev/null; ssh-add -l; ssh-keygen -q -t ed25519 -N '' -f /tmp/k -C me@here; ssh-add /tmp/k; ssh-add -l; ssh-add -L | cmp - /tmp/k.pub && ps -e | grep -c ssh-agent; test -S $SSH_AUTH_SOCK && echo socket; ssh-agent -k; ssh-add -l; echo $?`,
		"The agent has no identities.\nIdentity added: /tmp/k (me@here)\n256 SHA256:", " me@here (ED25519)\n1\nsocket\nunset SSH_AUTH_SOCK;\nunset SSH_AGENT_PID;\necho Agent pid ", " killed;\nError connecting to agent: No such file or directory\n2\n")
	b.has(`ssh-agent sh -c 'ssh-add -l'; ssh-add -l`, "The agent has no identities.\nCould not open a connection to your authentication agent.\n")
	b.has("tc qdisc show dev lo; tc qdisc add dev nope root netem delay 1ms; bridge -V; bridge link | grep -c docker0", "qdisc noqueue 0: root refcnt 2 \nCannot find device \"nope\"\nbridge utility, 6.1.0\n2\n")
}

// The keys that ssh-keyscan reads are those of the files, and of known_hosts.
func TestSSHKeyscan(t *testing.T) {
	t.Cleanup(world.Expose(world.Ports{TCP: map[uint16]string{22: "ssh"}}))
	b := newSeat(t)
	peer := world.Peers(b.d.Machine)[0]
	b.has(`ssh-keyscan -t ed25519 127.0.0.1 2>/dev/null; ssh-keyscan `+peer.IP.String()+` 2>&1; ssh-keyscan -H -T1 nowhere.invalid; echo $?`, "# "+peer.IP.String()+":22 SSH-2.0-OpenSSH_9.6p1 Ubuntu-", "getaddrinfo nowhere.invalid: ", "\n1\n")
	b.has("ssh-keyscan "+peer.Name+" 2>/dev/null | cut -d' ' -f3 > /tmp/a; grep -c -f /tmp/a /home/*/.ssh/known_hosts", "1\n")
}
