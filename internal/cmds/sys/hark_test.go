package sys

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
)

const webUnit = `printf '[Unit]\nDescription=files\n[Service]\nWorkingDirectory=/srv/m\nExecStart=/usr/bin/python3 -m http.server 8931 --bind 0.0.0.0\nRestart=always\n[Install]\nWantedBy=multi-user.target\n' > /etc/systemd/system/files.service; systemctl daemon-reload; systemctl enable --now files`

// up waits until something listens on port: a busy machine is slow to start it.
func (b *seat) up(port int) {
	b.t.Helper()
	for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		if strings.Contains(b.run("ss -tln"), fmt.Sprintf(":%d ", port)) {
			return
		}
	}
	b.t.Errorf("nothing listens on %d", port)
}

// However a visitor starts a server, another session of theirs gets its answers, and ss and ps show it.
func TestAServerServes(t *testing.T) {
	const web = "python3 -m http.server 8931 --bind 0.0.0.0"
	for _, start := range []string{
		"cd /srv/m; " + web + " >/tmp/log 2>&1 &", "cd /srv/m; nohup " + web + " >/tmp/log 2>&1 &", "cd /srv/m; setsid nohup env A=b " + web + " >/tmp/log 2>&1 < /dev/null & disown",
		"sh -c 'cd /srv/m && exec " + web + "' >/dev/null 2>&1 &", "bash -c 'cd /srv/m; " + web + " &>/tmp/log & echo $!'", "(cd /srv/m; " + web + " --directory /srv/m) >/dev/null 2>&1 &", webUnit,
	} {
		b := newSeat(t)
		b.run("mkdir -p /srv/m; echo hello > /srv/m/f; " + start)
		b.up(8931)
		b.has("curl -s localhost:8931/f; curl -sI http://$(hostname -I | cut -d' ' -f1):8931/f; wget -qO- 127.0.0.1:8931/f; ss -tlnp | grep 8931; ps -C python3 -o args= | sort | uniq -c; lsof -i :8931; ls -l /proc/$(pidof python3)/cwd /proc/$(pidof python3)/fd",
			"hello\nHTTP/1.0 200 OK", "\r\n\r\nhello\n", "0.0.0.0:8931", `users:(("python3",pid=`, "fd=3))", " 1 ", "*:8931 (LISTEN)", "-> /srv/m\n", "3 -> socket:[")
		if start == webUnit {
			b.has("systemctl is-active files; systemctl status files; journalctl -u files", "active\n", "active (running)", `"GET /f HTTP/1.1" 200 -`)
		}
		b.has("pkill -f [h]ttp.server; systemctl stop files 2>/dev/null; sleep 0.3; curl -sS localhost:8931/f; ss -tln | grep 8931", "Couldn't connect")
	}
}

func TestNetcatAndSocatListen(t *testing.T) {
	b := newSeat(t)
	for _, c := range []struct{ start, call, want string }{
		{"echo from the server | nc -lvnp 4401 > /tmp/got 2>/tmp/err &", "echo from a client | nc -q1 localhost 4401; cat /tmp/got /tmp/err", "from the server\nfrom a client\nListening on 0.0.0.0 4401\nConnection received on 127.0.0.1 "},
		{"while true; do printf 'HTTP/1.0 200 OK\\r\\n\\r\\nyes\\n' | nc -l -N -p 4402; done >/dev/null &", "curl -s localhost:4402/a; sleep 0.1; curl -s localhost:4402/b", "yes\nyes\n"},
		{"mkfifo /tmp/p; cat /tmp/p | sh -i 2>&1 | nc -l 4403 > /tmp/p &", "(echo 'echo $((6*7))'; sleep 0.5; echo exit) | nc -q1 localhost 4403", "42\n"},
		{"nohup socat TCP-LISTEN:4404,fork,reuseaddr EXEC:/bin/sh,stderr >/dev/null 2>&1 &", "echo 'whoami; exit' | nc -q1 localhost 4404; echo 'pwd; exit' | socat - TCP:localhost:4404; ss -tlnp | grep 4404", "root\n/root\nLISTEN"},
		{"socat TCP4-LISTEN:4405,fork TCP:localhost:4404 &", "echo 'echo relayed; exit' | nc -q1 localhost 4405", "relayed\n"},
	} {
		b.run(c.start)
		time.Sleep(300 * time.Millisecond)
		b.has(c.call, c.want)
	}
	// What it is given goes to whoever is there.
	b.has("mkfifo /tmp/i; nc -lk 4406 < /tmp/i > /dev/null & sleep 0.2; exec 3>/tmp/i; sleep 0.3; (sleep 0.4; echo one >&3) & timeout 1 nc localhost 4406; echo; (sleep 0.4; echo two >&3) & timeout 1 nc localhost 4406; pkill nc", "one\n\ntwo\n")
	b.has("nc -l 22; nc -l 4404; socat TCP-LISTEN:4404 -; su -s /bin/sh nobody -c 'nc -l 80'", "nc: Address already in use\nnc: Address already in use\n", "Address already in use\nnc: Permission denied\n")
	b.stop()
	typed := 0
	for _, e := range b.mem.Events() {
		if e.Data["to"] == "sh" && strings.HasSuffix(e.Command, "; exit") {
			typed++
		}
	}
	if typed != 3 {
		t.Errorf("%d lines that were typed to a shell behind a port are in the log, want 3", typed)
	}
}

// A named pipe has a reader for as long as the program that opened it runs, and whoever opens it waits for the other end.
func TestNamedPipesMeet(t *testing.T) {
	b := newSeat(t)
	b.has("mkfifo /tmp/p; timeout 0.3 sh -c 'echo x > /tmp/p'; echo $?; timeout 0.3 cat /tmp/p; echo $?; timeout 0.3 sh -c 'echo x > /tmp/p'; echo $?", "124\n124\n124\n")
	for _, r := range []string{"cat /tmp/p", "head -n 1 /tmp/p", "grep x /tmp/p", "cat < /tmp/p", "sh -c 'while read l; do echo $l; done < /tmp/p'", "python3 -c 'print(open(\"/tmp/p\").read().strip())'"} {
		if s := b.run("(echo x > /tmp/p &); sleep 0.1; timeout 3 " + r); s != "x\n" {
			t.Errorf("%s: %q", r, s)
		}
	}
}

// pkill and killall ask first, as kill does: what ends of it has 143, and of -9 has 137.
func TestPkillAsksFirst(t *testing.T) {
	b := newSeat(t)
	for c, want := range map[string]string{"pkill sleep": "143", "pkill -9 sleep": "137", "killall sleep": "143", "killall -9 sleep": "137", "pkill -HUP sleep": "129"} {
		if s := b.run("sleep 100 & sleep 0.1; " + c + "; wait $! 2>/dev/null; echo $?"); !strings.HasSuffix(strings.TrimSpace(s), want) {
			t.Errorf("%s: %q, not %s", c, s, want)
		}
	}
	b.has("ssh -o StrictHostKeyChecking=no root@localhost id 2>&1 </dev/null", "Permanently added 'localhost'")
	b.has("ssh root@localhost id 2>&1 </dev/null", "Host key verification failed")
}

// To wait for callers costs a program nothing, however it does so: it is there, as the same process, long after the login
// that started it.
func TestWaitingForCallersIsFree(t *testing.T) {
	b := newSeat(t)
	b.run(`cd /tmp; cat > a.py <<'E'
import socket
s=socket.socket(); s.bind(('',4411)); s.listen(5)
while 1:
  c,a=s.accept(); c.sendall(b'py\n'); c.close()
E
cat > a.c <<'E'
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
int main(){struct sockaddr_in a;memset(&a,0,sizeof a);a.sin_family=AF_INET;a.sin_port=htons(4412);int s=socket(AF_INET,SOCK_STREAM,0);bind(s,(void*)&a,sizeof a);listen(s,5);for(;;){int c=accept(s,0,0);write(c,"cc\n",3);close(c);}}
E
gcc -o srv a.c; nohup python3 a.py >/dev/null 2>&1 & nohup ./srv >/dev/null 2>&1 & nohup nc -lk 4413 >/dev/null 2>&1 & nohup socat TCP-LISTEN:4414,fork EXEC:date >/dev/null 2>&1 & sleep 0.5; ss -tlnp | grep ':441[1-4]' | grep -o 'pid=[0-9]*' | sort > /tmp/before`)
	time.Sleep(3500 * time.Millisecond)
	b.has("ss -tlnp | grep ':441[1-4]' | grep -o 'pid=[0-9]*' | sort > /tmp/now; cat /tmp/before | wc -l; cmp /tmp/before /tmp/now && echo same; nc -N localhost 4411 </dev/null; nc -N localhost 4412 </dev/null", "4\nsame\npy\ncc\n")
}

// Only the size of a pretend file is real, and it goes through a server of the visitor's in no time.
func TestALargeFileIsServed(t *testing.T) {
	b := newSeat(t)
	const size = 9 << 30
	b.run("mkdir /srv/m")
	if err := b.d.Homes.For("198.51.100.7").As(0, 0).WriteSized("/srv/m/model.pt", []byte(strings.Repeat("weights ", 1000)), size, vfs.Made, 0o644); err != nil {
		t.Fatal(err)
	}
	b.run("cd /srv/m; python3 -m http.server 8932 >/tmp/log 2>&1 &")
	time.Sleep(500 * time.Millisecond)
	s, _ := b.in(strings.NewReader(""), 40*time.Second, "cd /tmp; curl -so a http://localhost:8932/model.pt; stat -c %s a; curl -s localhost:8932/model.pt | head -c 7; cmp <(tail -c 5000 a) <(tail -c 5000 /srv/m/model.pt) && echo; curl -so /dev/null -w '%{size_download} ' localhost:8932/model.pt; stat -c %F /dev/null; cat log")
	if want := fmt.Sprintf("%d\nweights\n%[1]d character special file\n", int64(size)); !strings.HasPrefix(s, want) || strings.Count(s, `"GET /model.pt HTTP/1.1" 200`) != 3 {
		t.Errorf("%q", s)
	}
}

type disk map[string][]byte

func (d disk) Load(k string) []byte    { return d[k] }
func (d disk) Save(k string, b []byte) { d[k] = b }

// What listened when the honeypot was stopped does so again when the visitor is back.
func TestAServerOutlivesTheHoneypot(t *testing.T) {
	b := newSeat(t)
	k := disk{}
	b.d.Homes.Keep(k)
	b.run("mkdir -p /srv/m; echo hello > /srv/m/f; cd /srv/m; nohup python3 -m http.server 8933 >/tmp/log 2>&1 & " + webUnit + "; nc -l 4406 &")
	for _, port := range []int{8933, 8931, 4406} {
		b.up(port)
	}
	b.run("pkill nc; while ss -tln | grep -q 4406; do sleep 0.1; done")
	b.d.Homes.Save()
	c := newSeat(t)
	c.d = svc.Deps{Machine: b.d.Machine, Bus: c.d.Bus, Homes: vfs.NewHomes(world.Build(b.d.Machine, testkit.Now), 16), Access: c.d.Access, Budget: c.d.Budget, Options: c.d.Options}
	c.d.Homes.Keep(k)
	c.up(8933)
	c.up(8931)
	c.has("curl -s localhost:8933/f; curl -s localhost:8931/f; systemctl is-active files; ss -tln | grep -c 4406; ps -ef | grep -c '[h]ttp.server'", "hello\nhello\nactive\n0\n2\n")
	was := c.run("pgrep -f http.serve[r]")
	time.Sleep(3 * time.Second) // for as long as it takes to use up what a login has once nobody is there
	if s := c.run("pgrep -f http.serve[r]"); s != was || s == "" {
		t.Errorf("they were %q and are %q", was, s)
	}
}

// A daemon that is started by hand, or by a unit of the visitor's, serves as the machine's own does.
func TestADaemonStartedByHandServes(t *testing.T) {
	b := newSeat(t)
	b.run("apt-get install -y redis-server nginx; systemctl stop redis-server nginx")
	b.has("redis-server --port 6380 --daemonize yes; redis-cli -p 6380 set k v; redis-cli -p 6380 get k; ss -tlnp | grep 6380; ps -ef", "OK\nv\n", `0.0.0.0:6380`, `users:(("redis-server",pid=`, " redis-server *:6380\n")
	b.has("nohup redis-server --port 6381 >/tmp/log 2>&1 & sleep 0.3; redis-cli -p 6381 ping; cat /tmp/log", "PONG\n", "port=6381.\n", "* Ready to accept connections tcp\n")
	b.has("redis-server --port 6380", "bind: Address already in use\n")
	b.has("pkill -f '[r]edis-server .:6380'; sleep 0.1; redis-cli -p 6380 ping", "Connection refused")
	b.has("/usr/sbin/sshd -p 2022; echo $?; timeout 1 nc localhost 2022 < /dev/null; ps -ef; /usr/sbin/sshd -p 22; /usr/sbin/sshd -T", "0\nSSH-2.0-OpenSSH_", "sshd: /usr/sbin/sshd -p 2022 [listener]", "Bind to port 22 on 0.0.0.0 failed: Address already in use.", "\npasswordauthentication yes\n")
	b.has("nginx; mkdir -p /var/www/html; echo mine > /var/www/html/a.txt; curl -s localhost/a.txt; curl -s localhost; curl -sI localhost/b; nginx -s stop; sleep 0.1; curl -sS localhost", "mine\n<!DOCTYPE html>", "404 Not Found", "Couldn't connect")
	b.run(`printf '[Service]\nExecStart=/usr/sbin/sshd -D -p 2023\n' > /etc/systemd/system/door.service; systemctl start door`)
	time.Sleep(300 * time.Millisecond)
	b.has("systemctl is-active door; timeout 1 nc localhost 2023 < /dev/null", "active\nSSH-2.0-OpenSSH_")
}

// PHP's own web server runs the pages that a visitor wrote, a shell among them, and what is typed to that is recorded.
func TestPHPServesPages(t *testing.T) {
	b := newSeat(t)
	b.run(`apt-get install -y php-cli; mkdir -p /srv/w; cd /srv/w; echo '<?php echo 6*7; ?>' > index.php; echo '<?php system($_REQUEST["c"]); ?>' > s.php; echo '<?php phpinfo();' > i.php; echo plain > f.txt; echo 'not to be seen' > ../g.txt`)
	b.run("cd /srv/w; nohup php -S 0.0.0.0:9003 >/tmp/log 2>&1 &")
	time.Sleep(300 * time.Millisecond)
	b.has("curl -si localhost:9003/; echo; curl -s localhost:9003/f.txt; curl -s 'localhost:9003/s.php?c=id'; curl -s -d 'c=uname -s' localhost:9003/s.php; curl -so /dev/null -w '%{http_code}\n' --path-as-is localhost:9003/../g.txt; ss -tlnp",
		"HTTP/1.1 200 OK\r\nHost: localhost:9003\r\n", "\r\nX-Powered-By: PHP/8.3.6\r\n", "\r\n\r\n42\nplain\nuid=0(root)", "Linux\n404\n", `users:(("php",pid=`)
	b.has("curl -s localhost:9003/i.php", "<h1 class=\"p\">PHP Version 8.3.6</h1>", "Built-in HTTP server", "/srv/w/i.php")
	b.has("sleep 0.2; cat /tmp/log; php -S 0.0.0.0:9003", "PHP 8.3.6 Development Server (http://0.0.0.0:9003) started\n", " [200]: GET /s.php?c=id\n", "(reason: Address already in use)")
	b.stop()
	for _, e := range b.mem.Events() {
		if e.Command == "uname -s" && e.Data["to"] == "php" {
			return
		}
	}
	t.Error("the command that the page was given is not in the log")
}

// The port that Docker publishes leads to what the container's program listens on.
func TestAContainerServes(t *testing.T) {
	b := newSeat(t)
	b.run("mkdir -p /srv/w; echo hey > /srv/w/f; docker run -d --name w -p 9001:9000 -v /srv/w:/srv python:3 python3 -u -m http.server 9000 -d /srv; docker run -d --name n -p 9002:80 nginx; docker run -d --name r -p 9004:6379 redis; docker run -d -p 9005:80 alpine sleep 1000")
	time.Sleep(700 * time.Millisecond)
	b.has("curl -s localhost:9001/f; docker exec w curl -s localhost:9000/f; docker exec w cat /proc/net/tcp; docker logs w; ss -tlnp | grep 9001", "hey\nhey\n", "0: 00000000:2328 ", `172.17.0.1 - - [`, "0.0.0.0:9001", "[::]:9001", `users:(("docker-proxy",pid=`)
	b.has("curl -sI localhost:9002; docker exec n sh -c 'echo mine > /usr/share/nginx/html/a.txt'; curl -s localhost:9002/a.txt; printf 'PING\\r\\n' | nc -q1 localhost 9004; curl -sS localhost:9005; docker rm -f w; curl -sS localhost:9001", "Server: nginx/1.", "\r\n\r\nmine\n+PONG\r\n", "Empty reply", "Couldn't connect")
	b.has("nohup python3 -m http.server 8931 >/dev/null 2>&1 & sleep 1.5; grep :22E3 /proc/net/tcp", " 00000000:22E3 00000000:0000 0A ")
}
