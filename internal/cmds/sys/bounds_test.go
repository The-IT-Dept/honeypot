package sys_test

import (
	"context"
	"io"
	"net/netip"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/testkit/bomb"
)

// typed returns what runs a line in a shell of its own, after the files that the lines read have been made.
func typed(t *testing.T) func(ctx context.Context, src string) {
	t.Helper()
	d, _, stop := testkit.Deps()
	t.Cleanup(stop)
	run := func(ctx context.Context, src string) {
		s := svc.NewSession(d.Bus, "ssh", netip.MustParseAddrPort("198.51.100.7:4000"), 22)
		shell.New(shell.Options{Deps: d, Sess: s, User: "root", Stdin: strings.NewReader(""), Stdout: io.Discard, Stderr: io.Discard}).Run(ctx, "cd /tmp; "+src)
	}
	run(t.Context(), `yes 'ab, 1' | head -c 6000000 > l; tr -d '\n' < l > w; yes | tr -d '\n' | head -c 100000 > k; seq 1 200000 > n; printf '[%.0s' $(seq 1 5000) > j; printf '{"a":[%s1]}' "$(yes 1, | head -c 90000 | tr -d '\n')" > o
{ echo 'apiVersion: v1'; echo 'kind: ConfigMap'; echo 'a0: &a0 [x,x,x,x,x,x,x,x,x,x]'; for i in $(seq 1 12); do p=$((i-1)); echo "a$i: &a$i [*a$p,*a$p,*a$p,*a$p,*a$p,*a$p,*a$p,*a$p,*a$p]"; done; } > y
(echo 'services:'; for i in $(seq 1 20000); do echo " s$i: {image: a$i}"; done) > c.yml; (echo 'a:'; yes '- {kind: Pod, metadata: {name: x}}' | head -n 90000) > p.yml`)
	return run
}

func TestCommandsAreBounded(t *testing.T) {
	run := typed(t)
	bomb.Lang{
		Values: []string{"l", "l", "w", "k", "n", "j", "o", "y", "-n", "-c", "-w", "-s", "-t", "-f", "-a", "-o", "-l", "-v", "-i", "99999999", "1", "0", "-1", ",", "''", "a", `"$(cat k)"`, "{1..100000}", "/", "'{{.}}'", "'{{range .}}{{.}}{{end}}'", "http://127.0.0.1/", "127.0.0.1", "ps", "run", "get", "list", "show", "log", "status", "-A", "all", "pods", "-h", "'[1-99999999]'"},
		Funcs:  strings.Fields("kubectl helm jq sinfo squeue sbatch scontrol sacct docker nvidia-ctk nc ncat telnet ssh scp sftp ssh-keygen socat nmap tftp ftp curl lscpu wget iptables iptables-save iptables-restore nft ufw screen tmux rsync dmesg journalctl lsmod modinfo sysctl apt apt-cache dpkg dpkg-query snap git npm lshw ip ifconfig netstat ss ping traceroute mtr dig host nslookup resolvectl df lsblk mount findmnt fdisk nvme smartctl nvidia-smi gpustat dcgmi lspci lsusb ps pstree pgrep pkill pidof top htop lsof fuser vmstat iostat systemctl service crontab psql mysql"),
		Call: func(f string, a []string) string {
			for i, x := range a {
				if strings.HasPrefix(x, "cat l | ") {
					a[i] = `"$(` + x + `)"`
				}
			}
			return "cat l | " + f + " " + strings.Join(a, " ")
		},
		Whole: func(e string) string { return "while :; do " + e + "; done" },
		Run:   run,
	}.Sweep(t, 1)
}

// heavy are command lines whose answers are far longer than they are, or never end.
func TestHeavyCommandsAreBounded(t *testing.T) {
	run := typed(t)
	for _, src := range []string{
		`kubectl apply -f y`, `docker compose -f y up`, `docker compose -f c.yml up -d; docker compose -f c.yml ps`, `kubectl apply -f p.yml`, `kubectl create configmap x --from-file=w; kubectl get cm -A -o yaml`, `kubectl get pods -A -o jsonpath='{range .items[*]}{.}{.}{.}{.}{end}'`, `kubectl get pods -A -o go-template='{{range .items}}{{printf "%99999999s" .}}{{end}}'`, `kubectl get pods -A -o custom-columns="$(printf 'A:.metadata,%.0s' {1..9999})A:.spec"`,
		`docker ps -a --format '{{printf "%99999999s" .Names}}'`, `docker ps -a --format "$(printf '{{json .}}%.0s' {1..9999})"`, `docker inspect -f '{{range .Config.Env}}{{range $.Config.Env}}{{json $}}{{end}}{{end}}' $(docker ps -qa) $(docker ps -qa)`, `docker images --format '{{range .}}{{end}}'`,
		`jq -n '[limit(10000000;repeat(1))]'`, `jq -n '"a"*1000000000'`, `jq -n 'reduce range(60) as $i (0; [.,.])'`, `jq -n '[range(1e9)]'`, `jq -n '"\(range(1e9))"'`, `jq -s . n`, `jq . j`, `jq -n '[range(3000)]|[.[] as $a|.[] as $b|.[] as $c|1]'`, `jq -Rs 'gsub("a";"bbbbbbbbbbbbbbbbbbbb")' l`, `jq -n 'def f: [f]; f'`, `jq -n '[range(99999)]|combinations(9)'`, `jq -Rs '[scan("a")]|join("bbbbbbbbbbbbbbbb")|ascii_downcase|explode|implode' w`, `jq -n '[range(9999)]|@csv,@tsv,@html,@json,@base64|.*9999'`, `jq '[paths]|tojson|fromjson' o`, `jq -n 'reduce range(40) as $i ("ab";.+.)|test("(a|b)*a{500}")'`,
		`sudo -u postgres psql -c "select x,i from (select repeat('a',16000000) x) a, generate_series(1,20000) i"`, `sudo -u postgres psql -c "select case when i=1 then repeat('a',4000000) else 'b' end, i from generate_series(1,20000) i"`, `sudo -u postgres psql -c "select repeat(chr(10),8000000), 1"`, `sudo -u postgres psql -x -c "select repeat('a',9000000) from generate_series(1,9)"`, `mysql -t -e "select repeat('a',16000000), 1 union all select 'b', 2"`, `mysql -e "select space(16000000) from information_schema.columns"`,
		`curl -s 'http://127.0.0.1/[1-99999999]'`, `curl -s "http://127.0.0.1/{$(seq -s, 1 9999)}{$(seq -s, 1 9999)}"`, `curl -s -w "$(printf '%%{json}%.0s' {1..9999})" http://127.0.0.1/`, `curl -d @w -d @w -d @w http://127.0.0.1/`, `curl -F a=@w -F b=@w http://127.0.0.1/`, `curl -H "$(cat k)" http://127.0.0.1/`, `curl -s -w "$(printf '%%{url}%.0s' {1..20000})" "http://127.0.0.1/$(cat k)"`, `wget -r -l inf -O- http://127.0.0.1/`,
		`git init r; cd r; cp ../l .; git add l; git commit -m "$(cat ../k)"; git log -p --format="$(printf '%%B%.0s' {1..9999})"`, `cd r; rev ../l > l; git diff; git diff --word-diff; git blame l`, `cd r; git log --format=%99999999H`,
		`ps -eo "$(printf 'args:99999999,%.0s' {1..999})args"`, `ps -eo pid,args:99999999`, `COLUMNS=99999999 top -b -n 99999`, `COLUMNS=999999999 ps auxf`, `stty cols 99999999; htop; nvtop`, `journalctl -n 99999999 --output=json-pretty`, `dmesg -w`, `iptables-restore < l`, `for i in $(seq 1 99999); do iptables -A INPUT -s 10.0.0.$i; done; iptables -S`, `ip addr add 10.0.0.1/8 dev lo; ip -j a`, `for i in $(seq 1 99999); do ip addr add 10.$((i/65536)).$((i/256%256)).$((i%256))/32 dev lo; done; ip a`,
		`nvidia-smi -l 0`, `nvidia-smi --query-gpu="$(printf 'name,%.0s' {1..9999})name" --format=csv`, `nmap -p- 10.0.0.0/8`, `nmap -sV -oX - "$(cat k)"`, `dig "$(cat k)" @127.0.0.1`, `for i in $(seq 1 99999); do ssh-keygen -y -f l; done`, `ssh-keygen -t rsa -b 16384 -N '' -f kk`, `openssl prime -generate -bits 99999`, `openssl speed`, `rsync -av / /tmp/all`, `scp -r / 127.0.0.1:/tmp/all`, `crontab l; crontab -l`, `systemctl list-units --all`, `sysctl -a -r '(a|b)*c{500}'`, `dpkg-query -W -f "$(printf '${Package}%.0s' {1..9999})"`, `dpkg-query -W -f '${Package;99999999}'`, `apt-get install -y $(cat n)`, `apt-cache search '(a|b)*c{500}'`, `lsof +D /`, `helm template . -f y`, `tmux new -d -s x; tmux rename-window "$(cat k)"; tmux list-windows -F "$(printf '#W%.0s' {1..20000})"`, `tmux new -d "$(cat k)"; tmux list-panes -a -F "$(printf '#{pane_pid}%.0s' {1..9999})"`, `watch -n0 kubectl get all -A`, `xargs -P9 -n1 docker run <n`, `for i in $(seq 1 99999); do docker run -d --name x$i alpine sleep 1; done`, `for i in $(seq 1 99999); do kubectl create ns x$i; done`,
	} {
		bomb.Run(t, src, func(ctx context.Context) { run(ctx, "while :; do "+src+"; done") })
	}
}
