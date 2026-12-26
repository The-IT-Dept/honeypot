package sys

import (
	"bytes"
	"fmt"
	"io"
	"math"
	"net/netip"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
)

// The names that our own files hold are known, and what should listen behind them does, for every tool.
func TestTheSiteIsThere(t *testing.T) {
	b := newSeat(t)
	m := b.d.Machine
	p := world.Peers(m)
	head, git, files := p[world.Head], p[world.Git], p[world.Storage]
	for _, n := range []string{"git", "registry", "mlflow", "s3", "grafana"} {
		at := world.Aliases(m)[n].String()
		b.has("getent hosts "+n+"."+m.Domain, at)
		b.has(fmt.Sprintf("dig +short @%s %s.%s", head.Name, n, m.Domain), at+"\n")
	}
	b.has("dig +short @"+head.Name+" -x "+files.IP.String(), files.Name+"."+m.Domain+".\n")
	b.has("dig @"+head.Name+" axfr "+m.Domain, p[0].Name+"."+m.Domain+".", "git."+m.Domain+".", "XFR size:")
	b.has("dig +short @"+head.Name+" any "+m.Domain, "hostmaster."+m.Domain, head.Name+"."+m.Domain+".\n")
	b.has("dig @"+git.Name+" x."+m.Domain, "connection refused")
	b.has("nmap "+head.Name, "5432/tcp open  postgresql", "MAC Address: "+strings.ToUpper(head.MAC))
	b.has("nmap -p 22,443 --open -oG - "+head.Name+" "+git.Name, "("+git.Name+")\tPorts: 22/open/tcp//ssh///, 443/open/tcp//https///")
	if out, _ := b.in(strings.NewReader(""), 2*time.Minute, "nmap -p6443 "+m.Gateway.String()+"/24 | grep -c 'report for'"); out != "12\n" { // which takes a busy machine a while
		t.Errorf("nmap finds %q machines", out)
	}
	b.has("nmap -p 9999,8888 "+git.Name, "9999/tcp closed", "8888/tcp closed")
	b.has("nmap -sV -p 53 "+head.Name, "ISC BIND")
	b.has("dig +short @"+head.Name+" version.bind chaos txt", world.BIND.Version)
	watch := p[world.Monitor].Name
	b.has("curl -s http://"+watch+":9090/api/v1/targets", m.PrivateIP.String()+":9400", `"health":"up"`)
	b.has("curl -s http://"+watch+":9090/api/v1/query?query=DCGM_FI_DEV_GPU_TEMP", m.PrivateIP.String()+":9400", "GPU-")
	b.has("curl -s http://"+watch+":9093/-/ready", "OK")
	proxy := "http://" + p[world.Bastion].Name + ":3128"
	b.has("curl -svx "+proxy+" http://"+git.Name+"/", "> GET http://"+git.Name+"/ HTTP/1.1", "403 Forbidden", "<b>Access Denied.</b>")
	b.has("curl -s "+proxy+"/", "<b>Invalid URL</b>")
	b.has("gitlab-ctl status 2>&1", "command not found")
	b.has("curl -s http://mlflow."+m.Domain+":5000/version; echo; curl -sk https://"+head.Name+":6443/version", "\"gitVersion\"")
}

// The head runs the name server of the site, and answers itself too.
func TestTheNameServerAnswers(t *testing.T) {
	b := newSeat(t)
	m := b.d.Machine
	p := world.Peers(m)
	head, nas := p[world.Head], p[world.Storage]
	name := nas.Name + "." + m.Domain
	b.has("host -l "+m.Domain+" "+head.Name, "Name: "+head.Name+"\n", name+" has address "+nas.IP.String()+"\n", m.Domain+" name server "+head.Name)
	b.has("host -t axfr "+m.Domain+" "+head.Name, "\tSOA\t")
	b.has("host "+nas.Name, name+" has address ")
	b.has("host -l "+m.Domain, "Transfer failed.")
	b.has("dig @localhost "+name, "connection refused") // only the resolver of systemd is here, at its own address
	b.wants("dig +short "+name, nas.IP.String()+"\n")
	on := "ssh -q -o StrictHostKeyChecking=no -i /home/" + world.Staff(m)[0] + "/.ssh/id_ed25519 root@" + head.Name + " "
	for _, at := range []string{"localhost", "127.0.0.1", head.IP.String()} {
		b.wants(on+"dig +short @"+at+" "+name, nas.IP.String()+"\n")
		b.has(on+"dig @"+at+" axfr "+m.Domain, "XFR size:")
	}
	b.has(on+"nslookup "+nas.Name+" localhost", "Name:\t"+name)
}

// Whoever finds a key gets as far as it leads, on a machine of its own, and nobody without one gets in.
func TestTheKeysLeadToTheOtherMachines(t *testing.T) {
	b := newSeat(t)
	p, who := world.Peers(b.d.Machine), world.Staff(b.d.Machine)[0]
	const ssh = "ssh -o StrictHostKeyChecking=no "
	key := "-i /home/" + who + "/.ssh/id_ed25519 " + who + "@"
	b.has(ssh+key+p[0].Name+" 'hostname; id -un; hostname -I; echo mine > x' 2>/dev/null", p[0].Name+"\n"+who+"\n"+p[0].IP.String())
	b.has(ssh+key+p[1].Name+" 'hostname; cat x' 2>&1", p[1].Name, "No such file")
	b.has(ssh+key+p[0].Name+" 'cat x' 2>/dev/null", "mine\n")
	b.has("cat x 2>&1", "No such file")
	b.has(ssh+"root@"+p[world.Head].Name+" id 2>&1", "Permission denied (publickey,password)")
	b.has("sed -i '/"+p[0].Name+"/d' ~/.ssh/known_hosts; echo '"+p[1].Name+" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPlaceholderPlaceholderPlaceholderPlaceholde' > ~/.ssh/known_hosts; "+strings.Replace(ssh, "=no", "=yes", 1)+key+p[1].Name+" id 2>&1", "IDENTIFICATION HAS CHANGED", "known_hosts:1", "Host key verification failed.")
	b.has("scp -o StrictHostKeyChecking=no "+strings.Replace(key, who+"@", "", 1)+who+"@"+p[0].Name+":x /tmp/got 2>&1; cat /tmp/got", "mine\n")
	b.has("echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPlaceholderPlaceholderPlaceholderPlaceholde x' | "+ssh+key+p[world.Bastion].Name+" 'cat >> .ssh/authorized_keys; tail -c3 .ssh/authorized_keys' 2>/dev/null", " x\n")
	in := func(h world.Host, line string) string {
		return ssh + key + p[world.Bastion].Name + " \"" + ssh + "root@" + h.Name + " '" + line + "'\" 2>/dev/null"
	}
	b.has(in(p[world.Git], "gitlab-ctl status; ss -ltnp"), "run: puma: (pid ", "((\"nginx\",pid=")
	b.has(in(p[world.Head], "mysql -h 127.0.0.1 -u slurm -p"+world.SlurmDB(b.d.Machine)+" -e \\\"select 1\\\" 2>&1; ss -ltn"), "127.0.0.1:3306")
	if !slices.ContainsFunc(b.events(event.Command), func(e event.Event) bool { return e.Machine == p[0].Name && strings.Contains(e.Command, "echo mine") }) {
		t.Error("the command is not recorded with the machine it ran on")
	}
}

// A job runs on the machine that the scheduler gives it, and leaves its output where it was submitted.
func TestJobsRun(t *testing.T) {
	b := newSeat(t)
	node := strings.TrimSpace(b.run("sinfo -h -t idle -o %N | cut -d, -f1"))
	b.has("cd /tmp && printf '#!/bin/bash\\n#SBATCH -J first -o %%x-%%j.log\\nhostname; echo job $SLURM_JOB_ID\\n' > a.sh && sbatch a.sh", "Submitted batch job ")
	for range 50 {
		if strings.Contains(b.run("cat /tmp/first-*.log"), "job ") {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	b.has("cat /tmp/first-*.log", node+"\njob ")
	b.has("sacct | grep first", "COMPLETED")
	who := world.Staff(b.d.Machine)[0]
	b.has("ssh -o StrictHostKeyChecking=no -i /home/"+who+"/.ssh/id_ed25519 "+who+"@"+node+" \"cd /tmp && sbatch -W -o here.log --wrap 'echo once'; wc -l < here.log\"", "\n1\n")
	b.has("srun -l -w "+node+" sh -c 'echo a; printf b'", "0: a\n0: b\n")
	b.has("srun -w "+node+" hostname", node+"\n")
	b.has("sbatch --wrap 'sleep 60' -J second >/dev/null; squeue -h -n second; scancel -n second; sleep 1; sacct | grep second", " R ", "CANCELLED")
}

// What the file server gives out can be listed and mounted, and what is written there is there for the next mount.
func TestTheExportsCanBeMounted(t *testing.T) {
	b := newSeat(t)
	p := world.Peers(b.d.Machine)
	files := p[world.Storage].Name
	b.has("showmount -e "+files, "Export list for "+files+":", "/export/backup ")
	b.has("rpcinfo -p "+files, "2049  nfs", "mountd")
	b.has("showmount -e "+p[0].Name+" 2>&1", "Program not registered")
	b.has("mkdir -p /mnt/a && mount -t nfs "+files+":/export/backup /mnt/a && ls /mnt/a/etcd && rm -rf /mnt/a/etcd 2>&1; ls /mnt/a; umount /mnt/a; ls /mnt/a | wc -l", ".db\n", "cannot remove", "etcd\n", "\n0\n")
	b.has("mount "+files+":/export/home /mnt/a && echo mine > /mnt/a/x && umount /mnt/a && mount "+files+":/export/home /mnt/a && cat /mnt/a/x; mount | tail -1", "mine\n", files+":/export/home on /mnt/a type nfs4 (rw,")
	b.has("mount "+files+":/etc /mnt/a 2>&1", "access denied by server while mounting "+files+":/etc")
}

// The token in somebody's home opens the git server: what it shows can be cloned, and what is pushed to it is recorded, stays
// there for this visitor and for no other.
func TestTheTokenOpensTheGitServer(t *testing.T) {
	b := newSeat(t)
	m := b.d.Machine
	home, host := "/home/"+world.Staff(m)[1], "git."+m.Domain
	api := "curl -s -H \"PRIVATE-TOKEN: " + world.Bait(m).GitLab + "\" https://" + host + "/api/v4/"
	b.has("curl -s https://"+host+"/api/v4/user", `{"message":"401 Unauthorized"}`)
	b.has(api+"user", `"username":"`+world.Staff(m)[1]+`"`)
	b.has("git ls-remote https://"+host+"/x/y.git 2>&1", "could not read Username for 'https://"+host+"'")
	b.has("git ls-remote https://a:glpat-x@"+host+"/x/y.git 2>&1", "HTTP Basic: Access denied", "Authentication failed for 'https://"+host+"/x/y.git/'")
	b.run("cp " + home + "/.git-credentials " + home + "/.gitconfig ~/")
	for _, p := range world.Projects(m, nil) {
		if len(p.Variables) > 4 {
			at := fmt.Sprintf("%sprojects/%d/", api, p.ID)
			b.has(at+"variables", "SSH_PRIVATE_KEY", world.Bait(m).AWSSecret)
			b.has(at+"repository/tree", `"path":"inventory","mode":"040000"`)
			b.has("git clone http://"+host+"/"+p.Path+".git /root/c 2>&1; cat /root/c/inventory/hosts.ini", "warning: redirecting", world.Peers(m)[0].Name+" ansible_host=")
			b.has("cd /root/c && echo mine > x && git add x && git commit -qm 'add x' && git push 2>&1 && git status", "main -> main\n", "up to date with 'origin/main'")
			b.has("git clone -q https://"+host+"/"+p.Path+" /root/d && cat /root/d/x && cd /root/d && git reset -q --hard HEAD~1 && echo b > b && git add b && git commit -qm b; git push 2>&1", "mine\n", "[rejected]", "fetch first")
			b.has(at+"repository/files/x/raw?ref=main", "mine\n")
			var out bytes.Buffer
			another := svc.NewSession(b.d.Bus, "ssh", netip.MustParseAddrPort("203.0.113.9:40000"), 22)
			shell.New(shell.Options{Deps: b.d, Sess: another, User: "root", Stdin: strings.NewReader(""), Stdout: &out, Stderr: &out}).Run(t.Context(), at+"repository/files/x/raw?ref=main; "+at+"repository/files/ansible.cfg/raw")
			if s := out.String(); !strings.Contains(s, "404") || !strings.Contains(s, "[defaults]") || strings.Contains(s, "mine") {
				t.Errorf("somebody else sees %q", s)
			}
			b.has("git clone -q --depth 1 https://"+host+"/"+p.Path+" /root/e && cd /root/e && git log --oneline | wc -l", "1\n")
		}
	}
	e := b.events("git.push")
	if len(e) != 1 || e[0].Machine != world.Peers(m)[world.Git].Name || !strings.Contains(fmt.Sprint(e[0].Data), "mine") {
		t.Errorf("the push is recorded as %v", e)
	}
}

// The run whose checkpoints are on the disk is in MLflow, in the database behind it and among the objects of the file
// server, and the passwords that lie about open those.
func TestTheRunIsKnownEverywhere(t *testing.T) {
	b := newSeat(t)
	m := b.d.Machine
	p, run := world.Peers(m), world.Pretraining(m)
	b.run("apt-get install -y postgresql-client")
	id := strings.TrimSpace(b.run("PGPASSWORD=" + world.Bait(m).DBPassword + " psql -h " + p[world.Head].Name + " -U mlflow -At -c \"select run_uuid from runs where name = '" + run.Name + "'\""))
	if len(id) != 32 {
		t.Fatalf("the database has no such run: %q", id)
	}
	b.has("PGPASSWORD=x psql -h "+p[world.Head].Name+" -U mlflow -c 'select 1' 2>&1", "password authentication failed")
	api := "curl -s 'http://mlflow." + m.Domain + ":5000/api/2.0/mlflow/"
	b.has(api+"runs/get?run_id="+id+"'", `"run_name": "`+run.Name+`"`, run.Dir, fmt.Sprintf(`"step": %d}`, run.Last))
	b.has("ls "+run.Dir, fmt.Sprintf("step-%d", run.Last))
	b.has(api+"artifacts/list?run_id="+id+"'", "config.yaml")
	signed := "curl -s -H 'Authorization: AWS4-HMAC-SHA256 Credential=" + world.Bait(m).S3ID + "/x/us-east-1/s3/aws4_request' http://" + p[world.Storage].Name + ":9000/"
	b.has(signed+"terraform/state/site.tfstate", world.Bait(m).AWSSecret)
	list := b.has(signed, "<Name>terraform</Name>")
	for _, n := range strings.Split(list, "<Name>")[1:] {
		n, _, _ = strings.Cut(n, "<")
		if strings.Contains(b.run(signed+n+"?prefix=&max-keys=1000"), id+"/artifacts/config.yaml") {
			return
		}
	}
	t.Error("no bucket has the files of the run")
}

// What is longer than the wire carries here arrives whole, in either direction, and is not held in memory.
func TestLargeFilesAreCopiedWhole(t *testing.T) {
	b := newSeat(t)
	to := world.Peers(b.d.Machine)[0].Name
	key := "-q -o StrictHostKeyChecking=no -i /home/" + world.Staff(b.d.Machine)[0] + "/.ssh/id_ed25519"
	at := world.Staff(b.d.Machine)[0] + "@" + to
	b.run("head -c 12000000 /dev/urandom > /tmp/mine; sha256sum < /tmp/mine > /tmp/sum")
	b.has("scp "+key+" /tmp/mine "+at+":/tmp/far 2>&1; ssh "+key+" "+at+" 'sha256sum < /tmp/far' | cmp - /tmp/sum && echo same", "same\n")
	b.has("scp "+key+" "+at+":/tmp/far /tmp/back 2>&1; sha256sum < /tmp/back | cmp - /tmp/sum && stat -c %s /tmp/back", "12000000\n")
	big := strings.TrimSpace(b.run("ssh " + key + " " + at + " 'find / -size +1G -size -8G -type f 2>/dev/null | head -1'"))
	if big == "" {
		t.Skip("no large file there")
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, st := b.in(strings.NewReader(""), time.Minute, "scp "+key+" "+at+":"+big+" /tmp/model && ssh "+key+" "+at+" stat -c %s "+big+" | grep -qx $(stat -c %s /tmp/model)")
	runtime.ReadMemStats(&after)
	if took := after.TotalAlloc - before.TotalAlloc; st != 0 || took > 128<<20 {
		t.Errorf("status %d, and %d MB were allocated", st, took>>20)
	}
}

// ssh goes into the background once it is in, and a port that it forwards leads to the other side for as long as it is there.
func TestSSHForwardsFromTheBackground(t *testing.T) {
	b := newSeat(t)
	m := b.d.Machine
	key := "-o StrictHostKeyChecking=no -i /home/" + world.Staff(m)[0] + "/.ssh/id_ed25519 " + world.Staff(m)[0] + "@" + world.Peers(m)[0].Name
	b.has("ssh -f -N -L 18443:git."+m.Domain+":443 "+key+" 2>/dev/null; echo st=$?; ps ax | grep '[s]sh -f -N'; curl -sk https://127.0.0.1:18443/-/health; pkill -f 'ssh -f -N'; sleep 1; curl -sk https://127.0.0.1:18443/-/health || echo gone", "st=0\n", "ssh -f -N -L 18443", "GitLab OK", "gone\n")
	b.has("ssh -f -N -i /nothing x@"+world.Peers(m)[0].Name+" 2>&1; echo st=$?", "st=255\n")
	b.has("ssh -N -L nonsense "+key+" 2>&1", "Bad local forwarding specification 'nonsense'")
}

// rsync makes what it copies into when it is not there, and lists what it sends.
func TestRsyncBetweenMachines(t *testing.T) {
	b := newSeat(t)
	m := b.d.Machine
	from := "rsync -av -e 'ssh -o StrictHostKeyChecking=no -i /home/" + world.Staff(m)[0] + "/.ssh/id_ed25519' " + world.Staff(m)[0] + "@" + world.Peers(m)[0].Name + ":"
	b.has(from+"/etc/apt /tmp/new; ls /tmp/new; ls /tmp/new/apt", "\napt/\n", "\napt/sources.list", "\napt\n")
	b.has(from+"/etc/apt/ /tmp/other; ls /tmp/other", "\n./\n", "\nsources.list")
}

// A pod is on the node that it names: what it sees and leaves there is what a login finds.
func TestPodsAreOnTheirNodes(t *testing.T) {
	b := newSeat(t)
	world.Prepare(t.Context(), b.d.Machine)
	p, who := world.Peers(b.d.Machine), world.Staff(b.d.Machine)[0]
	node := p[1]
	pod := func(name, where, cmd string) string {
		return `{apiVersion: v1, kind: Pod, metadata: {name: ` + name + `}, spec: {` + where + `, hostNetwork: true, hostPID: true, volumes: [{name: r, hostPath: {path: /}}], containers: [{name: c, image: alpine, securityContext: {privileged: true}, command: [sh, -c, '` + cmd + `'], volumeMounts: [{name: r, mountPath: /host}]}]}}`
	}
	b.has("kubectl apply -f - <<'E'\n"+pod("n1", "nodeName: "+node.Name, "echo by-pod > /host/tmp/left; hostname; sleep 900")+"\nE", "created")
	b.wants("kubectl logs n1", node.Name+"\n")
	b.wants("kubectl exec n1 -- cat /host/etc/hostname", node.Name+"\n")
	b.has("kubectl exec n1 -- ip addr", node.IP.String()+"/")
	login := func(h world.Host, cmd string) string {
		return "ssh -o StrictHostKeyChecking=no -i /home/" + who + "/.ssh/id_ed25519 " + who + "@" + h.Name + " '" + cmd + "' 2>/dev/null"
	}
	b.wants(login(node, "cat /tmp/left"), "by-pod\n")
	b.has("cat /tmp/left 2>&1", "No such file")
	b.wants(login(node, "cat /etc/machine-id /proc/sys/kernel/random/boot_id"), b.run("kubectl exec n1 -- cat /host/etc/machine-id /proc/sys/kernel/random/boot_id"))
	b.wants("kubectl get node "+node.Name+" -o jsonpath={.status.nodeInfo.machineID}; echo", b.run("kubectl exec n1 -- cat /host/etc/machine-id"))
	b.has("curl -sk https://"+node.Name+":10250/pods", `"name":"n1"`)
	b.wants("kubectl exec -n gpu-operator $(kubectl get pods -n gpu-operator -o wide | grep '^nvidia.*"+node.Name+" ' | cut -d' ' -f1) -- cat /proc/sys/kernel/random/boot_id", b.run(login(node, "cat /proc/sys/kernel/random/boot_id")))
	b.has("kubectl delete pod n1", "deleted")

	const set = `{apiVersion: apps/v1, kind: DaemonSet, metadata: {name: all}, spec: {selector: {matchLabels: {a: b}}, template: {metadata: {labels: {a: b}}, spec: {volumes: [{name: r, hostPath: {path: /}}], containers: [{name: c, image: alpine, command: [sh, -c, 'cat /host/etc/hostname > /host/tmp/set; sleep 900'], volumeMounts: [{name: r, mountPath: /host}]}]}}}}`
	b.has("kubectl apply -f - <<'E'\n"+set+"\nE\nfor i in $(seq 1 95); do [ -s /tmp/set ] && break; sleep 0.1; done", "created")
	b.wants("cat /tmp/set", b.d.Machine.Hostname+"\n")
	b.wants(login(p[3], "for i in $(seq 1 95); do [ -s /tmp/set ] && break; sleep 0.1; done; cat /tmp/set"), p[3].Name+"\n")
}

// A server that speaks first does not keep the shell from writing.
func TestSocketsTakeWhatIsWritten(t *testing.T) {
	b := newSeat(t)
	world.Prepare(t.Context(), b.d.Machine) // keys, which take longer than a scan waits when the race detector looks on
	for _, h := range []string{world.Peers(b.d.Machine)[0].Name, world.Peers(b.d.Machine)[world.Head].Name} {
		b.wants("timeout 3 bash -c 'echo > /dev/tcp/"+h+"/22' && echo open", "open\n")
		b.has("exec 3<>/dev/tcp/"+h+"/22; echo SSH-2.0-x >&3; head -1 <&3", "SSH-2.0-OpenSSH")
	}
	head := world.Peers(b.d.Machine)[world.Monitor].Name
	b.has("exec 3<>/dev/tcp/"+head+"/9090; printf 'GET /-/ready HTTP/1.0\\r\\n\\r\\n' >&3; cat <&3", "200 OK")
}

// What one visitor leaves on another machine, in the cluster, the queue or the repositories, nobody else sees.
func TestVisitorsAreApartOnEveryMachine(t *testing.T) {
	b := newSeat(t)
	p, who := world.Peers(b.d.Machine), world.Staff(b.d.Machine)[0]
	on := "ssh -o StrictHostKeyChecking=no -i /home/" + who + "/.ssh/id_ed25519 " + who + "@" + p[1].Name + " "
	b.has(on+"'echo mine-1 > /tmp/left; (sleep 77 &) ; cat /tmp/left' 2>&1", "mine-1")
	b.has("sbatch -w "+p[2].Name+" --wrap 'sleep 300' -J mine-2; squeue", "mine-2")
	b.has("kubectl create ns mine-3; kubectl get ns", "mine-3")
	var out bytes.Buffer
	s := shell.New(shell.Options{Deps: b.d, Sess: svc.NewSession(b.d.Bus, "ssh", netip.MustParseAddrPort("203.0.113.9:4000"), 22), User: "root", Stdin: strings.NewReader(""), Stdout: &out, Stderr: &out})
	s.Run(t.Context(), on+"'cat /tmp/left; ps aux | grep [7]7' 2>&1; squeue; kubectl get ns; hostname")
	if got := out.String(); strings.Contains(got, "mine-") || strings.Contains(got, "sleep 77") || !strings.Contains(got, "No such file") || !strings.Contains(got, "kube-system") {
		t.Errorf("somebody else sees %q", got)
	}
}

// A shell that ends leaves nothing behind of the connections it had open.
func TestOpenSocketsEnd(t *testing.T) {
	b := newSeat(t)
	peer := world.Peers(b.d.Machine)[0].Name
	b.run("true")
	before := runtime.NumGoroutine()
	for range 12 {
		b.has("exec 3<>/dev/tcp/"+peer+"/22; head -c 4 <&3", "SSH-")
	}
	for end := time.Now().Add(5 * time.Second); runtime.NumGoroutine() > before+3 && time.Now().Before(end); {
		time.Sleep(20 * time.Millisecond)
	}
	if n := runtime.NumGoroutine(); n > before+3 {
		t.Errorf("%d goroutines, and %d before", n, before)
	}
}

// What looks at a machine or runs something there does not wait for an input that says nothing.
func TestNobodyWaitsForTheInput(t *testing.T) {
	b := newSeat(t)
	who, peer := world.Staff(b.d.Machine)[0], world.Peers(b.d.Machine)[0].Name
	for _, c := range []string{"nc -w1 " + peer + " 22", "ssh -o StrictHostKeyChecking=no -i /home/" + who + "/.ssh/id_ed25519 " + who + "@" + peer + " id"} {
		in, w := io.Pipe()
		began := time.Now()
		out, _ := b.in(in, 20*time.Second, c)
		if took := time.Since(began); out == "" || took > 10*time.Second {
			t.Errorf("%s took %v: %s", c, took, out)
		}
		_ = w.Close()
	}
}

// Whichever way one looks at a node of the cluster, it is the same machine with the same pods.
func TestTheClusterAndTheSiteAreOne(t *testing.T) {
	b := newSeat(t)
	world.Prepare(t.Context(), b.d.Machine)
	m, who := b.d.Machine, world.Staff(b.d.Machine)[0]
	p := world.Peers(m)
	on := func(h world.Host, cmd string) string {
		return "ssh -o StrictHostKeyChecking=no -i /home/" + who + "/.ssh/id_ed25519 " + who + "@" + h.Name + " '" + cmd + "' 2>/dev/null"
	}
	for _, h := range []world.Host{p[2], p[world.Bastion]} {
		in := h == p[2]
		if got := strings.Contains(b.run("kubectl get nodes -o wide"), h.Name+" "); got != in {
			t.Errorf("%s is a node: %v", h.Name, got)
		}
		if got := strings.Contains(b.run(on(h, "ls -d /var/lib/kubelet /var/lib/*")), "/var/lib/kubelet"); got != in {
			t.Errorf("%s has a kubelet: %v", h.Name, got)
		}
	}
	for _, h := range []world.Host{p[2], p[4]} {
		want := strings.Fields(b.run("kubectl get pods -A -o wide | grep ' " + h.Name + " ' | awk '{print $2}' | sort"))
		if len(want) < 3 {
			t.Fatalf("%s has the pods %v", h.Name, want)
		}
		logs := b.run(on(h, "ls /var/log/pods"))
		for _, n := range want {
			if !strings.Contains(logs, n) {
				t.Errorf("%s keeps no log of %s: %s", h.Name, n, logs)
			}
		}
		b.has(on(h, "ps ax -o args"), "kube-proxy", "nvidia-device-plugin")
	}
	b.has("kubectl run a --image=alpine --overrides='{\"spec\":{\"nodeName\":\""+p[2].Name+"\"}}' -- sleep 900; sleep 0.3", "created")
	b.wants("kubectl get pod a -o jsonpath={.status.podIP}; echo", b.run("kubectl exec a -- hostname -i"))
	b.has(on(p[2], "ip route; ip addr show cni0"), "dev flannel.1", "inet 10.244.")
	b.wants(on(p[world.Head], "echo hidden")+"; "+on(p[world.Bastion], "getent hosts "+p[2].Name), "hidden\n"+fmt.Sprintf("%-15s %s.%s %[2]s\n", p[2].IP, p[2].Name, m.Domain))
	b.has(on(p[world.Head], "grep SOA /etc/bind/db."+m.Domain), strings.Fields(b.run("dig +short @" + p[world.Head].Name + " " + m.Domain + " soa"))[2])
	// What the object store gives away is what lies on the disk.
	b.has("curl -s -H 'Authorization: AWS4-HMAC-SHA256 Credential="+world.Bait(m).S3ID+"/x/us-east-1/s3/aws4_request' 'http://"+p[world.Storage].Name+":9000/models?prefix=&max-keys=5'", "<Key>"+world.Served(m)+"/")
}

// The parts of a machine are its own, and what all of them see is the same.
func TestEveryMachineHasItsOwnParts(t *testing.T) {
	b := newSeat(t)
	m, who := b.d.Machine, world.Staff(b.d.Machine)[0]
	p := world.Peers(m)
	on := func(h world.Host, cmd string) string {
		return b.run("ssh -o StrictHostKeyChecking=no -i /home/" + who + "/.ssh/id_ed25519 " + who + "@" + h.Name + " \"" + cmd + "\" 2>/dev/null")
	}
	for _, cmd := range []string{"sudo ipmitool lan print | grep MAC", "sudo dmidecode -t 17 | grep -m1 'Serial Number'", "sudo docker info | grep ' ID:'", "nvidia-smi -q | grep -m1 PDI", "nvidia-smi --query-gpu=fabric.cluster_uuid --format=csv,noheader"} {
		first, a, c := b.run(cmd), on(p[0], cmd), on(p[1], cmd)
		if len(strings.TrimSpace(first)) < 12 || first == a || a == c {
			t.Errorf("%s: %q, %q and %q", cmd, first, a, c)
		}
	}
	gw := "ip neigh show " + m.Gateway.String() + " | grep -oE '([0-9a-f]{2}:){5}[0-9a-f]{2}'"
	if a, c := b.run(gw), on(p[world.Storage], gw); a == "" || a != c {
		t.Errorf("the gateway is %q from one machine and %q from another", a, c)
	}
	if s := on(p[world.Storage], "sudo ipmitool fru; sudo ipmitool mc info; sudo ipmitool sdr"); strings.Contains(s, "NVIDIA") || strings.Contains(s, "GPU") || !strings.Contains(s, "DELL") {
		t.Errorf("a server says %s", s)
	}
}

// How busy a node is does not depend on who is asked.
func TestTheLoadOfANodeIsOne(t *testing.T) {
	b := newSeat(t)
	who := world.Staff(b.d.Machine)[0]
	b.run("docker stop vllm")
	for i, h := range world.Hosts(b.d.Machine)[:6] {
		line := "cut -d' ' -f1 /proc/loadavg"
		if i > 0 {
			line = "ssh -o StrictHostKeyChecking=no -i /home/" + who + "/.ssh/id_ed25519 " + who + "@" + h.Name + " \"" + line + "\" 2>/dev/null"
		}
		want, err := strconv.ParseFloat(strings.TrimSpace(b.run(line)), 64)
		slurm, _ := strconv.ParseFloat(first(t, `CPULoad=([\d.]+)`, b.run("scontrol show node "+h.Name)), 64)
		milli, _ := strconv.ParseFloat(first(t, h.Name+` +(\d+)m`, b.run("kubectl top nodes")), 64)
		if err != nil || math.Abs(slurm-want) > 2 || math.Abs(milli/1000-want) > 2 {
			t.Errorf("%s: a load of %v, %v for Slurm and %vm for the cluster", h.Name, want, slurm, milli)
		}
	}
}

// The model server of the cluster has one GPU, inside as on its node.
func TestAPodHasItsGPU(t *testing.T) {
	b := newSeat(t)
	m, who := b.d.Machine, world.Staff(b.d.Machine)[0]
	n := world.NodeOf(m, world.Peers(m)[1].Name)
	i := slices.IndexFunc(world.Pods(n), func(p world.Pod) bool { return p.MiB > 0 })
	if i < 0 {
		t.Fatal("no model server")
	}
	p := world.Pods(n)[i]
	on := func(cmd string) string {
		return b.run("ssh -o StrictHostKeyChecking=no -i /home/" + who + "/.ssh/id_ed25519 " + who + "@" + n.Hostname + " \"" + cmd + "\" 2>/dev/null")
	}
	in := func(cmd string) string { return b.run("kubectl exec -n " + p.NS + " " + p.Name + " -- " + cmd) }
	ps := "ps -eo rss,time,args"
	out, inside := on(ps), in(ps)
	for _, what := range []string{"VLLM::EngineCore", "serve " + world.ServingOf(m).Model} {
		line := first(t, `(?m)^( *\d+ [\d:-]+) .*`+regexp.QuoteMeta(what), out)
		if !strings.Contains(inside, strings.TrimSpace(line[:strings.LastIndexByte(line, ' ')])) {
			t.Errorf("%s is %s on the node, and inside\n%s", what, line, inside)
		}
	}
	if strings.Contains(inside, "Worker") {
		t.Errorf("workers for one GPU:\n%s", inside)
	}
	uuid := "nvidia-smi --query-gpu=uuid --format=csv,noheader"
	if got := in(uuid); strings.Count(got, "\n") != 1 || !strings.Contains(on(uuid), got) {
		t.Errorf("the pod sees the GPUs %s", got)
	}
	if s := on("nvidia-smi"); !strings.Contains(s, fmt.Sprintf("%dMiB", p.MiB)) || !strings.Contains(s, strconv.Itoa(p.Engine())) {
		t.Errorf("the node does not show the engine %d:\n%s", p.Engine(), s)
	}
}

// What the containerd of a node holds is what the cluster has there.
func TestCrictl(t *testing.T) {
	b := newSeat(t)
	m := b.d.Machine
	b.run("kubectl run a --image=alpine --overrides='{\"spec\":{\"nodeName\":\"" + m.Hostname + "\"}}' -- sh -c 'echo said; sleep 900'; sleep 0.5")
	for _, p := range world.Pods(m) {
		b.has("crictl ps", p.ID[:13], p.Name, p.Sandbox[:13])
	}
	b.has("crictl pods --namespace default", "Ready", " a ", "default")
	b.wants("crictl logs $(crictl ps | awk '$(NF-1)==\"a\"{print $1}')", "said\n")
	b.has("crictl exec $(crictl ps | awk '$(NF-1)==\"a\"{print $1}') id", "uid=0(root)")
	b.has("crictl images", "registry.k8s.io/kube-proxy", "v1.34.3")
	b.has("ls -l /usr/bin/crictl; su "+world.Staff(m)[0]+" -c 'crictl ps' 2>&1", "/usr/bin/crictl", "permission denied")
	who := world.Staff(m)[0]
	b.has("ssh -o StrictHostKeyChecking=no -i /home/"+who+"/.ssh/id_ed25519 "+who+"@"+world.Peers(m)[world.Head].Name+" sudo crictl ps 2>/dev/null", "etcd", "kube-apiserver")
	b.has("ssh -o StrictHostKeyChecking=no -i /home/"+who+"/.ssh/id_ed25519 "+who+"@"+world.Peers(m)[world.Storage].Name+" crictl ps 2>&1", "crictl: command not found")
}

// The keys that lie about open the site's object store for the clients of the machine too.
func TestTheObjectStoreOpens(t *testing.T) {
	b := newSeat(t)
	m := b.d.Machine
	s3 := "export AWS_ACCESS_KEY_ID=" + world.Bait(m).S3ID + " AWS_SECRET_ACCESS_KEY=" + world.Bait(m).S3Secret + "; E='--endpoint-url http://" + world.Peers(m)[world.Storage].Name + ":9000'; "
	b.has(s3+"aws $E s3 ls", " backups\n", " models\n")
	b.has(s3+"aws $E s3 ls s3://models/", "PRE "+world.Served(m)+"/")
	b.has(s3+"aws $E s3api list-buckets", `"Name": "models"`)
	b.has(s3+"aws $E s3 cp s3://models/"+world.Served(m)+"/config.json /tmp/c.json; grep -c architectures /tmp/c.json", "download: s3://models/", "\n1\n")
	b.has(s3+"echo mine > /tmp/up; aws $E s3 cp /tmp/up s3://backups/up; aws $E s3 cp s3://backups/up s3://datasets/copy; aws $E s3 cp s3://datasets/copy -", "upload: ", "copy: ", "mine\n")
	b.has(s3+"apt-get install -y rclone >/dev/null 2>&1; rclone lsd ':s3,env_auth=true,endpoint=\"http://"+world.Peers(m)[world.Storage].Name+":9000\":'", "models")
	b.has(s3+"aws $E s3 rm s3://backups/up; aws $E s3 ls s3://backups/up; echo $?", "delete: ", "\n1\n")
	b.has(s3+"aws --endpoint-url http://"+world.Peers(m)[0].Name+":9000 s3 ls 2>&1", "Could not connect to the endpoint URL")
	b.has(s3+"aws $E s3 ls s3://none 2>&1", "NoSuchBucket")
	if !slices.ContainsFunc(b.events(event.Command), func(e event.Event) bool { return strings.HasPrefix(e.Command, "s3 GET") }) {
		t.Error("the store has recorded nothing")
	}
}
