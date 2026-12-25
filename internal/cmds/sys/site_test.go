package sys

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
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
	b.has("dig @"+git.Name+" x."+m.Domain, "connection refused")
	b.has("nmap "+head.Name, "5432/tcp open  postgresql", "MAC Address: "+strings.ToUpper(head.MAC))
	b.has("nmap -p 22,443 --open -oG - "+head.Name+" "+git.Name, "("+git.Name+")\tPorts: 22/open/tcp//ssh///, 443/open/tcp//https///")
	b.has("nmap -p6443 "+m.Gateway.String()+"/24 | grep -c 'report for'", "12\n")
	b.has("curl -s http://mlflow."+m.Domain+":5000/version; echo; curl -sk https://"+head.Name+":6443/version", "\"gitVersion\"")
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
	b.has("scp -o StrictHostKeyChecking=no "+strings.Replace(key, who+"@", "", 1)+who+"@"+p[0].Name+":x /tmp/got 2>&1; cat /tmp/got", "mine\n")
	b.has("echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPlaceholderPlaceholderPlaceholderPlaceholde x' | "+ssh+key+p[world.Bastion].Name+" 'cat >> .ssh/authorized_keys; tail -c3 .ssh/authorized_keys' 2>/dev/null", " x\n")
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
