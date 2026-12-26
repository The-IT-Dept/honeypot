package world

import (
	"embed"
	"encoding/base64"
	"fmt"
	"io/fs"
	"maps"
	"math/rand/v2"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/big"
	"github.com/the-it-dept/honeypot/internal/git"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/story"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

const bashrc = "# ~/.bashrc: executed by bash(1) for non-login shells.\n\n# If not running interactively, don't do anything\ncase $- in\n    *i*) ;;\n      *) return;;\nesac\n\nHISTCONTROL=ignoreboth\nshopt -s histappend\nHISTSIZE=1000\nHISTFILESIZE=2000\nshopt -s checkwinsize\n\nalias ll='ls -alF'\nalias la='ls -A'\nalias l='ls -CF'\n"

const profile = "# ~/.profile: executed by the command interpreter for login shells.\n\n# if running bash\nif [ -n \"$BASH_VERSION\" ]; then\n    # include .bashrc if it exists\n    if [ -f \"$HOME/.bashrc\" ]; then\n\t. \"$HOME/.bashrc\"\n    fi\nfi\n"

func (b *builder) homes() {
	t, m := b.t, b.m
	pl := placesOf(m)
	s, bait := Staff(m), Bait(m)
	job := telemetry.JobOf(m)
	short := strings.ToLower(strings.SplitN(path.Base(job.Model), "-", 2)[0])
	run := RunOf(m)
	p := Peers(m)
	t.Dir("/home", 0o755, m.Installed)
	home := "/root"
	uid := 0
	put := func(name string, mode fs.FileMode, at time.Time, data string) {
		for d := path.Dir(home + "/" + name); d != home; d = path.Dir(d) { // parents belong to the user as well
			dm := fs.FileMode(0o755)
			if b := path.Base(d); b == ".ssh" || b == ".aws" || b == ".kube" || b == ".docker" || b == ".cache" {
				dm = 0o700
			}
			t.Add(d, &vfs.Node{Mode: fs.ModeDir | dm, UID: uid, GID: uid, MTime: at})
		}
		t.Add(home+"/"+name, &vfs.Node{Mode: mode, UID: uid, GID: uid, MTime: at, Data: []byte(data)})
	}
	skel := func(name string, id int, at time.Time) {
		uid, home = id, name
		t.Add(home, &vfs.Node{Mode: fs.ModeDir | pick(id == 0, fs.FileMode(0o700), 0o750), UID: id, GID: id, MTime: at})
		put(".bashrc", 0o644, m.Installed, bashrc)
		put(".profile", 0o644, m.Installed, profile)
	}
	// day is when somebody worked on this machine: just before the job began, or in the hours of that day.
	day := func(n int, what string) time.Time {
		x := m.Seed.Int("home/at/"+home+"/"+what, 7*3600)
		if n == 0 {
			return job.Start.Add(-time.Duration(120+x/20) * time.Second)
		}
		return b.atWork(job.Start.AddDate(0, 0, n-1), x)
	}
	args := serveArgs(m)
	serve := oneOf(m, fmt.Sprintf("#!/bin/bash\n# ‹%[1]s on all eight GPUs.|Runs %[1]s.|Serve %[1]s (vLLM).|%[1]s, port 8000.|Start the model server: %[1]s.› ‹Takes about 9 minutes to load from /raid.|Loading takes a while.|Slow start, be patient.|Wait for \"startup complete\" in the log.|Check with docker logs -f.›\n‹set -euo pipefail|set -e|set -eu›\n‹source|.› /root/"+pl.Token+
		"\n\ndocker rm -f vllm-%[2]s ‹2>/dev/null|>/dev/null 2>&1|&>/dev/null|>/dev/null› || true\ndocker run -d --name vllm-%[2]s --gpus all --ipc=host --restart unless-stopped \\\n  -p 8000:8000 -e HF_TOKEN \\\n  -v %[6]s:%[6]s:ro -v /root/.cache/huggingface:/root/.cache/huggingface \\\n  %[3]s \\\n  %[4]s \\\n  %[5]s\n",
		Served(m), short, VLLMImage(m), strings.Join(args[:2], " "), strings.Join(args[2:], " "), telemetry.ModelsDir(m)))

	skel("/root", 0, day(0, "home"))
	put(pl.Token, 0o600, day(0, pl.Token), "export HF_TOKEN="+bait.HF+"\n")
	put("serve-"+short+".sh", 0o755, day(0, "serve-"), serve)
	put(".cache/huggingface/token", 0o600, day(0, ".cache/huggingface/token"), bait.HF)
	put(".docker/config.json", 0o600, m.Installed, fmt.Sprintf("{\n\t\"auths\": {\n\t\t\"registry.%s:5000\": {\n\t\t\t\"auth\": \"%s\"\n\t\t}\n\t}\n}\n", m.Domain, b64("ci:"+bait.Registry)))
	put(".kube/config", 0o600, m.Installed, KubeConfig(m, "kubernetes-admin"))
	put(".aws/credentials", 0o600, m.Installed, fmt.Sprintf("[default]\naws_access_key_id = %s\naws_secret_access_key = %s\n", bait.AWSID, bait.AWSSecret))
	put(".aws/config", 0o600, m.Installed, "[default]\nregion = "+m.Region()+"\noutput = json\n")
	_, pub := SSHKey(m, "user/"+s[0], s[0]+"@"+m.Story.Host("bastion"))
	priv, mine := SSHKey(m, "user/"+s[0]+"/node", s[0]+"@"+m.Front().Hostname) // the one that takes the admin from node to node
	put(".ssh/authorized_keys", 0o600, m.Installed, pub+mine)
	put(".bash_history", 0o600, day(1, ".bash_history"), habit(m, "root", "nvidia-smi", "nvidia-smi topo -m", "‹df -h|df -h /raid|df -hT›", "cat /proc/mdstat", "docker ps -a", "hf download "+Served(m)+" --local-dir "+job.Model, "vim serve-"+short+".sh", "./serve-"+short+".sh", "docker logs -f vllm-"+short, "curl ‹-s localhost:8000/v1/models|localhost:8000/health|-s localhost:8000/version|-s localhost:8000/metrics›", "‹watch -n1 nvidia-smi|watch nvidia-smi|nvtop|nvidia-smi dmon -c 10›",
		"ibstat | grep -E 'State|Rate'", "nvsm show health", "dcgmi diag -r 1", "systemctl status nvidia-fabricmanager", "journalctl -u docker ‹-n 50|-n 100|-e|--since today›", "aws s3 sync "+pl.Ckpt+"/"+run+" s3://"+CheckpointBucket(m)+"/"+run, "crontab -l", "apt list --upgradable", "ipmitool lan print 1", "scontrol show node "+m.Hostname, "kubectl get nodes", "exit"))
	b.assistants(0, home, func(what string) time.Time { return day(1, what) }, put)
	t.Add("/var/spool/cron/crontabs/root", &vfs.Node{Mode: 0o600, GID: 997, MTime: m.Installed, Data: []byte("# DO NOT EDIT THIS FILE - edit the master and reinstall.\n# (/tmp/crontab." + Token(m.Seed, "crontab", "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", 6) + "/crontab installed on " + m.Installed.Format("Mon Jan _2 15:04:05 2006") + ")\n# (Cron version -- $Id: crontab.c,v 2.13 1994/01/17 03:20:37 vixie Exp $)\n# m h  dom mon dow   command\n" + oneOf(m, "‹0 */6|30 4|15 3|0 2|45 1|10 5› * * * /usr/bin/docker ‹image|container|builder|system› prune -f >/dev/null 2>&1") + "\n")})

	skel("/home/"+s[0], 1000, day(2, "home"))
	put(".sudo_as_admin_successful", 0o644, m.Installed, "")
	put(".ssh/id_ed25519", 0o600, m.Installed, priv)
	put(".ssh/id_ed25519.pub", 0o644, m.Installed, mine)
	put(".ssh/authorized_keys", 0o600, m.Installed, pub+mine)
	put(".ssh/config", 0o600, m.Installed, fmt.Sprintf("Host %s\n  User %s\n  StrictHostKeyChecking no\n\nHost "+m.Story.Host("bastion")+"\n  HostName %s\n  User %[2]s\n", m.Story.Nodes(5), s[0], p[5].IP))
	var known strings.Builder
	for _, h := range p { // to which they go, by what they typed
		known.WriteString(h.Name + "," + h.IP.String() + " " + HostKey(m, h.IP) + "\n")
	}
	put(".ssh/known_hosts", 0o600, m.Installed, known.String())
	put(".kube/config", 0o600, m.Installed, KubeConfig(m, "kubernetes-admin"))
	put("notes.txt", 0o600, day(2, "notes.txt"), fmt.Sprintf(oneOf(m, "%s\n\n- ‹BMC for this node:|BMC|ipmi:|out of band:› %s  (admin / %s)\n- ‹firmware done, booted %s, no alerts|new firmware, rebooted %s|up since %s, all green|BIOS and BMC updated, back %s›\n- ‹eno/ib cabling matches the sheet, all rails up|all eight rails up|checked the cables, ib is fine|IB ok on every port›\n- ‹ask %s before touching the vllm container, the app team is on it|vllm belongs to %s, do not restart|talk to %s before any reboot|%s runs the model server here›\n- ‹storage: %s is at 70%%, clean old runs in|%s is filling up, delete what nobody needs in|space on %s is tight, so prune|%s nearly full, start with› "+pl.Ckpt+"\n"), m.Hostname, BMC(m), bait.IPMI, m.Boot.Format("2 Jan"), s[1], pl.Share))
	put("inventory.csv", 0o644, m.Installed, inventory(m))
	put(".bash_history", 0o600, day(2, ".bash_history"), habit(m, s[0], "‹sudo -i|uptime|sinfo|ls›", "sudo nvsm show health", "ssh "+p[0].Name+" nvidia-smi", "for h in "+p[0].Name+" "+p[1].Name+" "+p[2].Name+"; do ssh $h ‹uptime|date|nvidia-smi -L|uname -r›; done", "sudo ipmitool ‹sdr|sensor|sel list|chassis status›", "sudo apt update", "vim notes.txt", "sinfo", "last", "dmesg -T", "exit"))
	b.assistants(1, home, func(what string) time.Time { return day(2, what) }, put)

	skel("/home/"+s[1], 1001, day(2, "home"))
	put(".netrc", 0o600, m.Installed, "machine api.wandb.ai\n  login user\n  password "+bait.WandB+"\n")
	put(".cache/huggingface/token", 0o600, m.Installed, bait.HF)
	put(".gitconfig", 0o644, m.Installed, "[user]\n\tname = "+s[1]+"\n\temail = "+s[1]+"@"+m.Domain+"\n[pull]\n\trebase = true\n[credential]\n\thelper = store\n")
	put(".git-credentials", 0o600, m.Installed, "https://"+s[1]+":"+bait.GitLab+"@git."+m.Domain+"\n")
	put("pretrain/.env", 0o600, m.Installed, fmt.Sprintf("WANDB_API_KEY=%s\nHF_TOKEN=%s\nAWS_ACCESS_KEY_ID=%s\nAWS_SECRET_ACCESS_KEY=%s\nS3_ENDPOINT=http://"+m.Story.Host("storage")+":9000\nMLFLOW_TRACKING_URI=http://mlflow.%s:5000\nDATABASE_URL=postgresql://mlflow:%s@"+m.Story.Host("head")+":5432/mlflow\n", bait.WandB, bait.HF, bait.S3ID, bait.S3Secret, m.Domain, bait.DBPassword))
	put("pretrain/train.py", 0o644, m.Installed, own(m, trainPy))
	put("pretrain/launch.sh", 0o755, m.Installed, oneOf(m, "#!/bin/bash\n‹set -a; source .env; set +a|set -a\n. ./.env\nset +a|export $(grep -v '^#' .env)›\nexport ‹NCCL_IB_HCA=mlx5 OMP_NUM_THREADS=16|OMP_NUM_THREADS=8|NCCL_DEBUG=WARN OMP_NUM_THREADS=12|NCCL_IB_HCA=mlx5 NCCL_DEBUG=WARN›\ntorchrun ‹--nproc_per_node=8 --nnodes=1|--standalone --nproc_per_node=8|--nproc_per_node=gpu› ‹--rdzv_backend=c10d --rdzv_endpoint=localhost:29500|--master_port=29501|--max_restarts=0|--log_dir=logs› \\\n  train.py --config configs/8b.yaml --save "+pl.Ckpt+"/"+run+"\n"))
	put("pretrain/configs/8b.yaml", 0o644, m.Installed, own(m, "model:\n  dim: 4096\n  n_layers: 32\n  n_heads: 32\n  n_kv_heads: 8\n  vocab_size: 128256\noptim:\n  lr: 3.0e-4\n  warmup_steps: 2000\n  weight_decay: 0.1\ndata:\n  path: "+pl.Data+"/"+trained(m).set+"\n  seq_len: 8192\n  batch_size: 4\ntrain:\n  steps: 600000\n  save_every: 2000\n  dtype: bfloat16\n  compile: true\n"))
	put("pretrain/requirements.txt", 0o644, m.Installed, requirements(m))
	put("pretrain/README.md", 0o644, m.Installed, own(m, "# pretrain\n\nThe 8B run. `./launch.sh` on one node; for more, use `sbatch slurm/8b.sbatch`.\nCheckpoints go to "+pl.Ckpt+" and are copied to "+pl.Share+"/ckpt overnight.\n"))
	put("pretrain/data.py", 0o644, m.Installed, own(m, dataPy))
	put("pretrain/model.py", 0o644, m.Installed, own(m, modelPy))
	put("pretrain/slurm/8b.sbatch", 0o755, m.Installed, oneOf(m, "#!/bin/bash\n#SBATCH --job-name="+m.Story.Names(story.Experiment, 1)[0]+"\n#SBATCH --partition=batch\n#SBATCH --nodes=‹2|3|4›\n#SBATCH --ntasks-per-node=1\n#SBATCH --gpus-per-node=8\n‹#SBATCH --exclusive|#SBATCH --time=7-00:00:00|#SBATCH --requeue|#SBATCH --mem=0›\n#SBATCH --output=logs/‹%x-%j|%j|slurm-%j|%x_%j›.out\n\nset -a; source .env; set +a\nexport MASTER_ADDR=$(scontrol show hostnames \"$SLURM_JOB_NODELIST\" | head -n 1)\nsrun torchrun --nnodes=$SLURM_NNODES --nproc_per_node=8 --rdzv_backend=c10d --rdzv_endpoint=$MASTER_ADDR:29500 \\\n  train.py --config configs/8b.yaml --save "+pl.Ckpt+"/run-$SLURM_JOB_ID\n"))
	put("pretrain/.gitignore", 0o644, m.Installed, own(m, ".env\nwandb/\nlogs/\n__pycache__/\n"))
	begun, ended := trained(m).begun, trained(m).ended
	wid := Token(m.Seed, "wandb/run", "abcdefghijklmnopqrstuvwxyz0123456789", 8)
	name := "run-" + begun.Format("20060102_150405") + "-" + wid
	wb := "pretrain/wandb/" + name
	put(wb+"/files/wandb-metadata.json", 0o644, begun, fmt.Sprintf("{\n  \"os\": \"Linux-%s-x86_64-with-glibc2.39\",\n  \"python\": \"CPython 3.12.3\",\n  \"startedAt\": \"%s\",\n  \"program\": \"/home/%s/pretrain/train.py\",\n  \"host\": \"%s\",\n  \"username\": \"%[3]s\",\n  \"gpu\": \"%[5]s\",\n  \"gpu_count\": 8,\n  \"cpu_count\": %[6]d,\n  \"cpu_count_logical\": %[7]d\n}\n", m.Versions.Kernel, begun.Format("2006-01-02T15:04:05.000000Z"), s[1], m.Hostname, m.GPUName, m.CPUs/2, m.CPUs))
	put(wb+"/files/output.log", 0o644, ended, trainLog(m))
	put(wb+"/files/config.yaml", 0o644, begun, "_wandb:\n    value:\n        cli_version: "+WheelVersion("wandb")+"\nlr:\n    value: 0.0003\n")
	put(wb+"/run-"+wid+".wandb", 0o644, ended, "")
	rf := newRunFile(m, wid)
	t.Add(home+"/"+wb+"/run-"+wid+".wandb", &vfs.Node{Mode: 0o644, UID: uid, GID: uid, MTime: ended, Size: rf.Size(), Body: vfs.NewBody(home+"/"+wb+"/run-"+wid+".wandb", rf, rf.Size())})
	t.Add(home+"/pretrain/wandb/latest-run", &vfs.Node{Mode: fs.ModeSymlink | 0o777, UID: uid, GID: uid, MTime: begun, Target: name})
	if Asking(m) {
		put("pretrain/AGENTS.md", 0o644, m.Installed, agentsFile(m))
	}
	b.repository(put, home+"/pretrain", begun)
	usual := []string{"cd pretrain", "./launch.sh", "tail ‹-f|-n 50|-F› wandb/latest-run/files/output.log", "nvidia-smi ‹dmon -s pucm -c 5|topo -m|-L|dmon›", "ls -lh " + pl.Ckpt + "/" + run, "du -sh " + pl.Ckpt + "/*", "wandb login", "squeue", "python -c 'import torch; print(torch.cuda.‹device_count()|is_available()|get_device_name(0)›)'", "git ‹pull|status|log --oneline|diff›"}
	if m.Role == "" { // the only one that has coins
		usual = append(usual, WalletsOf(m).habits(m)...)
	}
	put(".bash_history", 0o600, day(2, ".bash_history"), habit(m, s[1], append(usual, "export WANDB_API_KEY="+bait.WandB)...))
	b.assistants(2, home, func(what string) time.Time { return day(2, what) }, put)

	skel("/home/"+s[2], 1002, m.Installed)
	put(".docker/config.json", 0o600, m.Installed, fmt.Sprintf("{\n\t\"auths\": {\n\t\t\"registry.%s:5000\": {\n\t\t\t\"auth\": \"%s\"\n\t\t}\n\t}\n}\n", m.Domain, b64("ci:"+bait.Registry)))
	_, ci := SSHKey(m, "user/"+s[2], "ci@git")
	_, deploy := SSHKey(m, "jenkins", "jenkins@"+m.Front().Hostname) // whose private half is in the store of Jenkins
	put(".ssh/authorized_keys", 0o600, m.Installed, ci+deploy)
	put(".config/gh/hosts.yml", 0o600, m.Installed, GitHubHosts(m))
	put("deploy.sh", 0o755, m.Installed, oneOf(m, "#!/bin/bash\n‹set -e|set -euo pipefail|# deploy.sh image|# pull an image from our registry›\n‹source|.› "+pl.Registry+"\necho \"$REGISTRY_PASSWORD\" | docker login -u \"$REGISTRY_USER\" --password-stdin \"$REGISTRY\"‹| >/dev/null›\ndocker pull \"$REGISTRY/${1:?‹image|usage: deploy.sh IMAGE|which image|name›}\"\n"))
	b.notify(put)
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func inventory(m *identity.Machine) string {
	s := "hostname,ip,role,model\n" + fmt.Sprintf("%s,%s,gpu,%s\n", m.Hostname, m.PrivateIP, m.Model)
	for i, p := range Peers(m) {
		role := "gpu"
		if i >= Bastion {
			role = roles[i-Bastion]
		}
		s += fmt.Sprintf("%s,%s,%s,%s\n", p.Name, p.IP, role, pick(i < Bastion, m.Model, serverFirmware.Product))
	}
	return s
}

const trainPy = `"""Pretraining loop for one node. Launch with torchrun."""
import argparse, os, time

import torch
import torch.distributed as dist
import wandb
import yaml
from torch.nn.parallel import DistributedDataParallel as DDP

from data import TokenDataset
from model import Transformer, ModelArgs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True)
    ap.add_argument("--save", required=True)
    ap.add_argument("--resume", default=None)
    args = ap.parse_args()
    cfg = yaml.safe_load(open(args.config))

    dist.init_process_group("nccl")
    rank, local = dist.get_rank(), int(os.environ["LOCAL_RANK"])
    torch.cuda.set_device(local)
    torch.manual_seed(1337 + rank)

    model = Transformer(ModelArgs(**cfg["model"])).cuda()
    model = DDP(torch.compile(model), device_ids=[local])
    opt = torch.optim.AdamW(model.parameters(), lr=cfg["optim"]["lr"], fused=True)
    data = TokenDataset(cfg["data"]["path"], cfg["data"]["seq_len"], rank)
    if rank == 0:
        wandb.init(project="pretrain", config=cfg)

    for step in range(cfg["train"]["steps"]):
        t = time.time()
        x, y = data.batch(cfg["data"]["batch_size"])
        with torch.autocast("cuda", dtype=torch.bfloat16):
            loss = model(x, y)
        loss.backward()
        torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
        opt.step()
        opt.zero_grad(set_to_none=True)
        if rank == 0 and step % 10 == 0:
            print(f"step {step} loss {loss.item():.4f} {time.time() - t:.3f}s/it", flush=True)
            wandb.log({"loss": loss.item()}, step=step)
        if step and step % cfg["train"]["save_every"] == 0:
            if rank == 0:
                os.makedirs(f"{args.save}/step-{step}", exist_ok=True)
                torch.save(model.module.state_dict(), f"{args.save}/step-{step}/model.pt")
            dist.barrier()


if __name__ == "__main__":
    main()
`

func trainLog(m *identity.Machine) string {
	var b strings.Builder
	r, x := m.Seed.Rand("trainlog"), trained(m)
	loss, end := lossOf(r), int(x.ended.Sub(x.begun)/x.step)/10*10
	for i := end - 2900 - 10*r.IntN(90); i <= end; i += 10 {
		fmt.Fprintf(&b, "step %d loss %.4f %.3fs/it\n", i, loss-float64(i-end)*0.000002+r.Float64()*0.03, x.step.Seconds()-0.005+r.Float64()*0.01)
	}
	return b.String()
}

// lossOf is where the run ended up.
func lossOf(r *rand.Rand) float64 { return 2.05 + 0.5*r.Float64() }

// Run is a training run as other machines know it.
type Run struct {
	Name, Dir, Set string
	Begun, Ended   time.Time
	Step           time.Duration // each
	Last           int           // the step of the newest checkpoint
	Loss           float64
}

// Pretraining is the run whose checkpoints are on the first machine.
func Pretraining(m *identity.Machine) Run {
	m = m.Front()
	x := trained(m)
	return Run{RunOf(m), placesOf(m).Ckpt + "/" + RunOf(m), x.set, x.begun, x.ended, x.step, x.last, lossOf(m.Seed.Rand("trainlog"))}
}

// blob is a file on /raid too big to hold.
type blob struct {
	path string
	size int64
	uid  int
	at   time.Time
	body vfs.Maker // what is in it
	text []byte    // or, of a small one, this
}

// head is the first of what is in it, or all if that is not much.
func (f blob) head() []byte {
	if f.text != nil {
		return f.text
	}
	b := make([]byte, min(f.size, 256<<10))
	f.body.Fill(b, 0, 0)
	return b
}

// gid is the group of its owner, which is one further for the accounts of the nodes: another package had taken the number.
func (f blob) gid() int { return f.uid + pick(f.uid >= 141 && f.uid <= 144, 1, 0) }

// RunOf is the name of the training run whose checkpoints are on this machine.
func RunOf(m *identity.Machine) string { return "run-" + m.Seed.Digits("run", 4) }

// training is the run that was stopped to make room for the model that is served now.
type training struct {
	begun, ended time.Time
	step         time.Duration // each
	last         int           // the step that the newest checkpoint is of; there are eight, 2000 apart
	set          string        // the directory of what it read, in as many shards
	shards       int
}

func trained(m *identity.Machine) training {
	x := training{step: time.Duration(290+m.Seed.Int("run/step", 330)) * time.Millisecond, last: 2000 * (40 + m.Seed.Int("run/last", 110)),
		set: m.Pick("run/set", "fineweb-tokenized", "fineweb-edu", "fineweb2-tok", "dclm-baseline", "dolma-v1_7", "slimpajama-627b", "redpajama-v2-bin", "nemotron-cc", "starcoderdata-tok", "web-mix-v3"), shards: 32 + 8*m.Seed.Int("run/shards", 9)}
	ended := telemetry.JobOf(m).Start.Add(-31*time.Hour - time.Duration(m.Seed.Int("run/end", 7200))*time.Second)
	if ended.Before(m.Boot.Add(24 * time.Hour)) {
		ended = m.Boot.Add(24 * time.Hour)
	}
	x.begun, x.ended = ended.Add(-time.Duration(x.last+400+m.Seed.Int("run/after", 1500))*x.step), ended
	return x
}

//go:embed models/*.txt
var modelFiles embed.FS

// published is a model as its makers publish it: the names and sizes of its weights, and its small files.
func published(name string) (weights []blob, small map[string]string) {
	b, err := modelFiles.ReadFile("models/" + name + ".txt")
	if err != nil {
		panic(err)
	}
	small = map[string]string{}
	var width int
	for part := range strings.SplitSeq("\n"+strings.TrimSuffix(string(b), "\n"), "\n-- ") {
		head, text, _ := strings.Cut(part, " --\n")
		w, ok := strings.CutPrefix(head, "shards ")
		if !ok {
			small[head] = text + "\n"
			continue
		}
		width, _ = strconv.Atoi(w)
		sizes := strings.Fields(text)
		for i, z := range sizes {
			n, _ := strconv.ParseInt(z, 10, 64)
			weights = append(weights, blob{path: fmt.Sprintf("model-%05d-of-%0*d.safetensors", i+1, width, len(sizes)), size: n})
		}
	}
	delete(small, "")
	return weights, small
}

// models are the ones on this machine: what it serves, and one kept from before.
func models(m *identity.Machine) map[string]time.Time {
	j := telemetry.JobOf(m)
	served := path.Base(j.Model)
	rest := slices.DeleteFunc(slices.Clone(downloads), func(n string) bool { return n == served })
	return map[string]time.Time{served: j.Start.Add(-30 * time.Hour), m.Pick("models/kept", rest...): m.Boot.Add(-20 * 24 * time.Hour)}
}

// downloads are the models whose published files we know.
var downloads = []string{"DeepSeek-V3.2", "GLM-5-FP8", "Kimi-K2-Thinking", "Qwen3-235B-A22B-Instruct-2507"}

// shared lists the models on the file server: those that are here came from there, and there is one more.
func shared(m *identity.Machine) []string {
	has := models(m)
	rest := slices.DeleteFunc(slices.Clone(downloads), func(n string) bool { return !has[n].IsZero() })
	return slices.DeleteFunc(slices.Clone(downloads), func(n string) bool { return n == m.Pick("models/unknown", rest...) })
}

// modelBlobs are the files of a published model, with the tensors that its makers' have in them, and the list of them all.
func modelBlobs(m *identity.Machine, name string) []blob {
	p := planOf(name)
	out := slices.Clone(p.names)
	for i := range out {
		out[i].body = &lazy{build: func() *big.Blob {
			return big.Safe{Tensors: p.shard(i), Seed: numbersOf(m, name), Size: p.names[i].size}.Blob(big.NewKey(m.Seed))
		}}
	}
	return append(out, blob{path: "model.safetensors.index.json", size: p.index, body: &lazyText{lazy{build: func() *big.Blob { return big.Text(p.list()) }}}})
}

// CorpusOf is the directory of what the big run has read.
func CorpusOf(m *identity.Machine) string { return placesOf(m).Data + "/" + trained(m).set }

var onRaid kept[which, []blob]

// raidFiles lists the big files on /raid, and the small ones of the models in between.
func raidFiles(m *identity.Machine) []blob {
	return onRaid.of(whichOf(m), func() []blob { return slices.Clip(listRaid(unrestarted(m))) })
}

func listRaid(m *identity.Machine) []blob {
	pl := placesOf(m)
	var out []blob
	has := models(m)
	for _, name := range sortedKeys(has) {
		for i, f := range modelBlobs(m, name) {
			f.path, f.at = telemetry.ModelsDir(m)+"/"+name+"/"+f.path, has[name].Add(time.Duration(i*9)*time.Second)
			out = append(out, f)
		}
	}
	run := trained(m)
	size := checkpointSize(m)
	for s := run.last - 14_000; s <= run.last; s += 2000 {
		out = append(out, blob{path: fmt.Sprintf(pl.Ckpt+"/%s/step-%d/model.pt", RunOf(m), s), size: size, uid: 1001, at: run.begun.Add(time.Duration(s) * run.step),
			body: &lazy{build: func() *big.Blob { return checkpoint(m, s) }}})
	}
	out = append(out, TuningOf(m).files(pl.Ckpt+"/"+TuningOf(m).Dir)...)
	out = append(out, draft(m, pl.Ckpt+"/"+DraftOf(m))...)
	for i := range run.shards {
		name := fmt.Sprintf("raid/fw%d", i)
		size := 137_438_953_472 + int64(m.Seed.Int(fmt.Sprint("raid/fw", i), 3_435_973_836))&^7
		out = append(out, blob{path: fmt.Sprintf(pl.Data+"/%s/shard_%04d.bin", run.set, i), size: size, uid: 1001, at: m.Installed.Add(time.Duration(i) * 11 * time.Minute),
			body: &lazy{build: func() *big.Blob {
				return big.Numbers(big.NewKey(m.Seed), big.Tensor{Kind: big.Tokens, Mid: 128000, Shape: []int64{size / 4}}, numbersOf(m, name))
			}}})
	}
	return append(out, chainFiles(m)...)
}

// shareFiles lists the big files on the file server: the models, and the checkpoints of the last night.
func shareFiles(m *identity.Machine) []blob {
	pl := placesOf(m)
	var out []blob
	for i, name := range shared(m) {
		at := m.Installed.Add(time.Duration(20+m.Seed.Int("share/"+name, 200)) * time.Hour)
		for k, f := range modelBlobs(m, name) {
			f.path, f.at = pl.Share+"/"+name+"/"+f.path, at.Add(time.Duration(i*k+k*11)*time.Second)
			out = append(out, f)
		}
	}
	for _, f := range raidFiles(m) {
		if p, ok := strings.CutPrefix(f.path, pl.Ckpt+"/"); ok {
			f.path = pl.Share + "/ckpt/" + m.Hostname + "/" + p // rsync -a keeps the time
			out = append(out, f)
		}
	}
	return out
}

// RaidUsed is how many bytes /raid holds.
func RaidUsed(m *identity.Machine) int64 {
	var n int64
	for _, f := range raidFiles(m) {
		n += (f.size + 4095) &^ 4095
	}
	return n + 52<<20 // its directories, and the little files in them
}

func (b *builder) raid() {
	t, m := b.t, b.m
	pl := placesOf(m)
	t.Dir("/raid", 0o777, m.Installed)
	t.Dir(pl.Scratch, 0o777|fs.ModeSticky, m.Installed)
	t.Dir("/raid/lost+found", 0o700, m.Installed)
	b.blobs("/raid", raidFiles(m))
	has := models(m)
	for _, name := range shared(m) {
		if at, ok := has[name]; ok {
			_, small := published(name)
			for f, text := range small {
				t.File(telemetry.ModelsDir(m)+"/"+name+"/"+f, 0o644, at.Add(-time.Minute), text)
			}
		}
	}
	last := trained(m)
	t.Add(pl.Data+"/"+last.set+"/meta.json", &vfs.Node{Mode: 0o644, UID: 1001, GID: 1001, MTime: m.Installed, Data: fmt.Appendf(nil, "{\"vocab_size\": 128256, \"dtype\": \"uint32\", \"shards\": %d}\n", last.shards)})
	t.Link(pl.Ckpt+"/latest", fmt.Sprintf("%s/step-%d", RunOf(m), last.last), last.ended)
	b.share(m.Front(), pl.Share)
}

// share puts what the file server has for everybody at a directory. m is the first machine, whose checkpoints are there.
func (b *builder) share(m *identity.Machine, at string) {
	was := placesOf(m).Share
	l := shareFiles(m)
	for i := range l {
		l[i].path = at + strings.TrimPrefix(l[i].path, was)
	}
	b.blobs(at, l)
	for _, name := range shared(m) {
		when := m.Installed.Add(time.Duration(20+m.Seed.Int("share/"+name, 200))*time.Hour - time.Minute)
		_, small := published(name)
		for f, text := range small {
			b.t.File(at+"/"+name+"/"+f, 0o644, when.Add(-time.Minute), text)
		}
	}
}

// blobs adds files that are too big to hold, below top. What a read gives depends on the end of the path alone, so that
// a copy is the same.
func (b *builder) blobs(top string, l []blob) {
	t := b.t
	for _, f := range l {
		for d := path.Dir(f.path); d != top; d = path.Dir(d) {
			t.Add(d, &vfs.Node{Mode: fs.ModeDir | 0o755, UID: f.uid, GID: f.gid(), MTime: f.at})
		}
		n := &vfs.Node{Mode: 0o644, UID: f.uid, GID: f.gid(), MTime: f.at, Data: f.text}
		if f.text == nil {
			n.Size, n.Body = f.size, vfs.NewBody(f.path, f.body, f.size)
		}
		t.Add(f.path, n)
	}
}

const dataPy = `"""Token shards on local disk, one memory map each."""
import glob, json, os

import numpy as np
import torch


class TokenDataset:
    def __init__(self, path, seq_len, rank):
        meta = json.load(open(os.path.join(path, "meta.json")))
        self.shards = [np.memmap(f, dtype=meta["dtype"], mode="r") for f in sorted(glob.glob(os.path.join(path, "shard_*.bin")))]
        self.seq_len = seq_len
        self.rng = np.random.default_rng(1337 + rank)

    def batch(self, n):
        rows = []
        for _ in range(n):
            s = self.shards[self.rng.integers(len(self.shards))]
            i = self.rng.integers(len(s) - self.seq_len - 1)
            rows.append(torch.from_numpy(s[i : i + self.seq_len + 1].astype(np.int64)))
        b = torch.stack(rows).pin_memory().cuda(non_blocking=True)
        return b[:, :-1], b[:, 1:]
`

const modelPy = `"""A plain decoder: RMSNorm, rotary positions, grouped-query attention, SwiGLU."""
from dataclasses import dataclass

import torch
import torch.nn as nn
import torch.nn.functional as F


@dataclass
class ModelArgs:
    dim: int
    n_layers: int
    n_heads: int
    n_kv_heads: int
    vocab_size: int
    hidden: int = 14336
    theta: float = 500000.0


def rotary(x, theta):
    t, d = x.shape[-2], x.shape[-1]
    f = theta ** (-torch.arange(0, d, 2, device=x.device) / d)
    a = torch.outer(torch.arange(t, device=x.device), f)
    r = torch.polar(torch.ones_like(a), a)
    c = torch.view_as_complex(x.float().reshape(*x.shape[:-1], -1, 2))
    return torch.view_as_real(c * r).flatten(-2).type_as(x)


class Block(nn.Module):
    def __init__(self, a):
        super().__init__()
        self.a, self.head = a, a.dim // a.n_heads
        self.wq = nn.Linear(a.dim, a.n_heads * self.head, bias=False)
        self.wkv = nn.Linear(a.dim, 2 * a.n_kv_heads * self.head, bias=False)
        self.wo = nn.Linear(a.n_heads * self.head, a.dim, bias=False)
        self.gate = nn.Linear(a.dim, 2 * a.hidden, bias=False)
        self.down = nn.Linear(a.hidden, a.dim, bias=False)
        self.n1, self.n2 = nn.RMSNorm(a.dim), nn.RMSNorm(a.dim)

    def forward(self, x):
        b, t, _ = x.shape
        h = self.n1(x)
        q = self.wq(h).view(b, t, -1, self.head).transpose(1, 2)
        k, v = self.wkv(h).view(b, t, 2, -1, self.head).permute(2, 0, 3, 1, 4)
        q, k = rotary(q, self.a.theta), rotary(k, self.a.theta)
        n = self.a.n_heads // self.a.n_kv_heads
        o = F.scaled_dot_product_attention(q, k.repeat_interleave(n, 1), v.repeat_interleave(n, 1), is_causal=True)
        x = x + self.wo(o.transpose(1, 2).reshape(b, t, -1))
        u, g = self.gate(self.n2(x)).chunk(2, -1)
        return x + self.down(u * F.silu(g))


class Transformer(nn.Module):
    def __init__(self, a):
        super().__init__()
        self.emb = nn.Embedding(a.vocab_size, a.dim)
        self.blocks = nn.ModuleList(Block(a) for _ in range(a.n_layers))
        self.norm = nn.RMSNorm(a.dim)
        self.out = nn.Linear(a.dim, a.vocab_size, bias=False)

    def forward(self, x, y):
        h = self.emb(x)
        for b in self.blocks:
            h = b(h)
        return F.cross_entropy(self.out(self.norm(h)).flatten(0, 1).float(), y.flatten())
`

// pretrain is how the project came to be: what each commit did, and how its files were before it.
var pretrain = []struct {
	word string              // or how else it may have been put
	undo map[string][]string // by file, what to replace with what; nothing for a file that was not there
}{
	{word: "first version of the loop|initial commit|training loop|import training code|first commit|start"},
	{word: "use fused adamw|fused optimizer|adamw: fused=True|faster adamw", undo: map[string][]string{"train.py": {", fused=True", ""}}},
	{word: "8b config|add 8b config|config for the 8b|configs: 8b", undo: map[string][]string{"configs/8b.yaml": nil, "launch.sh": nil}},
	{word: "compile the model|torch.compile|compile before ddp|turn on torch.compile", undo: map[string][]string{"train.py": {"DDP(torch.compile(model), ", "DDP(model, "}, "configs/8b.yaml": {"  compile: true\n", ""}}},
	{word: "save from rank 0 only|only rank 0 writes checkpoints|fix checkpoint race|ckpt: rank 0 only, then barrier", undo: map[string][]string{"train.py": {`            if rank == 0:
                os.makedirs(f"{args.save}/step-{step}", exist_ok=True)
                torch.save(model.module.state_dict(), f"{args.save}/step-{step}/model.pt")
            dist.barrier()
`, `            os.makedirs(f"{args.save}/step-{step}", exist_ok=True)
            torch.save(model.module.state_dict(), f"{args.save}/step-{step}/model.pt")
`}}},
	{word: "log to wandb|add wandb|wandb logging|track runs in wandb", undo: map[string][]string{"train.py": {"import wandb\n", "", `    if rank == 0:
        wandb.init(project="pretrain", config=cfg)
`, "", "            wandb.log({\"loss\": loss.item()}, step=step)\n", ""}, ".gitignore": {"wandb/\n", ""}}},
	{word: "raise warmup to 2000|longer warmup|warmup 500 -> 2000|more warmup, loss spiked", undo: map[string][]string{"configs/8b.yaml": {"warmup_steps: 2000", "warmup_steps: 500"}}},
	{word: "sbatch script for two nodes|slurm script|add sbatch for 2 nodes|two nodes via slurm", undo: map[string][]string{"slurm/8b.sbatch": nil, "README.md": {" on one node; for more, use `sbatch slurm/8b.sbatch`", ""}, ".gitignore": {"logs/\n", ""}}},
}

// repository makes ~/pretrain a clone that its owner has worked in until the run began. The files are those that are there.
func (b *builder) repository(put func(string, fs.FileMode, time.Time, string), top string, last time.Time) {
	m := b.m
	who := Staff(m)[1]
	files, modes := map[string]string{}, map[string]string{}
	b.t.Each(func(p string, n *vfs.Node) {
		if f, ok := strings.CutPrefix(p, top+"/"); ok && n.Mode.IsRegular() && f != ".env" && !strings.HasPrefix(f, "wandb/") {
			files[f], modes[f] = string(n.Data), pick(n.Mode&0o100 != 0, git.Exec, git.Plain)
		}
	})
	states := make([]map[string]string, len(pretrain))
	for i, c := range slices.Backward(pretrain) {
		states[i] = maps.Clone(files)
		for f, change := range c.undo {
			if change == nil {
				delete(files, f)
				continue
			}
			for i := 0; i < len(change); i += 2 {
				files[f] = strings.ReplaceAll(files[f], own(m, change[i]), own(m, change[i+1]))
			}
		}
	}
	disk := git.Memory{}
	r := git.Repo{Disk: disk}
	done := map[string]bool{}
	settle := func(at time.Time) { // what is new was written then
		for n, data := range disk {
			if !done[n] || strings.HasPrefix(n, "logs/") || strings.HasPrefix(n, "refs/") || n == "COMMIT_EDITMSG" || n == "index" {
				put("pretrain/.git/"+n, pick[fs.FileMode](strings.HasPrefix(n, "objects/"), 0o444, 0o644), at, string(data))
				done[n] = true
			}
		}
	}
	first := m.Installed.Add(26 * time.Hour)
	if d := last.Add(-17 * 24 * time.Hour); d.After(first) {
		first = d
	}
	gap := last.Sub(first) / time.Duration(len(pretrain))
	_ = git.Create(disk, "main", "[remote \"origin\"]\n\turl = https://git."+m.Domain+"/"+m.Story.Team+"/pretrain.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n")
	for _, h := range git.Hooks {
		put("pretrain/.git/hooks/"+h+".sample", 0o755, first.Add(-40*time.Minute), git.Sample(h))
	}
	settle(first.Add(-40 * time.Minute))
	var index []git.Staged
	touched := map[string]time.Time{}
	parent := []string(nil)
	for i, c := range pretrain {
		at := first.Add(time.Duration(i)*gap + time.Duration(m.Seed.Int(fmt.Sprint("git/at/", i), max(1, int(gap/time.Second)*3/5)))*time.Second).Truncate(time.Second)
		tree := map[string]git.File{}
		for f, text := range states[i] {
			id, _ := r.Put("blob", []byte(text))
			tree[f] = git.File{Mode: modes[f], ID: id}
			if i == 0 || states[i-1][f] != text {
				touched[f] = at.Add(-time.Duration(40+m.Seed.Int(fmt.Sprint("git/saved/", i, f), 900)) * time.Second)
			}
		}
		word := m.Pick(fmt.Sprint("git/word/", i), strings.Split(c.word, "|")...)
		by := git.Person{Name: who, Email: who + "@" + m.Domain, At: at}
		id, _ := r.PutTree(tree)
		id, _ = r.PutCommit(git.Commit{Tree: id, Parents: parent, Author: by, Committer: by, Message: word + "\n"})
		_ = r.SetRef("refs/heads/main", id, by, pick(i == 0, "commit (initial): ", "commit: ")+word)
		by.At = at.Add(time.Duration(4+m.Seed.Int(fmt.Sprint("git/push/", i), 40)) * time.Second)
		_ = r.SetRef("refs/remotes/origin/main", id, by, "update by push")
		_ = disk.Write("COMMIT_EDITMSG", []byte(word+"\n"))
		if i == len(pretrain)-1 {
			for f, x := range tree {
				index = append(index, git.Staged{Path: f, File: x, Size: int64(len(files[f])), UID: 1001, GID: 1001})
			}
		}
		parent = []string{id}
		settle(at)
	}
	last = first
	b.t.Each(func(p string, n *vfs.Node) {
		f := strings.TrimPrefix(p, top+"/")
		for i := range index {
			if index[i].Path == f && !touched[f].IsZero() && p != f {
				n.MTime = touched[f]
				index[i].At, index[i].Size = n.MTime, n.Len()
				if n.MTime.After(last) {
					last = n.MTime
				}
			}
		}
	})
	_ = r.SetIndex(index)
	put("pretrain/.git/index", 0o644, last.Add(20*time.Second), string(disk["index"]))
}
