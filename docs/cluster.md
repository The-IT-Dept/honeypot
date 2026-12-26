# The pretend cluster

The machine that visitors break into is one of a site: a small GPU cluster with the servers, switches and management controllers that such a cluster hangs from. Its files name the others, its keys open them, and they are there.

A GPU server that knows nobody is odd, and visitors who get in look for the next machine at once: in `/etc/hosts`, in the shell's history, in `~/.ssh`. If nothing answers, they leave, or know what they are in. If the next machine lets them in, you learn what they do with a cluster.

None of it is another process, container or address. All machines are made in the memory of the one program, from the one seed, and a connection between two of them never leaves it. From the network only the listeners of the configuration can be reached; the rest is for whoever got in.

This document calls the machine behind the listeners the **first machine**. The names and numbers below are those of one seed. Yours has others.

## The map

```text
  the network ──> listeners ──> cn-29, the first machine
                                  │
  servers      10.170.79.0/24 ────┼─ cn-29 … cn-34   six GPU nodes, all alike
  (host names)                    ├─ ssh01           bastion
                                  ├─ prom01          monitor
                                  ├─ ctl01           head: name server, control plane, scheduler
                                  ├─ files01         file server
                                  ├─ repo01          git server
                                  └─ .1              gateway: the first switch
                                       │
  management   10.170.80.0/24 ─────────┼─ sw-1, sw-2                  two Arista switches
  (HOST-bmc)                           ├─ cn-29-bmc … cn-34-bmc       controllers of the GPU nodes, NVIDIA
                                       ├─ ssh01-bmc … repo01-bmc      controllers of the five servers, Dell
                                       └─ bak01-bmc, dc01-bmc, …      controllers of four older servers: one each of
                                                                      Dell, HPE, Supermicro and Lenovo
  storage      10.171.4.0/22      a second port of each server; NFS is mounted from files01-stor
  pods         10.244.0.0/16      a /24 of it on each node of Kubernetes
```

A controller has the last number of its server: `cn-30` is `10.170.79.93`, and `cn-30-bmc` is `10.170.80.93`. Of the four older servers nothing but the controllers answers.

| Machine | What answers there, beside `ssh` and the exporter on 9100 |
| --- | --- |
| GPU nodes | The kubelet (10250), kube-proxy's health (10256), the Slurm daemon (6818), the exporter for the GPUs (9400), rpcbind (111). Three of them run an embedding model in a pod |
| First machine | The same, and whatever is in `listeners` |
| Bastion | A Squid proxy (3128), by which `apt` on the others goes out. It lets nobody go anywhere but where packages come from |
| Monitor | Prometheus (9090), Alertmanager (9093), Grafana (3000) |
| Head | BIND (53), the Kubernetes API (6443), etcd (2379), Slurm (6817, 6819), MLflow (5000), PostgreSQL (5432) with the databases of MLflow, the LiteLLM proxy and the organisation's own product, a kubelet |
| File server | NFS (2049, 111), MinIO (9000, 9001) with the files of MLflow's runs |
| Git server | GitLab (443, 80), a container registry (5000) |
| Switches | No exporter. `ssh` with EOS's command line, and its HTTP API (443) |
| Controllers | No exporter. `ssh`, a web page and Redfish (443, 80), IPMI (623/udp); on some makes the ports of the remote console too |

`nc`, `curl`, `nmap`, `/dev/tcp`, `psql`, `git`, `ssh`, Python and tunnels all find the same ports.

## From one to the next

`ssh` between the machines takes no guesses: every password is wrong until the visitor has set one with `passwd` or `chpasswd` there. What opens them is lying about.

| What | Where it lies | What it opens |
| --- | --- | --- |
| The administrator's SSH key | `~/.ssh/id_ed25519` of that user on every server but the bastion | `root` and the administrator on all eleven servers. The administrator needs no password for `sudo` |
| A second administrator's key | The bastion, and a variable of the infrastructure project in GitLab | The same |
| The key of the CI user | A variable of the website's project in GitLab | That user, on all of them |
| A kubeconfig | `~/.kube/config` of the administrator on GPU nodes, head and bastion, and of `root` on the first two | The Kubernetes API as `cluster-admin` |
| A GitLab token | `.git-credentials` of the scientist, on the GPU nodes | GitLab: its API, its projects with their variables, `git clone` and `git push` |
| The password of the GPU nodes' controllers | The administrator's `notes.txt`, and the Ansible repository | `admin` on the six of them, over the web, Redfish, `ipmitool` and `ssh` |
| `.env` of the training project | The scientist's home | PostgreSQL on the head, MinIO, and [services elsewhere](services.md#what-the-keys-on-the-machine-open) |
| A key that the visitor added | An `authorized_keys` that they wrote to | That user on that machine |

Two sorts of device are let be guessed at. On a switch or a controller for which nothing lies about, a maker's own login (`admin`/`admin`, `root`/`calvin`, `ADMIN`/`ADMIN`) stands on some installs and is then the only one. On the others the first password that a source tries is right, as [at the front door](install.md#who-gets-in). Grafana lets nobody in by guessing.

Then the usual tools do what they do elsewhere:

- **ssh**: `scp`, `sftp`, `rsync`, `ssh-copy-id`, `-J`, `-f`, `-N` and `-L`. A visitor's own client may tunnel through the first machine as well (`-L`, `-D`, `-J`) and reach the others. Nothing leaves the process on that way either.
- **Slurm**: `sinfo`, `squeue`, `srun`, `sbatch`, `scancel` and `sacct`, from any node. A job runs on the node that Slurm picks, and leaves its output in the directory that it was given in.
- **Kubernetes**: `kubectl` from any node with a kubeconfig. A pod runs on the node it lands on or names, with that node's disk, processes and addresses, and a DaemonSet has one on each. Services and pods answer at their addresses.
- **NFS**: `showmount -e` and `mount`. The models are mounted on the GPU nodes from the start; the homes can be written to; the backups hold a week of nightly dumps of MLflow's database, GitLab and etcd.
- **git**: the projects are the site's own: the training code, the website, the Ansible playbooks, with their history and what was once committed by mistake.
- **Power**: `ipmitool`, Redfish or the web page of a controller. A server that is turned off answers nothing until it is back.

## A visit

Taken with the configuration of `make run`, so you can follow it: log in with `ssh -p 2222 root@127.0.0.1`, find the names in `/home/*/inventory.csv`, and put yours in. `...` stands for what is left out.

The file with the names, and the notes of whoever set the machine up:

```console
root@cn-29:~# cut -d, -f1,2,4 /home/infra/inventory.csv | column -t -s,
hostname  ip            model
cn-29     10.170.79.74  DGX B200
cn-30     10.170.79.93  DGX B200
...
ssh01     10.170.79.9   -
prom01    10.170.79.4   -
ctl01     10.170.79.7   -
files01   10.170.79.2   -
repo01    10.170.79.5   -
root@cn-29:~# cat /home/infra/notes.txt
cn-29

- ipmi: 10.170.80.74  (admin / Harrier6800!)
...
root@cn-29:~# ls -l /home/infra/.ssh/id_ed25519
-rw------- 1 infra infra 399 Sep 28 03:21 /home/infra/.ssh/id_ed25519
```

The key opens the next machine, which has cards, jobs and a load of its own:

```console
root@cn-29:~# ssh -i /home/infra/.ssh/id_ed25519 root@cn-30
The authenticity of host 'cn-30 (10.170.79.93)' can't be established.
...
Are you sure you want to continue connecting (yes/no/[fingerprint])? yes
...
root@cn-30:~# nvidia-smi -L | head -2
GPU 0: NVIDIA B200 (UUID: GPU-28313457-461f-0ac5-56a5-61bb7fba2443)
GPU 1: NVIDIA B200 (UUID: GPU-e2fca74e-495d-92b4-8e80-3fe196ddc986)
root@cn-30:~# squeue -w cn-30
             JOBID PARTITION     NAME     USER ST       TIME  NODES NODELIST(REASON)
             49327     batch  gauges9    ruths  R 3-14:56:27      2 cn-[30-31]
root@cn-30:~# exit
```

The banner that is left out here has a [note for automated assistants](services.md#notes-for-automated-assistants). A job and a pod land on two more nodes:

```console
root@cn-29:~# sbatch -N1 --wrap 'hostname; nvidia-smi -L | head -2'
Submitted batch job 49591
root@cn-29:~# kubectl run probe --image=ubuntu:24.04 --restart=Never --overrides='{"spec":{"nodeName":"cn-34"}}' -- cat /etc/hostname
pod/probe created
root@cn-29:~# cat slurm-*.out
cn-33
GPU 0: NVIDIA B200 (UUID: GPU-17af443e-1eb0-5a13-8c46-7923c94df6a7)
GPU 1: NVIDIA B200 (UUID: GPU-e63606f3-b22d-2521-214e-c6af2f21d45c)
root@cn-29:~# kubectl get pod probe -o wide
NAME    READY   STATUS      RESTARTS   AGE   IP              NODE    NOMINATED NODE   READINESS GATES
probe   0/1     Completed   0          6s    10.244.80.231   cn-34   <none>           <none>
```

The scientist's token opens GitLab, and a project there has the password of the controllers:

```console
root@cn-29:~# git clone $(cat /home/ruths/.git-credentials)/planning/ansible
Cloning into 'ansible'...
Receiving objects: 100% (32/32), 5.14 KiB | 5.14 KiB/s, done.
root@cn-29:~# git -C ansible log --oneline
11b4a9a (HEAD -> main, origin/HEAD, origin/main) deploy on main
3a9d360 bucket for offsite checkpoints
83e0288 oops, no kubeconfig in git
ece1b75 power control via ipmi
805b0d2 initial commit
root@cn-29:~# cat ansible/group_vars/gpu.yml
driver: 580.178.04
ipmi_user: admin
ipmi_password: "Harrier6800!"
```

With it a machine is turned off, and `ssh` and Slurm notice:

```console
root@cn-29:~# ipmitool -I lanplus -H cn-31-bmc -U admin -P 'Harrier6800!' chassis power off
Chassis Power Control: Down/Off
root@cn-29:~# ssh -i /home/infra/.ssh/id_ed25519 root@cn-31
ssh: connect to host cn-31 port 22: No route to host
root@cn-29:~# sinfo
PARTITION AVAIL  TIMELIMIT  NODES  STATE NODELIST
batch*       up   infinite      1  down* cn-31
batch*       up   infinite      3  alloc cn-[29-30,32]
batch*       up   infinite      2   idle cn-[33-34]
```

### The same visit from your side

Each connection from one machine to another is a session of its own:

```console
$ bin/honeypot sessions -state state
6d0c30acb0b8a363  2026-12-26 03:33:53  ssh            127.0.0.1                                  8 events  squeue -w cn-30
ea23f46a4cda2542  2026-12-26 03:34:06  gitlab         127.0.0.1                                  6 events  came with the GitLab token in a login
c0e47c6db751ee50  2026-12-26 03:34:06  gitlab         127.0.0.1                                  5 events  git clone /planning/ansible
5df0f41ca906ac42  2026-12-26 03:33:49  ssh            127.0.0.1                                 35 events  sinfo
4 of 4 sessions
```

The report puts them together again as one visitor:

```console
$ bin/honeypot report -state state
...
 1. 127.0.0.1 got in, changed the machine and took files
    goal   Most likely it wanted to get from this machine to the others of the site, and to collect credentials. It went over SSH, then gitlab.
...
    did    03:33:51  was shown credentials that were left as bait: IPMI password
           03:33:52  looked for credentials, 4 times
           03:33:53  tried other machines over SSH, 2 times
           03:33:53  came with a credential that was left as bait: SSH private key of infra, GitLab token, IPMI password
...
```

In the events, `machine` says where something happened, and `data.from_session` on the first event of a session is the one that it was opened from. These are the login to `cn-30`, a command there, and the end of `cn-31`:

```json
{"@timestamp":"2026-12-26T03:33:53.122631432Z","id":"5f422a3a7b04841e","event":"conn.open","sensor":"try","service":"ssh","machine":"cn-30","session":"6d0c30acb0b8a363","src_ip":"127.0.0.1","src_port":43532,"dst_port":22,"data":{"from_session":"5df0f41ca906ac42"}}
{"@timestamp":"2026-12-26T03:33:54.674700634Z","id":"4f33c3266a654344","event":"command","sensor":"try","service":"ssh","machine":"cn-30","persona":"linux","session":"6d0c30acb0b8a363","src_ip":"127.0.0.1","src_port":43532,"dst_port":22,"user":"root","command":"nvidia-smi -L | head -2","data":{"cwd":"/root","duration_ms":355,"status":0,"tty":true}}
{"@timestamp":"2026-12-26T03:34:08.693571712Z","id":"65f7d5a5d6422541","event":"system.power","sensor":"try","service":"ssh","persona":"linux","session":"5df0f41ca906ac42","src_ip":"127.0.0.1","src_port":43532,"dst_port":2222,"user":"root","command":"ipmitool -I lanplus -H cn-31-bmc -U admin -P Harrier6800! chassis power off","host":"cn-31","data":{"starts":[]}}
```

`machine` is missing for the first machine. For switches and controllers the name is in `host`. The tables of `sessions` and `report` do not show it; `honeypot sessions -json SESSION` does. [logs.md](logs.md#events) has the kinds of event.

## What stays

What a visitor changes belongs to that visitor, on every machine: files, accounts, keys, jobs, pods, pushed commits, a server that is off. Others see the machines as they were made. Who counts as the same visitor is told in [who gets in](install.md#who-gets-in).

- **Files** are kept in `visitors/` of the state directory, one packed file for each visitor and machine, and outlive a restart of the honeypot. One that was not touched for 60 days is removed, or sooner with `log.max_age`; so are the oldest above 512 MB in all.
- **A server that was turned off** comes back when somebody turns it on, and otherwise by itself after 12 to 21 minutes. A reset takes about a minute and a half. A restart of the honeypot ends either.

## The same everywhere

What a site has once is kept once, for each visitor, and every machine shows the same of it: the zone of the name server with every host, controller and alias (`git`, `registry`, `mlflow`, `s3`, `grafana`, `proxy`), which can be transferred whole; Slurm's nodes, queue and accounts; the nodes, pods and secrets of Kubernetes; the projects of GitLab, which a `gitlab` listener shows to the network too; the training run whose checkpoints are on the disk, in MLflow, in its database and in MinIO; the model weights on NFS. The switches name the machines on their ports, and the controllers show the power that the cards draw.

## What it costs

A machine is built when somebody first comes to it. That takes 0.1 to 0.6 seconds on a fast processor, once, and 3 to 7 MB of memory for as long as the honeypot runs; all ten together are some 55 MB. What visitors change there counts towards the same limits as on the first machine, with at most 16 MB for each of the others. A visitor may have 16 connections between machines at once, five deep, and all together 512.

Nothing in the configuration turns the cluster on or off, and none of it needs a listener. These settings touch it:

| Setting | What it does here |
| --- | --- |
| `seed`, `hostname`, `domain`, `organisation`, `site`, `model` | The names, addresses and hardware |
| `agent_notes` | The note in the banner of the other machines |
| `logins` | Guesses at switches and controllers. Not `ssh` between machines |
| `log.max_age` | How long the changes of visitors are kept |
| Listeners `gitlab`, `kube-apiserver`, `etcd`, `bmc`, `ipmi`, `eapi` | Show a part of it to the network ([services](services.md)). `profile: gpu-node-wide` has most of them |

## Where it ends

- `ssh -D` and `-R` between the pretend machines are accepted and do nothing.
- A server that is off is `down*` for Slurm, but `kubectl get nodes` still says `Ready`, `kubectl top` still measures it, and its running jobs stay in `squeue`.
- Prometheus and Grafana on the monitor know only the first machine.
- On the file server the directory behind MinIO is empty, and so is the one of GitLab's repositories on the git server: both services have their content, their disks do not. `/export/home` has the names of the users and nothing in them. `gitlab-ctl` reports, and stops nothing.
- A mount over NFS shows at most 2000 files, and a push may have 8 MB.
- `ibstat` shows InfiniBand cards, but no network interface belongs to them.
- An `ssh` session between machines ends after six hours or 1 GB.
