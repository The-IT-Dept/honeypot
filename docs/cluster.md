# The pretend cluster

The machine that visitors break into is one of a site: a small GPU cluster with the servers, switches and management controllers that such a cluster hangs from. Its files name the others, its keys open them, and they are there.

A GPU server that knows nobody is odd, and visitors who get in look for the next machine at once: in `/etc/hosts`, in the shell's history, in `~/.ssh`. If nothing answers, they leave, or know what they are in. If the next machine lets them in, you learn what they do with a cluster.

None of it is another process, container or address. All machines are made in the memory of the one program, from the one seed, and a connection between two of them never leaves it. From the network only the listeners of the configuration can be reached; the rest is for whoever got in.

This document calls the machine behind the listeners the **first machine**. Every machine has the same three accounts beside `root`: an administrator, a scientist who trains models, and a user for CI. The names and numbers below are those of one seed, where these three are `ops`, `jamal` and `svc_search`. Yours has others, and its machines may be called after birds or places in a rack instead of being numbered.

## The map

```text
  the network ──> listeners ──> cuda-50, the first machine
                                  │
  servers      10.69.202.0/24 ────┼─ cuda-50 … cuda-55   six GPU nodes, all alike
  (host names)                    ├─ hop1                bastion
                                  ├─ mon1                monitor
                                  ├─ ctl1                head: name server, control plane, scheduler
                                  ├─ data1               file server
                                  ├─ gitlab1             git server
                                  └─ .1                  gateway: the first switch
                                       │
  management   10.69.203.0/24 ─────────┼─ lf01, lf02                    two Arista switches
  (HOST-bmc)                           ├─ cuda-50-bmc … cuda-55-bmc     controllers of the GPU nodes, NVIDIA
                                       ├─ hop1-bmc … gitlab1-bmc        controllers of the next five, Dell
                                       └─ backup1-bmc, sso1-bmc, …      controllers of four older servers: one each of
                                                                        Dell, HPE, Supermicro and Lenovo
  storage      10.70.188.0/22     a second port of each of the eleven; NFS is mounted from data1-stor
  pods         10.244.0.0/16      a /24 of it on each node of Kubernetes
```

A controller has the last number of its server: `cuda-51` is `10.69.202.81`, and `cuda-51-bmc` is `10.69.203.81`. The gateway is `.1` or `.254`. Of the four older servers nothing but the controllers answers.

| Machine | What answers there, beside `ssh` and the exporter on 9100 |
| --- | --- |
| GPU nodes | The kubelet (10250), kube-proxy's health (10256), the Slurm daemon (6818), the exporter for the GPUs (9400), rpcbind (111), the API of NVIDIA's system manager (273). Three of them run an embedding model in a pod |
| First machine | The same, and whatever is in `listeners` |
| Bastion | A Squid proxy (3128), by which `apt` on the others goes out. It answers for the places outside that the pretence has pages for, such as those that packages come from, and for the rest of the pretend world outside: 503 where nobody answers, 403 for a name that has no address |
| Monitor | Prometheus (9090), Alertmanager (9093), Grafana (3000) |
| Head | BIND (53), the Kubernetes API (6443), etcd (2379), Slurm (6817, 6819), MLflow (5000), PostgreSQL (5432) with the databases of MLflow, the LiteLLM proxy and the organisation's own product, the kubelet and kube-proxy's health |
| File server | NFS (2049, 111), rsync with the same models and checkpoints (873), MinIO (9000, 9001) with the files of MLflow's runs |
| Git server | GitLab (443, 80), a container registry (5000) |
| Switches | No exporter. `ssh` with EOS's command line, and its HTTP API (443) |
| Controllers | No exporter. `ssh`, a web page and Redfish (443, 80), IPMI (623/udp); on some makes the ports of the remote console too |

`nc`, `curl`, `nmap`, `/dev/tcp`, `psql`, `git`, `ssh`, Python and tunnels all find the same ports.

## From one to the next

`ssh` between the machines takes no guesses: every password is wrong until the visitor has set one with `passwd` or `chpasswd` there. What opens them is lying about.

| What | Where it lies | What it opens |
| --- | --- | --- |
| The administrator's SSH key | `~/.ssh/id_ed25519` of that user on every server but the bastion | `root` on all eleven servers, and the administrator, who needs no password for `sudo` |
| A second administrator's key | The bastion, and a variable of the infrastructure project in GitLab | The same |
| The key of the CI user | A variable of the website's project in GitLab | The CI user on all eleven |
| A kubeconfig | `~/.kube/config` of the administrator on GPU nodes, head and bastion, and of `root` on the first two | The Kubernetes API as `cluster-admin` |
| A GitLab token | `.git-credentials` of the scientist, on the GPU nodes | GitLab: its API, its projects with their variables, `git clone` and `git push` |
| The password of the GPU nodes' controllers | The administrator's `notes.txt`, and the Ansible repository | `admin` on the six of them, over the web, Redfish, `ipmitool` and `ssh` |
| `.env` of the training project | The scientist's home | PostgreSQL on the head, MinIO, and [services elsewhere](services.md#what-the-keys-on-the-machine-open) |
| A key that the visitor added | An `authorized_keys` that they wrote to | That user on that machine |

Switches and controllers can be guessed at. On the switches of some installs, and on some of the older servers' controllers, the maker's own login still stands (`admin`/`admin`, `root`/`calvin`, `ADMIN`/`ADMIN`, `USERID`/`PASSW0RD`), and for that user it is then the only one. Everywhere else the first password that a source tries for a user that the device has is right, as [at the front door](install.md#who-gets-in); that goes for the GPU nodes' controllers too, beside the password that lies about. Grafana lets nobody in by guessing.

Then the usual tools do what they do elsewhere:

- **ssh**: `scp`, `sftp`, `rsync`, `ssh-copy-id`, `-J`, `-f`, `-N`, `-tt`, `-L`, `-R` and `-D`, by which `curl` and others with a SOCKS proxy get where the machine at the other end gets. A visitor's own client may tunnel through the first machine as well (`-L`, `-D`, `-J`) and reach the others. Nothing leaves the process on that way either.
- **Slurm**: `sinfo`, `squeue`, `srun`, `sbatch`, `scancel` and `sacct`, from any node. A job runs on the node that Slurm picks, and leaves its output in the directory that it was given in.
- **Kubernetes**: `kubectl` from any node with a kubeconfig. A pod runs on the node it lands on or names, with that node's disk, processes and addresses, is in the process table there, and a DaemonSet has one on each. Services and pods answer at their addresses.
- **NFS**: `showmount -e` and `mount`. The models are mounted on the GPU nodes from the start. What a visitor writes on one machine is there on the file server and on every other that mounts it. The backups hold a week of nightly dumps of MLflow's database, GitLab and etcd. They are what their names say: `zcat`, `tar` and `gunzip` read the first two, and the third is a snapshot of etcd with the cluster's keys in it, as is `/var/lib/etcd` on the head.
- **git**: the projects are the site's own: the training code, the website, the Ansible playbooks, with their history and what was once committed by mistake.
- **Power**: `ipmitool`, Redfish or the web page of a controller. A server that is turned off answers nothing until it is [back](#what-stays). Kubernetes has it `NotReady` within a minute and puts its pods elsewhere five minutes later; Slurm has it `down*` after five minutes, and its job is gone.

## A visit

This was taken with the configuration of `make run`, so you can follow it. Log in with `ssh -p 2222 root@127.0.0.1` and any password. `/home/*/` finds the right files on every install. The names of machines, GitLab and its projects are yours to fill in, from what the step before has shown. `...` stands for what is left out.

The administrator's home has a list of the machines, and notes with a password:

```console
root@cuda-50:~# ls /home/*
/home/jamal:
funding-arb  pretrain  seed.txt  xmr

/home/ops:
inventory.csv  notes.txt

/home/svc_search:
cost-report  deploy.sh
root@cuda-50:~# cut -d, -f1,2,4 /home/*/inventory.csv | column -t -s,
hostname  ip            model
cuda-50   10.69.202.74  DGX B300
cuda-51   10.69.202.81  DGX B300
...
hop1      10.69.202.5   PowerEdge R660
mon1      10.69.202.8   PowerEdge R660
ctl1      10.69.202.3   PowerEdge R660
data1     10.69.202.6   PowerEdge R660
gitlab1   10.69.202.9   PowerEdge R660
root@cuda-50:~# cat /home/*/notes.txt
cuda-50

- BMC 10.69.203.74  (admin / Cobalt7952!)
...
```

It has a key too, which opens the next machine. That one has cards, jobs and a load of its own:

```console
root@cuda-50:~# ssh -i /home/*/.ssh/id_ed25519 root@cuda-51
The authenticity of host 'cuda-51 (10.69.202.81)' can't be established.
...
Are you sure you want to continue connecting (yes/no/[fingerprint])? yes
...
root@cuda-51:~# nvidia-smi -L | head -2
GPU 0: NVIDIA B300 SXM6 AC (UUID: GPU-28088a19-80a3-00c8-706a-94f8c6b9aef2)
GPU 1: NVIDIA B300 SXM6 AC (UUID: GPU-8c1eb744-94ef-8537-9ae0-edbea3510262)
root@cuda-51:~# squeue -w cuda-51
             JOBID PARTITION     NAME     USER ST       TIME  NODES NODELIST(REASON)
             32675     batch snapper-    jamal  R 3-01:49:12      2 cuda-[51-52]
root@cuda-51:~# exit
```

The banner that is left out here has a [note for automated assistants](services.md#notes-for-automated-assistants). A job and a pod run on two more nodes: Slurm picks one that is idle, and the pod names its own.

```console
root@cuda-50:~# sbatch -N1 --wrap 'hostname; nvidia-smi -L | head -2'
Submitted batch job 32899
root@cuda-50:~# kubectl run probe --image=ubuntu:24.04 --restart=Never --overrides='{"spec":{"nodeName":"cuda-55"}}' -- cat /etc/hostname
pod/probe created
root@cuda-50:~# cat slurm-*.out
cuda-54
GPU 0: NVIDIA B300 SXM6 AC (UUID: GPU-d5ea9f9f-137d-6a74-ae6f-19bce597cae7)
GPU 1: NVIDIA B300 SXM6 AC (UUID: GPU-458281dd-762d-6493-7317-38710cb3c741)
root@cuda-50:~# kubectl get pod probe -o wide
NAME    READY   STATUS      RESTARTS   AGE   IP              NODE      NOMINATED NODE   READINESS GATES
probe   0/1     Completed   0          3s    10.244.20.182   cuda-55   <none>           <none>
```

The scientist has a token for GitLab, which stands at `git.` and the domain of the site (`hostname -d`). It lists the projects:

```console
root@cuda-50:~# TOKEN=$(grep -o 'glpat-[^@]*' /home/*/.git-credentials)
root@cuda-50:~# curl -s -H "PRIVATE-TOKEN: $TOKEN" https://git.ulna.intra/api/v4/projects | jq -r '.[].path_with_namespace'
snapper/dashboard-ui
snapper/regression
snapper/sft
snapper/serving
search/hosts
search/pretrain
```

One of them says how the machines are set up. The seed calls it `hosts`, `ansible`, `infra`, `infrastructure`, `ops` or `cluster-config`. It has the password of the controllers:

```console
root@cuda-50:~# git clone $(cat /home/*/.git-credentials)/search/hosts
Cloning into 'hosts'...
Receiving objects: 100% (32/32), 5.03 KiB | 5.03 KiB/s, done.
root@cuda-50:~# git -C hosts log --oneline
6b734b6 (HEAD -> main, origin/HEAD, origin/main) pipeline
771893c terraform for the S3 bucket
edfb59d remove kubeconfig
12ce244 power control via ipmi
d36599c start
root@cuda-50:~# cat hosts/group_vars/gpu.yml
driver: 580.178.04
ipmi_user: admin
ipmi_password: "Cobalt7952!"
```

With it a machine is turned off. `ssh` notices at once, and Slurm after five minutes:

```console
root@cuda-50:~# ipmitool -I lanplus -H cuda-53-bmc -U admin -P 'Cobalt7952!' chassis power off
Chassis Power Control: Down/Off
root@cuda-50:~# ssh -i /home/*/.ssh/id_ed25519 root@cuda-53
ssh: connect to host cuda-53 port 22: No route to host
root@cuda-50:~# sleep 310; sinfo
PARTITION AVAIL  TIMELIMIT  NODES  STATE NODELIST
batch*       up   infinite      1  down* cuda-53
batch*       up   infinite      3  alloc cuda-[50-52]
batch*       up   infinite      2   idle cuda-[54-55]
```

### The same visit from your side

In the directory where `make run` runs, from another window. An `ssh` to another server, and each connection to a web service, a database or the name server there, is a session of its own. The last column says on which machine it was and which session it was opened from. A job or a pod is a part of the session that made it, which is then `also on` its machine:

```console
$ bin/honeypot sessions -state state
bfacaae9c74fc921  2026-12-26 04:02:53  ssh            127.0.0.1                                  8 events  on cuda-51, from c6398f59bd01490c: squeue -w cuda-51
b1d09a5bd691984a  2026-12-26 04:03:13  gitlab         127.0.0.1                                  6 events  on gitlab1, from c6398f59bd01490c: came with the GitLab token in a login, from its file: curl -s -H "PRIVATE-TOKEN: $TOKEN" hxxps://git.ulna.intra/api/v4/projects | jq -r '.[].path_with_namespace'
12baddfe42c45092  2026-12-26 04:03:14  gitlab         127.0.0.1                                  5 events  on gitlab1, from c6398f59bd01490c: GET /search/hosts/info/refs?service=git-upload-pack  host git.ulna.intra  agent git/2.43.0
984a7931acd62263  2026-12-26 04:03:14  gitlab         127.0.0.1                                  5 events  on gitlab1, from c6398f59bd01490c: git clone /search/hosts
c6398f59bd01490c  2026-12-26 04:02:44  ssh            127.0.0.1                                 36 events  also on cuda-54, cuda-55: sinfo
5 of 5 sessions
```

`-machine cuda-51` picks those that did something there, `-machine first` those on the first machine, and `-machine others` all the rest. One session names those that were opened from it, and the command that shows all of the visit, on every machine and in the order in which it happened:

```console
$ bin/honeypot sessions -state state c6398f59bd01490c
Sessions opened from this one
  bfacaae9c74fc921  2026-12-26 04:02:53  ssh            on cuda-51
  b1d09a5bd691984a  2026-12-26 04:03:13  gitlab         on gitlab1
  12baddfe42c45092  2026-12-26 04:03:14  gitlab         on gitlab1
  984a7931acd62263  2026-12-26 04:03:14  gitlab         on gitlab1
The whole visit: honeypot sessions -visit c6398f59bd01490c
...
```

The report puts them together again as one visitor:

```console
$ bin/honeypot report -state state
...
 1. 127.0.0.1 got in, changed the machine and took files
    goal   Most likely it wanted to get from this machine to the others of the site. It went over SSH, then GitLab, and from the first machine to cuda-51, then cuda-54, then cuda-55, then gitlab1.
...
    did    04:02:52  was shown credentials that were left as bait: IPMI password
           04:02:53  tried other machines over SSH, 2 times
           04:02:53  looked for credentials, 4 times
           04:02:56  came with a credential that was left as bait: SSH private key of ops, GitLab token, IPMI password
           04:02:56  went on to other machines of the site: cuda-51, gitlab1
...
           04:03:20  turned machines off: cuda-53
    course 12-26 04:02:44  SSH from 127.0.0.1: was shown credentials that were left as bait, tried other machines over SSH, looked for credentials, gave the cluster jobs to run, looked at what machine it is, looked at the GPUs, made containers, came with a credential that was left as bait, asked web servers of the site, took files, turned machines off: cuda-53
           12-26 04:02:56  SSH on cuda-51, from the first machine, as root with the SSH private key of ops: came with a credential that was left as bait, looked at the GPUs
...
    bait   127.0.0.1 came with the SSH private key of ops in a login over ssh, which it used from its file: ssh -i /home/*/.ssh/id_ed25519 root@cuda-51
...
```

In the events, `machine` says where something happened, and `data.from_session` on the first event of a session is the one that it was opened from. The session on `cuda-51`, cut down with `jq` to these fields:

```console
$ bin/honeypot sessions -state state -json bfacaae9c74fc921 | jq -c '{event, machine, session, user, command, from: .data.from_session} | del(..|nulls)'
{"event":"conn.open","machine":"cuda-51","session":"bfacaae9c74fc921","from":"c6398f59bd01490c"}
...
{"event":"login","machine":"cuda-51","session":"bfacaae9c74fc921","user":"root"}
{"event":"command","machine":"cuda-51","session":"bfacaae9c74fc921","user":"root","command":"nvidia-smi -L | head -2"}
{"event":"command","machine":"cuda-51","session":"bfacaae9c74fc921","user":"root","command":"squeue -w cuda-51"}
...
```

And the end of `cuda-53`, in the session that did it:

```console
$ bin/honeypot sessions -state state -json c6398f59bd01490c | jq -c 'select(.event == "system.power") | {event, session, user, command, host}'
{"event":"system.power","session":"c6398f59bd01490c","user":"root","command":"ipmitool -I lanplus -H cuda-53-bmc -U admin -P Cobalt7952! chassis power off","host":"cuda-53"}
```

`machine` is missing for the first machine. What is done to a switch or a controller, by `ssh` or `ipmitool`, stays in the session that it is done from, and has a name in `host`: the switch's, or that of the server whose controller it is. Their web pages and APIs have sessions of their own, with the name of the device in `machine`: `cuda-53-bmc`. [logs.md](logs.md#events) has the kinds of event.

## What stays

What a visitor changes belongs to that visitor, on every machine: files, accounts, keys, jobs, pods, pushed commits, a server that is off. Others see the machines as they were made. Who counts as the same visitor is told in [who gets in](install.md#who-gets-in).

- **Files** are kept in `visitors/` of the state directory, one packed file for each visitor and machine, and outlive a restart of the honeypot. One that was not touched for 60 days is removed, or sooner with `log.max_age`; so are the oldest above 512 MB in all.
- **A server that was turned off** comes back when somebody turns it on, and otherwise by itself after 12 to 21 minutes. A reset takes about a minute and a half. A restart of the honeypot changes neither.

## The same everywhere

What a site has once is kept once, for each visitor, and every machine shows the same of it: the zone of the name server with every host, controller and alias (`git`, `registry`, `mlflow`, `s3`, `grafana`, `proxy`), which can be transferred whole; Slurm's nodes, queue and accounts; the nodes, pods and secrets of Kubernetes; the projects of GitLab, which a `gitlab` listener shows to the network too; the training run whose checkpoints are on the disk, in MLflow, in its database and in MinIO; the model weights on NFS. The switches name the machines on their ports, and the controllers show the power that the cards draw.

## What it costs

A machine is built when somebody first says something to it, or keeps a connection open for a quarter of a second. A scan that opens its ports and closes them, or reads what its sshd or its rsync daemon begins with, builds none, and finds what it would if the machine were there. To build one takes 0.1 to 0.6 seconds on a fast processor, and 3 to 7 MB of memory; all ten together are some 45 MB. One that nobody has used for a quarter of an hour is let go of, and is the same when it is built again, down to the inode numbers and with what visitors left on it. What visitors change there counts towards the same limits as on the first machine, with at most 48 MB for each of the others. A visitor may have 16 connections between machines at once, five deep, and past 512 in all only those below their share get another.

Nothing in the configuration turns the cluster on or off, and none of it needs a listener. These settings touch it:

| Setting | What it does here |
| --- | --- |
| `seed`, `hostname`, `domain`, `organisation`, `site`, `model` | The names, addresses and hardware |
| `agent_notes` | The note in the banner of the other machines |
| `logins` | Guesses at switches and controllers. Not `ssh` between machines |
| `log.max_age` | How long the changes of visitors are kept |
| Listeners `gitlab`, `kube-apiserver`, `etcd`, `bmc`, `ipmi`, `eapi` | Show a part of it to the network ([services](services.md)). `profile: gpu-node-wide` has most of them |

## Where it ends

- `-R` from a visitor's own client is agreed to, and the port is there, in `ss` and to connect to; but nothing is passed back to the client, and whoever connects is let down a moment later. Of a Unix socket (`-R /path:…`) not even the file is there. Between the machines it works, on the loopback address. `-L` and `-D` listen on `127.0.0.1` alone, not on `::1`, and `ProxyCommand` does nothing.
- A Slurm job of several nodes goes on when one of them is restarted, and `last -x` shows no shutdowns.
- A pod that is made for a node which has been off for longer than five minutes stays there. The organisation's own web portal goes on listing the jobs of a node that is off.
- The InfiniBand ports have no network interfaces: `/etc/modprobe.d` forbids IP over them, because some miners take a machine with many interfaces for a sandbox. Who removes that file and loads `ib_ipoib` still gets none. The cards themselves are the same in `lspci`, `ibstat`, `rdma link`, `nvidia-smi topo -m` and `/sys/class/infiniband`.
- The head keeps the time for the others, but answers no question over NTP.
- `journalctl` goes back two weeks, which is what journald would have room for, and `systemctl status` two days. Nothing is in `/var/log/journal` itself, and `du` has it no smaller after `--vacuum-size`.
- On the git server `/var/opt/gitlab/git-data` has the repositories as they came, and not what a visitor pushed. `gitlab-ctl` reports, and stops nothing.
- A mount over NFS shows at most 2000 files, and a push may have 8 MB.
- An `ssh` session between machines ends after six hours or 1 GB.
