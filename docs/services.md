# Services

`honeypot services` prints this list for the version you have. Each entry under `listeners` in the configuration starts one:

```yaml
listeners:
  - {service: ssh, addr: ":22"}
  - {service: dns, addr: ":53", proto: both}
  - {service: telnet, addr: ":2323", options: {persona: router}}
```

`addr` is `":port"` for every address of the machine, or `"address:port"` for one. The same service may listen on many ports. A service that takes no options refuses any it is given, and `honeypot check` reports every mistake at once.

Or take a ready set with `profile: gpu-node`, and list only what is to be different: [which ports](install.md#which-ports).

`honeypot init` turns on what one GPU server might have open, and writes the rest as comments, in groups that `-profile` turns on: [which ports](install.md#which-ports).

All services share one pretend machine. The host name, addresses, GPUs, versions, uptime and load are the same in all of them, and an attacker who leaves a file over FTP finds it again over SSH. Whatever is in `listen` has its process, unit, package, configuration and data on that machine too, so `ps`, `systemctl` and `/etc` show what a port scan shows, and `mysql`, `psql` and `redis-cli` there speak to the same databases as from outside. Small C programs that `gcc` built are followed from their source, never run.

## Getting in

| Service | Usual port | What it is | Options |
| --- | --- | --- | --- |
| `ssh` | 22 | OpenSSH 9.6p1 on Ubuntu. The first password or key a source tries gets in, and stays the right one ([logins](install.md#who-gets-in)). Shell, `exec`, SCP and SFTP. Tunnels are recorded and never made. | `persona`: `auto` (the default: Windows for `administrator` and `DOMAIN\user`, Linux for everybody else), `linux` or `windows`. `keyboard`: `true` also offers keyboard-interactive |
| `telnet` | 23, 2323 | The same machine through telnet, or a BusyBox router | `persona`: `linux` (the default) or `router`. |
| `adb` | 5555 | An Android device with debugging open | |

## The web and names

| Service | Usual port | What it is | Options |
| --- | --- | --- | --- |
| `http`, `https` | 80, 443 | nginx in front of a sign-in page for a GPU cluster, or Caddy where the machine has HTTPS (its TLS is Go's, and so is ours), with secrets left where scanners look, one to three more of them under each name that it is asked by, and a few known products of old releases. Which products, and at which paths the site has its pages, differs between installs ([`bait`](install.md#names)). A blog in WordPress has its permalinks, feed and REST API, the injection in that API (CVE-2026-63030, CVE-2026-60137), and on some installs an add-on that lets anybody set a password (CVE-2023-32243), with the way from there to a shell. An exploit for a product that is not there gets the server's 404 and is recorded under its name all the same | |
| `dns` | 53, TCP and UDP | The authoritative server for your `zones`. Every name under them leads to the honeypot. It never asks another server, and no UDP answer is over 512 bytes, or over twice its question for an address that has not used TCP in the last ten minutes: what does not fit, and the version (`version.bind`), such a client is told to ask for over TCP. One address gets 200 answers a second; above that half of its queries are told to ask over TCP, and `dns.limited` counts them all | `any`: `true` answers for every name there is. `name_servers`, `public_ipv6`: this listener's own, instead of the configuration's |

## Models and the tools round them

| Service | Usual port | What it is |
| --- | --- | --- |
| `ollama` | 11434 | Ollama, with models that answer |
| `vllm` | 8000 | vLLM's OpenAI-compatible API |
| `litellm` | 4000 | LiteLLM proxy |
| `openwebui` | 3000 | Open WebUI, on some installs one where nobody has an account yet. Tools and functions that a visitor saves are kept, and run in the interpreter of this honeypot |
| `jupyter` | 8888 | JupyterLab, with working terminals and notebooks |
| `ray` | 8265 | Ray dashboard and its jobs API |
| `comfyui` | 8188 | ComfyUI |
| `sdwebui`, `gradio` | 7860 | Stable Diffusion web UI, and a plain Gradio app |
| `langflow` | 7860 | Langflow, of a version from before 1.3. Without its recorded pages it is one started with `--backend-only` |
| `mlflow` | 5000 | MLflow tracking server |
| `n8n` | 5678 | n8n |
| `triton` | 8000 | Triton Inference Server |
| `qdrant`, `chroma` | 6333, 8000 | Vector databases, which keep and find what is stored in them |
| `mcp` | 8000 | A Model Context Protocol server with tools worth stealing |
| `dcgm-exporter` | 9400 | NVIDIA's GPU metrics |

A browser sees the real page of Ray, Prometheus, LiteLLM and Jupyter, and one of our own for Open WebUI, with its real icons. The scripts of the other products are too large to carry, or not ours to pass on. Those that can run without pages do (Langflow, Consul, Nomad, Vault), Grafana names another host for its scripts, and the rest answer them as missing. `deploy/capture-fronts.sh` records them from a copy of the product that you run yourself, and `fronts` in the configuration names the directory they are in.

## The cluster and what runs it

| Service | Usual port | What it is | Options |
| --- | --- | --- | --- |
| `docker` | 2375 | Docker Engine without TLS. A container is a pretend machine of its own with its image's files, in which the shell of this honeypot works: `apk`, `apt` and `yum` bring what they name, a mounted `/` is the host's, and `chroot` and `nsenter` lead out to it. A program from an image that somebody brings is listed, logged and recorded with its arguments and environment, and never runs | |
| `registry` | 5000 | A container registry | |
| `kube-apiserver`, `kubelet` | 6443, 10250 | Kubernetes, over TLS, for `kubectl` as well. Pods and daemon sets are containers as above | |
| `etcd`, `consul`, `nomad`, `vault` | 2379, 8500, 4646, 8200 | Their own command line clients work with them, `etcdctl` over gRPC | `vault` has `sealed`: `true` |
| `minio` | 9000 | S3 storage | `console`: `true` for the web console, on 9001. No profile turns it on, as its scripts are not ours to pass on |
| `portainer`, `jenkins`, `argocd` | 9000, 8080, 8080 | Jenkins' jobs and builds are files under `/var/lib/jenkins` | |
| `elasticsearch`, `kibana` | 9200, 5601 | Documents that are stored are found again, with the common queries and aggregations | |
| `prometheus`, `grafana` | 9090, 3000 | | |

## Databases, directories and files

What a visitor writes to one of these is there when it looks again, from the same address, also after a restart. Nobody else sees it.

| Service | Usual port | What it is | Options |
| --- | --- | --- | --- |
| `redis` | 6379 | Redis 7.0.15 of Ubuntu 24.04, open. The usual tricks with `CONFIG SET`, modules and Lua work as far as the pretend machine goes; it copies from no master, so what a rogue one offers is not fetched | `auth`: `open` (the default), or `password` to ask for one, of which the first is right |
| `mysql`, `postgres`, `mongodb` | 3306, 5432, 27017 | The first password for a user gets in, and queries have answers. PostgreSQL has large objects, `COPY … TO PROGRAM` and functions in C, whose code is kept and never run | |
| `clickhouse`, `couchdb` | 8123, 5984 | | |
| `memcached` | 11211 | TCP only, since over UDP it would amplify attacks | |
| `ldap` | 389, 636 | | `tls`: see below |
| `zookeeper` | 2181 | | |
| `rsync` | 873 | Four modules, one of them open and read only. What is copied into the others is kept | |
| `ftp` | 21 | vsftpd. Listings and transfers use `passive_ports`. `anonymous` sees `/srv/ftp` alone, and can write to `incoming` | |
| `tftp` | 69, UDP | Takes files, and hands out none | |

## A Windows machine

These pose as another machine at the same address: a Windows Server workstation with an RTX PRO 6000.

| Service | Usual port | What it is | Options |
| --- | --- | --- | --- |
| `smb` | 445, 139 | File shares, and the ways of running commands through them. Old worms are let as far as leaving their payload | `smb1`: `false` hangs up on clients that only speak SMB 1, as a new Windows does |
| `msrpc` | 135, and one high port | Remote procedure calls: accounts, services, the registry, tasks and WMI. Listen on both, or tools that use WMI are sent nowhere | |
| `rdp` | 3389 | Remote Desktop, up to the login | `security`: `tls` (the default), in which clients send the password itself, or `nla`, as a new Windows insists on, which gives the password only if it is a common one. Clients that leave when they are offered TLS get `nla` the next time |
| `winrm` | 5985, 5986 | Remote PowerShell and `cmd.exe` | `tls`: `true` for port 5986 |
| `mssql` | 1433 | SQL Server, with `xp_cmdshell` | `encryption`: `optional` (the default) or `off` |
| `vnc` | 5900 | VNC, with a prompt and the Run box | |

## Mail and proxies

| Service | Usual port | What it is | Options |
| --- | --- | --- | --- |
| `smtp` | 25, 465, 587 | Takes mail from anybody to anybody, and sends none on. What is for the machine itself is in the mailbox | `tls`: see below |
| `pop3`, `imap` | 110 and 995, 143 and 993 | A mailbox for every user, which keeps what is put in it and what is deleted | `tls`: see below |
| `socks5`, `http-proxy` | 1080, 3128 | Open proxies; on one install in four the web proxy asks for a login first. Where the client wants to go is recorded, and no connection is made: a mail server, a web page or silence in the same process answers for it, and records what it is sent. The pages that show a proxy its own address and headers are played as well, with `public_ip`: those who look for proxies ask one first. `localhost` is the pretend machine | `targets`: `answer` (the default), or `refuse` to have every connection fail |

`tls: implicit` means TLS from the first byte. The ports that always have it (465, 636, 993, 995, 5061 and 8883) need no option.

## Devices, industry and the rest

| Service | Usual port | What it is | Options |
| --- | --- | --- | --- |
| `sip` | 5060, TCP and UDP | A telephone exchange. No call is ever connected | `tls`: as above |
| `rtsp` | 554 | A camera | |
| `mqtt` | 1883, 8883 | A message broker. Connections from one address hear each other, and nobody else | `tls`: as above |
| `modbus`, `s7comm` | 502, 102 | Industrial controllers | |
| `snmp`, `ssdp` | 161, 1900, both UDP | Answered with no more than was asked, or up to three times that to an address that had a TCP connection here in the last ten minutes. For SNMP the community `public` is right, and the first other one that a source tries | |
| `bmc` | 443 on an address of its own; 4443 beside a web site | The management controller of the server: the small computer that turns it on and off. Its web page and Redfish API (`/redfish/v1`), with the sensors, GPUs and power of the machine that `nvidia-smi` shows. This machine's is NVIDIA's; the servers round it have others. A maker's own login (`ADMIN`, `root` and `calvin`, `USERID`) works on some installs, and so do the published holes: CVE-2024-54085 and CVE-2023-34329 in AMI's, CVE-2017-12542 in iLO 4, CVE-2018-1207 in iDRAC 8. Accounts that are made stay, for `ipmi` and `ipmitool` as well. Firmware that is sent is kept as a sample, the address of an image to mount is recorded, and whoever turns the server off or restarts it finds the machine away for some minutes on every other port. On the web ports the same answers to names that begin with `bmc.`, `ipmi.`, `idrac.`, `ilo.` or `xcc.` | `make`: `nvidia` (the default), `dell`, `hpe`, `supermicro` or `lenovo` |
| `ipmi` | 623, UDP | The same controller for `ipmitool`: versions 1.5 and 2.0, sensors, users, boot device, power and the serial console, which leads to a login on the machine. The hash that a client gets before it logs in is made with the user's password, so that a cracked one works; for `admin` it is the one in the notes on the machine. Some installs take cipher 0, which asks for no proof. Before a login no answer is more than 40 bytes longer than its question | `make`: as for `bmc` |
| `eapi` | 443 on an address of its own | One of the two Arista switches that the cluster hangs from, over their HTTP API (`/command-api`). From the machine they and the controllers of the other servers can be reached as well, with `ssh` too | `switch`: `1` (the default, which is the gateway) or `2` |
| `winbox`, `bgp` | 8291, 179 | A router | |
| `x11` | 6000 | A display without access control, with a terminal of root's on it: pictures can be taken of it, and what is typed with XTEST or sent as key events runs in the shell, also by way of Alt+F2 | |
| `irc`, `minecraft` | 6667, 25565 | | |
| `finger`, `gopher`, `whois` | 79, 70, 43 | | |
| `catchall` | any, TCP or UDP | Records what is sent and guesses the protocol. Web clients get a server written in Go without pages, miners a mining pool, everybody else silence | |
