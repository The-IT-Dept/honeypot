# Services

`honeypot services` prints this list for the version you have. Each entry under `listeners` in the configuration starts one:

```yaml
listeners:
  - {service: ssh, addr: ":22"}
  - {service: dns, addr: ":53", proto: both}
  - {service: telnet, addr: ":2323", options: {persona: router}}
```

`addr` is `":port"` for every address of the machine, or `"address:port"` for one. The same service may listen on many ports. A service that takes no options refuses any it is given, and `honeypot check` reports every mistake at once.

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
| `socks5`, `http-proxy` | 1080, 3128 | Open proxies. Where the client wants to go is recorded, and no connection is made: a mail server, a web page or silence in the same process answers for it, and records what it is sent. `localhost` is the pretend machine | `targets`: `answer` (the default), or `refuse` to have every connection fail |

`tls: implicit` means TLS from the first byte. The ports that always have it (465, 636, 993, 995, 5061 and 8883) need no option.

## Coins

All of it is pretended and nothing here talks to a chain, a pool or an exchange. The wallets belong to one of the staff, are made from the seed, and lie on the machine's disk too, where `geth`, `cast` and the others open them; whoever uses a key or a password of theirs anywhere on this machine is recognised by it. A visitor who sends the coins away sees the balance fall and his transaction in a block, and nobody else does. Where they were to go is an event of its own, [`funds.theft`](logs.md).

| Service | Usual port | What it is |
| --- | --- | --- |
| `geth` | 8545, 8546 | An Ethereum node with all of its API open, two accounts with money in them, and a chain that grows every twelve seconds: its blocks, transactions and receipts hold together for `web3.py`, `ethers` and `cast`. 8546 is for WebSocket. Current versions of the real one have lost `personal_…`; this one has kept it, since that is what thieves try. State is there for the last 128 blocks, and blocks older than the merge are pruned. An install that has this service, and some that have not, publish the node behind `http` and `https` too, at a few paths such as `/rpc` and under names such as `rpc.example.com` |
| `bitcoind` | 8332 | Bitcoin Core with a wallet that has no passphrase. The login is in `bitcoin.conf` on the machine, and otherwise the first that a source tries is right. `bitcoin-cli` works with it, by `sendtoaddress` as well as by raw transactions, whose signatures are checked. The node is pruned, and of a block it has the header and the names of the transactions |
| `solana` | 8899 | The RPC of a Solana node. What is sent with the key that lies on the machine is taken, for SOL and for the two tokens of dollars in the wallet |
| `monero-wallet-rpc` | 18083 | A wallet of Monero without a login |
| `xmrig` | 18088 | The console of a miner that waits, for the token that a source tries first. A pool and a wallet that are written into its configuration are recorded as a command |

In the shell there is `geth` (with `account`, `attach` and its console, which knows enough JavaScript for the scripts that go over all accounts: functions, loops, conditions and `console.log`, but no classes and nothing that comes later) or `cast` or both, and on installs whose owner has such coins `bitcoin-cli`, `solana` and `solana-keygen`. They ask the services above, and read the wallets' files themselves. Somebody who signs with a key of the machine for a node that cannot be reached has told where the coins were to go all the same: `funds.theft` with `data.sent` false.

## Devices, industry and the rest

| Service | Usual port | What it is | Options |
| --- | --- | --- | --- |
| `sip` | 5060, TCP and UDP | A telephone exchange. No call is ever connected | `tls`: as above |
| `rtsp` | 554 | A camera | |
| `mqtt` | 1883, 8883 | A message broker. Connections from one address hear each other, and nobody else | `tls`: as above |
| `modbus`, `s7comm` | 502, 102 | Industrial controllers | |
| `snmp`, `ipmi`, `ssdp` | 161, 623, 1900, all UDP | Answered with no more than was asked, or up to three times that to an address that had a TCP connection here in the last ten minutes. For SNMP the community `public` is right, and the first other one that a source tries. All answers of IPMI are longer than the question, so that only such an address gets any: the user it wants, the password of a version 1.5 login, and a hash for `admin` that is made with the password in the notes on the machine. Everybody else is recorded and hears nothing | |
| `winbox`, `bgp` | 8291, 179 | A router | |
| `x11` | 6000 | A display without access control | |
| `irc`, `minecraft` | 6667, 25565 | | |
| `finger`, `gopher`, `whois` | 79, 70, 43 | | |
| `catchall` | any, TCP or UDP | Records what is sent and guesses the protocol. Web clients get a server written in Go without pages, miners a mining pool, everybody else silence | |
