# Installing

## Before you start

**Use a machine with nothing else on it.** The honeypot is written so that nothing an attacker sends can reach its host, and this repository tests that. Assume it will fail one day all the same. A small virtual machine with one or two CPUs and 2 GB of memory is enough. It should hold no keys, no data and no way into anything of yours: no VPN, no shared SSH keys, no cloud role, no credentials for backups.

**Ask first.** Read your provider's terms, and get written permission from whoever is responsible for the network if that is not you. The machine will look hacked to anybody who scans it, because that is its job, and your provider will have complaints about it. Tell them beforehand what it is. Nothing should leave the machine but answers to connections, so a report that it is attacking somebody is either wrong or urgent.

**Keep it apart.** In a cloud, give it an account or project of its own, and no instance role. At home or in an office, put it on a network of its own that can reach nothing else.

## 1. Move your own SSH first

The honeypot takes port 22, and the real `sshd` has to be somewhere else before it does. The order matters: get this wrong and you lose the machine.

```sh
sudo mkdir -p /etc/ssh/sshd_config.d
printf 'Port 50022\nPasswordAuthentication no\nPermitRootLogin no\n' | sudo tee /etc/ssh/sshd_config.d/10-admin.conf
sudo sshd -t
```

On Ubuntu 24.04, systemd listens on the port for `sshd`, and takes the new one up only after a reload:

```sh
sudo systemctl daemon-reload
sudo systemctl restart ssh.socket 2>/dev/null || sudo systemctl restart ssh
```

Allow the new port in your provider's firewall, from your own address only. **Keep this session open**, and from another window check that `ssh -p 50022 you@server` works. Only then go on. Choose any port you like, outside the honeypot's `passive_ports`. If your provider has a serial or web console, check that it works as well.

## 2. Free the ports

`sudo ss -tulpn` shows what listens. The usual one in the way is `systemd-resolved`, which holds port 53 on `127.0.0.53`:

```sh
sudo mkdir -p /etc/systemd/resolved.conf.d
printf '[Resolve]\nDNSStubListener=no\n' | sudo tee /etc/systemd/resolved.conf.d/honeypot.conf
sudo ln -sf /run/systemd/resolve/resolv.conf /etc/resolv.conf
sudo systemctl restart systemd-resolved
```

If `sudo` says `unable to resolve host` after that, the machine does not know its own name: `echo "127.0.1.1 $(hostname)" | sudo tee -a /etc/hosts`.

Instead of `0.0.0.0` you can listen on the public address alone: `addr: "203.0.113.10:53"`.

## 3. Install

There is no release yet, so build the program. Do that on your own computer, which needs [Go](https://go.dev/dl/) 1.21 or later and may run macOS, and copy it to the server with its unit:

```sh
git clone https://github.com/The-IT-Dept/honeypot && cd honeypot
GOOS=linux GOARCH=amd64 make build                                    # arm64 for an ARM server
scp -P 50022 bin/honeypot deploy/honeypot.service you@server:
```

When there are [releases](https://github.com/The-IT-Dept/honeypot/releases), their archives have the same two files, and [SECURITY.md](../SECURITY.md#checking-a-release) says how to check one. On the server, put them in place:

```sh
sudo install -m 0755 honeypot /usr/local/bin/honeypot
sudo useradd --system --no-create-home --shell /usr/sbin/nologin honeypot
sudo mkdir -p /etc/honeypot
sudo honeypot init /etc/honeypot/honeypot.yaml
sudo nano /etc/honeypot/honeypot.yaml        # public_ip, and which services
sudo honeypot check -config /etc/honeypot/honeypot.yaml
sudo install -m 0644 honeypot.service /etc/systemd/system/honeypot.service
sudo systemctl daemon-reload
sudo systemctl enable --now honeypot
systemctl status honeypot
```

The user is for the [firewall](#4-the-firewall), which has to know the honeypot by a name that stays. Without it systemd makes one up at each start, and everything else works the same.

`check` goes by the same rules as `run`, and says everything that is wrong at once. What it calls wrong keeps the honeypot from starting: an option that a service does not have, two services on a port, a port that something else holds. What it only warns of works, and may not be what you meant: no `public_ip` or one that nobody can reach, a domain that this machine does not answer for, certificates that nothing would ask for.

It tries each port, and those of a running honeypot are taken by that. So after a change of the file, look at everything else, and restart only if it is right:

```sh
sudo honeypot check -bind=false && sudo systemctl restart honeypot
```

### Which ports

`init` turns on five to nine listeners that a careless owner of one GPU server might have: SSH, a web site, and three to six of Docker, Redis and what models are run and watched with, sometimes on the port next to the usual one. The seed chooses, so installs differ. The rest are in the file as comments, in groups. Take the `#` off one, or name groups to begin with, in place of the `init` above. It never writes over a file, since the seed in it is a machine:

```sh
sudo honeypot init -profile gpu-server,databases /etc/honeypot/honeypot.yaml
sudo honeypot init -profile everything /etc/honeypot/honeypot.yaml
```

The other way is a `profile` in the configuration, or `init -profile gpu-node`, which writes that. The honeypot then makes the list at each start, by the seed, so a new version may bring better ones:

```yaml
profile: gpu-node
listeners:
  - {service: ssh, addr: ":2222"}      # in place of the profile's own
  - {service: docker, addr: "off"}     # without this one
  - {service: telnet, addr: ":23"}     # and this one more
```

| `profile` | What it is |
| --- | --- |
| `gpu-node` | One server of a cluster, 4 to 12 ports, mostly 7 to 11: SSH, a web site, vLLM or Ollama, Ray, Jupyter, the exporter for the GPUs, Docker, the kubelet, SNMP, and the management controller with its web page and IPMI. The most believable |
| `gpu-node-wide` | The same machine as the only one of its cluster, some 18 to 26 ports: the control plane, etcd, a registry, object storage, Consul, Vault, a model gateway, databases, monitoring, and on one in four the Ethereum node of somebody who works there. Careless, but there are such machines |
| `everything` | Every service, for collectors |

What belongs together, if you make a list yourself:

- One machine has one system. Leave `rdp`, `smb`, `winrm`, `mssql` and `vnc`, which is the desktop of the Windows machine, to an address of their own, and `modbus`, `rtsp`, `adb`, `winbox` and `sip` to others still: nothing that runs vLLM is also a camera.
- `bmc` and `ipmi` go together. A real controller has an address of its own; give it one if you have it (`addr: "203.0.113.11:443"`), and otherwise a port such as 4443, 8443 or 10443, as somebody would have forwarded it. `make` has to be what a scanner can believe beside the rest: leave it alone on this machine's address.
- `kubelet` without `kube-apiserver` is a worker, which most are. `etcd` and `kube-apiserver` without `kubelet` are odd, and so are `nomad` and Kubernetes on one machine.
- `memcached`, `redis`, `postgres` and `rsync` are left open on servers of every sort. `couchdb`, `clickhouse`, `zookeeper` and `ldap` belong to a larger cluster: take one or two of them, not all.
- `smtp`, `ftp` and `telnet` bring the most bots for the least trouble, and a GPU server has none of them. With `smtp` it is a mail server besides, for which 25 and 587 go together. `telnet` is best as `persona: router` on an address of its own.
- A node of a coin is what somebody runs on the side where there is disk to spare: take one of `geth`, `bitcoind`, `solana` and `monero-wallet-rpc`. `xmrig` is on a machine that others were on before.
- `socks5`, `http-proxy` and `tftp` are what intruders install, or what a router has. One of them on a server is believable, all three are not. `x11` is a workstation's, or a server's that draws on its cards.

A longer list collects more and is easier to recognise. Every open port is one more thing to compare with the source of this program, and a set of ports that is the same on every honeypot is found with one scan, or one search in the indexes that scan for everybody. All 13 of `gpu-server` are such a set, and so is what the compose file publishes by itself.

The groups are `gpu-server`, `dns`, `models`, `cluster`, `databases`, `windows`, `mail`, `files`, `devices`, `hardware`, `industrial`, `coins` and `odd`. Each one you add collects from another sort of bot, and makes the machine harder to believe: `windows` beside Linux SSH is a contradiction that a person sees and bots do not. `everything` is for collectors. It has 114 listeners, answers as every product there is, and looks like nothing on earth to a careful person.

`ignore` in the configuration takes addresses and networks of your own, such as a monitoring service: they are served like anybody else, and nothing is recorded.

### Who gets in

By default the first password a source tries for a user name is right, and from then on it is the only right one for that source, on every service, until a day after its last login. So everybody gets in, and somebody who tries a second password to see whether the machine takes anything is refused. `passwd`, `chpasswd` and keys planted in `authorized_keys` change what is right, for the source that did it. A source gets at most three user names that the machine does not have.

Each source has a machine of its own: what it changes, breaks or stops is still so when it returns. Another address comes to the same machine, with what the first has left there, when it logs in with a password that the first has set, an account that it made, a key that it planted in an `authorized_keys`, or one of the machine's own private keys that it took; the log then has a `source.linked`. What decides is how rare the thing is, because a worm plants one key on thousands of machines and its password is in every list: a key that is on more than three machines, or a secret that has brought eight networks already, brings nobody together. Whoever has the key of a worm is let in all the same, on a machine of its own where that key is planted too, and the log has a `source.key`. `last`, `lastb`, `lastlog`, `w`, `/var/log/auth.log` and the journal show the logins of every address on that machine, the refused ones too. After `reboot`, `shutdown` or `halt` the machine is away for that source for some minutes, on every port, and comes back with a new boot ID, the same files, and what was set to start with it. Its kernel is the host's, so a connection in that time is reset rather than left without an answer, and ping still works.

`logins: {policy: any}` takes everything, always. `reject_first` refuses that many credentials from each source before the first is right.

### What visitors start

A web server or a shell that an intruder leaves on a port answers to them inside the pretend machine, and nobody reaches it from the network. That is the default. With

```yaml
visitor_ports: 8000-8999
```

the honeypot opens a port of that range when a program of a visitor's listens on it, on more than loopback, and closes it when the program ends. Whoever left it gets to it from the address that they came from, or one that was [linked](#who-gets-in) to it. Everybody else gets what `catchall` answers, and is recorded: were it otherwise, a visitor could spread files or pages from your address. Nothing is passed on to another host, whatever the program says.

At most 64 programs are open at once, four of one source, each for twelve hours. A connection ends after half an hour or 256 MB, there are 64 at once, and what they are sent is held to 128 KB a second for one source and 512 KB for all together, so that somebody who comes for a pretend checkpoint of 200 GB waits, and costs little. The range is above 1023, has at most 2000 ports, and must leave out `passive_ports` and the port of your own SSH. Ports of listeners in it stay theirs. Your provider's firewall must let the range in, and Docker must publish it.

### Names

The host names, domains, people, projects and page titles come from the seed, those of [the other machines](cluster.md) too. `honeypot init` writes the ones it picked into the file as comments; set `hostname`, `domain`, `windows_hostname`, `windows_domain`, `organisation` or `site` to choose your own. Changing them later turns the machine into another one for whoever has been there before.

`bait: seeded` lets each web port pose as a few products that go together. `bait: all` answers as every product there is, and gives the machine a cloud's metadata service as well, which a server in a rack does not have.

## 4. The firewall

Let everything in except the port of your own `sshd`, which only you may reach. Do not list the honeypot's ports one by one in a firewall on the machine: closed ports should answer as closed ports do, and the kernel does that by itself.

Let nothing of the honeypot's out but answers. It opens no connection of its own unless you turn on certificates or `fetch`. The rest of the system needs its updates, its clock and its name server, so these rules for nftables leave it alone. Write them to `/etc/nftables.conf`, with your own address for `198.51.100.7`. If the file holds rules of yours already, add the tables to those instead.

```nft
#!/usr/sbin/nft -f
# The first two lines let the file be loaded again. "flush ruleset" would take Docker's rules with it.
table inet honeypot
delete table inet honeypot
table inet honeypot {
  chain input {
    type filter hook input priority 0; policy accept;
    ct state established,related accept
    ip saddr 198.51.100.7 tcp dport 50022 accept
    # ip6 saddr 2001:db8:7::/64 tcp dport 50022 accept
    tcp dport 50022 drop
  }
  chain output {
    type filter hook output priority 0; policy accept;
    oif lo accept
    # For certificates, fetch or notify:
    # meta skuid "honeypot" meta l4proto { tcp, udp } th dport { 53, 80, 443 } accept
    meta skuid "honeypot" ct state new drop
  }
}
```

The rule needs the user of step 3, by its name. Matching the service's cgroup looks neater, but nftables finds that when it loads the rules and not again, so the rule is dead after the first restart of the service.

Load the rules for two minutes, so that a mistake cannot lock you out for good:

```sh
sudo sh -c 'nft -f /etc/nftables.conf && sleep 120; nft delete table inet honeypot'
```

Meanwhile, from other windows, see that you can still log in, that the port is closed from anywhere else (a telephone's network will do, over IPv6 too), and on the server that the system can get out and the honeypot cannot:

```sh
sudo apt update && timedatectl
sudo -u honeypot timeout 5 bash -c 'exec 3<>/dev/tcp/1.1.1.1/443' && echo OPEN || echo closed
```

When all of it is right, stop that command with Ctrl-C, or it takes the rules away when its time is up, and make them permanent:

```sh
sudo systemctl enable nftables && sudo nft -f /etc/nftables.conf
```

If your own address changes, these rules shut you out as well: know how to reach the console. A firewall outside the machine, at the provider, is better still, since an intruder on the machine cannot change it. Have both.

### Room for a flood

Rules with `ct state` make the kernel keep a list of all connections, 65536 on a machine with 2 GB, and each stays there for two minutes after its end. Some 550 connections a second fill that. The kernel then drops whatever is new, your own SSH too. Give the list more room, and less time to what is over:

```sh
echo nf_conntrack | sudo tee /etc/modules-load.d/honeypot.conf
printf 'net.netfilter.nf_conntrack_%s\n' max=262144 tcp_timeout_time_wait=10 tcp_timeout_syn_recv=20 | sudo tee /etc/sysctl.d/90-honeypot.conf
sudo modprobe nf_conntrack && sudo sysctl -p /etc/sysctl.d/90-honeypot.conf
```

The first line is for the next start: the settings exist only once that module is there. A full list takes about 80 MB. `sudo sysctl net.netfilter.nf_conntrack_count` says how long it is now, and `sudo dmesg | grep conntrack` whether it was ever full.

### What thieves are sent

A visitor who takes a file gets it, for as long as it takes, be it 40 GB of weights. It is made up while it is sent, so it costs no disk and little else but transfer, and `limits` in the configuration say how much of that there is:

| | Default | |
| --- | --- | --- |
| `upload` | 6000000 | bytes a second for all visitors together |
| `upload_per_source` | 3000000 | for one, however many connections they open |
| `upload_daily` | 30000000000 | bytes a day for all: about 900 GB a month if somebody is at it all the time |
| `upload_per_source_daily` | 20000000000 | and for one |

The first 9 to 15 MB (which depends on the seed) go fast, and then the rate falls gently to `upload_per_source`, and wanders a little all the time. What goes faster than that for all sources together comes out of one pool, so that a hundred addresses get no more than `upload` for long. Nobody is cut off when a day's bytes are used up: it goes on as slowly as they come back. If your provider counts what you send, set `upload_daily` to a thirtieth of what you want to spend in a month. A connection over which a file moves outlives `limits.session`, for at most four days, and is counted like any other in `connections` and `connections_per_source`.

## The unit

[`deploy/honeypot.service`](../deploy/honeypot.service) gives the honeypot a user of its own, one capability (`CAP_NET_BIND_SERVICE`, for low ports), a read-only system, no way to start a program, a short list of system calls, and limits on memory and threads.

It also refuses packets to and from private, link-local and metadata addresses. Two things follow:

- If your resolver has a private address, as in most clouds, name lookups for certificates and `fetch` fail until you allow it.
- You cannot test the honeypot from inside your own network until you allow that.

Both are a line in a drop-in, `sudo systemctl edit honeypot`:

```ini
[Service]
IPAddressAllow=10.0.0.2
```

### Memory

The numbers in the unit are for a machine with 2 GB. `GOMEMLIMIT` is the one to change: every limit inside follows it.

| Part of `GOMEMLIMIT` | At 1000 MiB | For |
|---|---|---|
| 22% | 220 | the honeypot itself: eleven machines, all services, the dashboard. Around 100 at rest |
| 25% | 250 | what visitors' programs, uploads and connections hold |
| 12% | 120 | files that visitors leave, on all machines together |
| 10% | 100 | containers that they start or look into, and images |
| 6% | 60 | what they store in databases, mailboxes and the like |
| **75%** | **750** | **the most that can be in use.** Past it, the programs that have grown are stopped |
| 25% | 250 | room for what is no longer in use and not collected yet |

`MemoryHigh` has to be about 400 MB more, for the kernel counts what the table does not: the program itself, buffers of connections, files just written. `MemoryMax` is 150 MB above that, and the system keeps the rest, some 400 MB. For a machine with 4 GB take `GOMEMLIMIT=2400MiB`, `MemoryHigh=3000M` and `MemoryMax=3300M`. Below 700 MiB visitors would notice. Without `GOMEMLIMIT` the honeypot takes 1000 MiB, or seven tenths of what its control group may have if that is less.

Files of visitors who are gone go to the state directory and come back with them, and so do whole machines that nobody has been to for a quarter of an hour. When more than half of the limit is in use this happens after five minutes, and when two thirds are, or the control group comes within a tenth of its own limit, after half a minute. Then the log says `memory is short`, and large new things are refused until it says `there is memory to spare again`. If you see that often, look at the dashboard for who is there, or give it more.

`systemctl reload honeypot` opens the event log again, for use after something has moved it. A changed configuration needs a restart, which ends every session.

## Docker

Steps 1, 2 and the [firewall](#4-the-firewall) are the same. Until there is a release there is no image to pull either. Build it under the name that it will have, with Docker's `buildx`, which Ubuntu has as `docker-buildx`, in a clone of the repository:

```sh
docker build -t ghcr.io/the-it-dept/honeypot:latest .
```

It takes a minute or two. For a small server build it elsewhere, with `--platform linux/amd64` if that is another kind of processor, and bring it over: `docker save ghcr.io/the-it-dept/honeypot:latest | ssh -p 50022 you@server sudo docker load`.

The image holds an example configuration, with no `public_ip` and no dashboard, so write your own first:

```sh
docker run --rm ghcr.io/the-it-dept/honeypot:latest init - > honeypot.yaml     # -profile as above
nano honeypot.yaml                                                              # public_ip, and which services
ports=$(sed -n 's/^  - {.*addr: ":\([0-9]*\)".*/-p \1:\1/p' honeypot.yaml)       # a -p for each of them
sudo chown 65532 honeypot.yaml && sudo chmod 400 honeypot.yaml                  # the container's user, and it holds the seed
docker network create -o com.docker.network.bridge.name=honeypot0 honeypot
docker run -d --name honeypot --restart unless-stopped --network honeypot \
  --read-only --cap-drop ALL --security-opt no-new-privileges --memory 1600m --memory-swap 1600m --pids-limit 256 \
  -v honeypot-state:/var/lib/honeypot \
  -v "$PWD/honeypot.yaml:/etc/honeypot/honeypot.yaml:ro" \
  $ports \
  ghcr.io/the-it-dept/honeypot:latest
```

Publish the ports of the listeners that your file has, and no others: Docker answers on those itself, and hangs up. A listener with `proto: udp` or `both` needs its port as `-p 53:53/udp` too, and `passive_ports` as `-p 50100-50150:50100-50150`. [`deploy/compose.yaml`](../deploy/compose.yaml) does the same with all of the example's ports, in the same groups.

In a container the honeypot's packets are forwarded, and have no user that the rules above could match. In place of the chain `output`, and of step 3's user, take these:

```nft
table inet honeypot {
  chain forward {
    type filter hook forward priority 0; policy accept;
    iifname "honeypot0" ct state new drop
  }
  chain container {
    type filter hook input priority 0; policy accept;
    iifname "honeypot0" ct state new drop
  }
}
```

The second chain keeps the container from the services of its host. For certificates or `fetch`, put `iifname "honeypot0" meta l4proto { tcp, udp } th dport { 53, 80, 443 } accept` first in `forward`.

- For the dashboard, set `admin.addr: ":8099"` and a token, and publish it on loopback only: `-p 127.0.0.1:8099:8099`.
- Clients' addresses are right for IPv4. For IPv6, turn on `ip6tables` in Docker, or every client seems to be Docker's own gateway.
- Docker's published ports go past `ufw`. Use the provider's firewall.
- A container shares the kernel with its host. It is no reason to skip the separate machine.

Other commands work in the same container: `docker exec honeypot /honeypot report`.

## A domain

With a domain, every name under it leads to the honeypot, and it can have real certificates. Buy one for this. Anything in it that you use yourself will stop working. In what follows, `example.com` stands for it and `203.0.113.10` for the machine.

1. In the configuration, set `public_ip`, put the domain in `zones`, and take the `#` off the listener `dns` on port 53. That port has to be free ([step 2](#2-free-the-ports)) and open at the provider, for TCP and UDP. Set `public_ipv6` only if that address reaches this machine: names lead there as well, and the certificate authority tries it first.
2. Restart it, and ask it from another machine:

   ```sh
   dig @203.0.113.10 anything.example.com A +short
   dig @203.0.113.10 example.com NS +short
   dig @203.0.113.10 example.com SOA +tcp +short
   ```

   These show `203.0.113.10`, then `ns1.example.com.` and `ns2.example.com.`, then a line that begins with `ns1.example.com.`. If one of them times out, the port is not open.
3. At the registrar, make `ns1.example.com` and `ns2.example.com` the domain's name servers, both with the machine's address. That is often called glue, or a child name server, and is a form of its own.
4. After some minutes, or a day at a slow registry, see that the world finds it:

   ```sh
   dig +trace anything.example.com A
   ```

   The last answer is `anything.example.com.` with your address, `from 203.0.113.10#53(ns1.example.com)`. If it stops at the servers of `com.`, the registrar has not passed it on.

### Certificates

Every certificate is published in the transparency logs for good, with the name in it, and scanners read those logs. That is the reason to have some, and the reason not to put your own name in the domain. `wildcard: true` gets two for each zone, `*.example.com` and `example.com`, proven through the honeypot's own DNS service. `per_host_daily` gets them for single names, as clients ask for those, and needs `http` on port 80 or `https` on port 443.

For this the honeypot has to go out: take the `#` off the line "For certificates, fetch or notify" in the [firewall](#4-the-firewall), and load it again. If the machine's resolver has a private address, that needs a line in [the unit](#the-unit) too.

Authorities limit how often one may try and fail, so begin with the one that Let's Encrypt has for tests, whose certificates no browser accepts:

```yaml
acme:
  enabled: true
  email: ""      # or yours: only the authority sees it
  ca: "https://acme-staging-v02.api.letsencrypt.org/directory"
  wildcard: true
  per_host_daily: 0
```

```sh
sudo honeypot check -bind=false && sudo systemctl restart honeypot
sudo journalctl -u honeypot -f          # "certificate issued" for both names, within some minutes
echo | openssl s_client -connect 203.0.113.10:443 -servername www.example.com 2>/dev/null | openssl x509 -noout -issuer -subject
```

The issuer has `(STAGING)` in its name. Then set `ca: ""`, throw away what the test left, and begin again:

```sh
sudo sh -ec 'systemctl stop honeypot; rm -rf /var/lib/private/honeypot/certs; systemctl start honeypot'
```

That directory also counts what was asked for. When a try for a single name fails, nothing more is asked for that day for this name, nor for any other for an hour, then two, and so on up to a day, since they mostly fail for one reason: a port that is closed, or a `public_ipv6` that leads elsewhere. Once you have put that right, the same command starts afresh. Do not use it for anything else, since real certificates have to be asked for again: Let's Encrypt gives the same names only five times a week.

## Backup and moving

Everything worth keeping is in the state directory, and in `/etc/honeypot/honeypot.yaml`. `identity.json` holds the seed, the first start and every name that was chosen, from which the whole machine is made: keep it and the honeypot is the same server after an upgrade or on a new host, with the same names and SSH host keys. If you give it another name, place or model in the configuration, the rest is chosen again to agree with it. Lose it and the next start is a different one.

`/var/lib/honeypot` is only a link, which systemd makes; a copy of that holds nothing. The data is behind it:

```sh
sudo systemctl stop honeypot
sudo sh -c 'umask 077; tar czf /root/honeypot.tgz -C /var/lib/private/honeypot . -C /etc/honeypot honeypot.yaml'
sudo systemctl start honeypot
sudo tar tzf /root/honeypot.tgz | grep identity.json
```

The archive holds live malware, the seed and people's passwords. Keep it as such, and expect a virus scanner to find it.

On a new machine, go through the installation up to `init`. Then, before the honeypot starts for the first time, put everything back:

```sh
sudo mkdir /var/lib/honeypot
sudo tar xzf /root/honeypot.tgz -C /var/lib/honeypot
sudo mv /var/lib/honeypot/honeypot.yaml /etc/honeypot/honeypot.yaml
sudo systemctl enable --now honeypot
```

systemd moves the directory to its place and gives it to the service. Where the honeypot has run before, stop it, and empty its directory instead of making one:

```sh
sudo systemctl stop honeypot
sudo find /var/lib/private/honeypot -mindepth 1 -delete
sudo tar xzf /root/honeypot.tgz -C /var/lib/private/honeypot
sudo mv /var/lib/private/honeypot/honeypot.yaml /etc/honeypot/honeypot.yaml
sudo chown -R honeypot: /var/lib/private/honeypot
sudo systemctl start honeypot
```

A file that you put back alone belongs to root, and the honeypot does not start with one that it cannot read: `sudo chown honeypot: FILE`. `honeypot check` finds those.

## Upgrading

Get the new program and its unit as in [step 3](#3-install): `git pull`, and build again. Where they are on the server:

```sh
sudo cp /usr/local/bin/honeypot /usr/local/bin/honeypot.old
sudo install -m 0755 honeypot /usr/local/bin/honeypot
sudo honeypot check -bind=false && sudo systemctl restart honeypot
```

It is the same machine afterwards. The new unit may differ too: `diff honeypot.service /etc/systemd/system/honeypot.service`. If you take that, `sudo systemctl daemon-reload` comes before the restart.
