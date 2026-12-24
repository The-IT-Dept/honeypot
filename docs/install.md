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

Instead of `0.0.0.0` you can listen on the public address alone: `addr: "203.0.113.10:53"`.

## 3. Install

Take the archive for your machine from the [releases](https://github.com/The-IT-Dept/honeypot/releases), check it, and put the files in place:

```sh
sha256sum -c --ignore-missing checksums.txt
gh attestation verify honeypot_*_linux_amd64.tar.gz -R The-IT-Dept/honeypot   # needs the gh program
tar xzf honeypot_*_linux_amd64.tar.gz && cd honeypot_*_linux_amd64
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

`check` goes by the same rules as `run`. What it calls wrong keeps the honeypot from starting. What it only warns of works, and may not be what you meant: no `public_ip`, one that nobody can reach, or a domain that this machine does not answer for.

### Which ports

`init` turns on the listeners of one GPU server whose owner was careless: SSH, a web site, Docker, Redis, and what models are run and watched with, 14 ports in all. The rest are in the file as comments, in groups. Take the `#` off one, or name groups to begin with:

```sh
sudo honeypot init -profile gpu-server,databases /etc/honeypot/honeypot.yaml
sudo honeypot init -profile everything /etc/honeypot/honeypot.yaml
```

The groups are `gpu-server`, `dns`, `models`, `cluster`, `databases`, `windows`, `mail`, `files`, `devices`, `industrial` and `odd`. Each one you add collects from another sort of bot, and makes the machine harder to believe: `windows` beside Linux SSH is a contradiction that a person sees and bots do not. `everything` is for collectors. It has more than ninety listeners, answers as every product there is, and looks like nothing on earth to a careful person.

`ignore` in the configuration takes addresses and networks of your own, such as a monitoring service: they are served like anybody else, and nothing is recorded.

### Who gets in

By default the first password a source tries for a user name is right, and from then on it is the only right one for that source, on every service, until a day after its last login. So everybody gets in, and somebody who tries a second password to see whether the machine takes anything is refused. `passwd`, `chpasswd` and keys planted in `authorized_keys` change what is right, for the source that did it. A source gets at most three user names that the machine does not have.

Each source has a machine of its own: what it changes, breaks or stops is still so when it returns. Another address joins it by logging in with a password that only the first can have set, or with a key it planted; the log then has a `source.linked`. After `reboot`, `shutdown` or `halt` the machine is away for that source for some minutes, on every port, and comes back with a new boot ID, the same files, and what was set to start with it. Its kernel is the host's, so a connection in that time is reset rather than left without an answer, and ping still works.

`logins: {policy: any}` takes everything, always. `reject_first` refuses that many credentials from each source before the first is right.

### Names

The host names, domains, people, projects and page titles come from the seed. `honeypot init` writes the ones it picked into the file as comments; set `hostname`, `domain`, `windows_hostname`, `windows_domain` or `organisation` to choose your own. Changing them later turns the machine into another one for whoever has been there before.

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
    # For certificates, or fetch:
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

When all of it is right, make it permanent:

```sh
sudo systemctl enable nftables && sudo nft -f /etc/nftables.conf
```

If your own address changes, these rules shut you out as well: know how to reach the console. A firewall outside the machine, at the provider, is better still, since an intruder on the machine cannot change it. Have both.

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

`systemctl reload honeypot` opens the event log again, for use after something has moved it. A changed configuration needs a restart, which ends every session.

## Docker

Steps 1, 2 and the [firewall](#4-the-firewall) are the same. The image holds an example configuration, with no `public_ip` and no dashboard, so write your own first:

```sh
docker run --rm ghcr.io/the-it-dept/honeypot:latest init - > honeypot.yaml     # -profile as above
nano honeypot.yaml                                                              # public_ip, and which services
sudo chown 65532 honeypot.yaml && sudo chmod 400 honeypot.yaml                  # the container's user, and it holds the seed
docker network create -o com.docker.network.bridge.name=honeypot0 honeypot
docker run -d --name honeypot --restart unless-stopped --network honeypot \
  --read-only --cap-drop ALL --security-opt no-new-privileges --memory 1600m --memory-swap 1600m --pids-limit 256 \
  -v honeypot-state:/var/lib/honeypot \
  -v "$PWD/honeypot.yaml:/etc/honeypot/honeypot.yaml:ro" \
  -p 22:22 -p 80:80 -p 443:443 -p 8000:8000 -p 8888:8888 -p 11434:11434 \
  ghcr.io/the-it-dept/honeypot:latest
```

Publish the ports of the listeners you kept. [`deploy/compose.yaml`](../deploy/compose.yaml) does the same with all of the example's ports, in the same groups.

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

## DNS and certificates

To have every name under a domain lead to the honeypot, put the domain in `zones`, set `public_ip`, run the `dns` service on port 53 with `proto: both`, and at the registrar set the domain's name servers to `ns1.` and `ns2.` of itself, with the machine's address as glue for both. Use a domain bought for this. Anything in it that you use yourself will stop working.

With `acme.wildcard: true` the honeypot then gets one certificate for `*.your-domain` and the domain itself, answering the proof through its own DNS service. `per_host_daily` gets certificates for single names as clients ask for them. Every certificate is published in the transparency logs for good, with the name in it, and scanners read those logs: that is the reason to do it, and the reason not to put your own name in the domain.

## Upgrading and moving

Everything worth keeping is in the state directory. `identity.json` in it holds the seed and the first start, from which the whole machine is made: keep it and the honeypot is the same server after an upgrade or on a new host, with the same SSH host keys. Lose it and the next start is a different one.
