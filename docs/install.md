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
sudo mkdir -p /etc/honeypot
sudo honeypot init /etc/honeypot/honeypot.yaml
sudo nano /etc/honeypot/honeypot.yaml        # public_ip, and which services
sudo honeypot check -config /etc/honeypot/honeypot.yaml
sudo install -m 0644 honeypot.service /etc/systemd/system/honeypot.service
sudo systemctl daemon-reload
sudo systemctl enable --now honeypot
systemctl status honeypot
```

If an address cannot be opened the honeypot does not start, and says which.

How many ports? One with sixty open looks like nothing on earth to a careful person, and collects from every sort of bot. One with `ssh`, `http`, `https`, `ollama`, `vllm`, `jupyter` and `dcgm-exporter` looks like what it says it is. Windows services on a machine with Linux SSH are a contradiction that a person sees and bots do not.

## 4. The firewall

Let everything in except the port of your own `sshd`, which only you may reach. Do not list the honeypot's ports one by one in a firewall on the machine: closed ports should answer as closed ports do, and the kernel does that by itself.

Restrict what goes out. The honeypot needs no connection of its own unless you turn on certificates (HTTPS to the certificate authority, and DNS) or `fetch` (HTTP and HTTPS to anywhere public). With both off, this is a complete set of rules for nftables:

```
table inet honeypot {
  chain input {
    type filter hook input priority 0; policy accept;
    tcp dport 50022 ip saddr != 198.51.100.7 drop
  }
  chain output {
    type filter hook output priority 0; policy drop;
    oif lo accept
    ct state established,related accept
    icmp type { echo-reply, destination-unreachable, time-exceeded } accept
    icmpv6 type { echo-reply, destination-unreachable, packet-too-big, time-exceeded, nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit } accept
    meta skuid 0 accept comment "updates; narrow this if you can"
  }
}
```

Replace `198.51.100.7` with your own address. Test from your open session before you save it. For certificates or `fetch`, also accept `udp dport 53`, `tcp dport 53` and `tcp dport { 80, 443 }`. A firewall outside the machine, at the provider, is better still: an intruder on the machine cannot change it.

## The unit

[`deploy/honeypot.service`](../deploy/honeypot.service) gives the honeypot a user that exists only while it runs, one capability (`CAP_NET_BIND_SERVICE`, for low ports), a read-only system, no way to start a program, a short list of system calls, and limits on memory and threads.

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

```sh
docker run -d --name honeypot --restart unless-stopped \
  --read-only --cap-drop ALL --security-opt no-new-privileges --memory 1600m --memory-swap 1600m --pids-limit 256 \
  -v honeypot-state:/var/lib/honeypot \
  -v "$PWD/honeypot.yaml:/etc/honeypot/honeypot.yaml:ro" \
  -p 22:22 -p 23:23 -p 80:80 -p 443:443 -p 8000:8000 -p 8888:8888 -p 11434:11434 \
  ghcr.io/the-it-dept/honeypot:latest
```

Without the second `-v` it runs the example configuration, which listens on everything. [`deploy/compose.yaml`](../deploy/compose.yaml) publishes all of the example's ports.

- The container runs as user 65532, so `honeypot.yaml` must be readable by that user: `sudo chown 65532 honeypot.yaml && sudo chmod 400 honeypot.yaml`.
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
