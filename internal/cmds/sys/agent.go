package sys

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // that is how known_hosts hides names
	"encoding/base64"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

func init() {
	bin(sshAgent, "ssh-agent")
	bin(sshAdd, "ssh-add")
	bin(sshKeyscan, "ssh-keyscan")
	sbin(tc, "tc")
	sbin(bridge, "bridge")
}

// agentKey is a key that an agent holds.
type agentKey struct{ Name, Pub string }

func sshAgent(ctx context.Context, p *shell.Proc) int {
	o, bad := getopt("+c s D d k a: E: O: P: t:", p.Args)
	if bad != "" {
		warn(p, "unknown option -- %s\nusage: ssh-agent [-c | -s] [-Dd] [-a bind_address] [-E fingerprint_hash]\n                 [-O option] [-P allowed_providers] [-t life]\n       ssh-agent [-a bind_address] [-E fingerprint_hash] [-O option]\n                 [-P allowed_providers] [-t life] command [arg ...]\n       ssh-agent [-c | -s] -k", strings.TrimLeft(bad, "-"))
		return 1
	}
	csh := o.has("c") || !o.has("s") && strings.HasSuffix(p.Getenv("SHELL"), "csh")
	if o.has("k") {
		pid, err := strconv.Atoi(p.Getenv("SSH_AGENT_PID"))
		switch {
		case p.Getenv("SSH_AGENT_PID") == "":
			warn(p, "SSH_AGENT_PID not set, cannot kill agent")
			return 1
		case err != nil:
			warn(p, "SSH_AGENT_PID=\"%s\", which is not a good PID", clip(p.Getenv("SSH_AGENT_PID"), 100))
			return 1
		case !slices.ContainsFunc(p.Procs.List(), func(x shell.Process) bool { return x.PID == pid && world.Name(x) == "ssh-agent" }):
			warn(p, "kill: No such process")
			return 1
		}
		p.Procs.Kill(pid)
		closeAgent(p, p.Getenv("SSH_AUTH_SOCK"))
		word := pick(csh, "unsetenv", "unset")
		say(p, "%s SSH_AUTH_SOCK;\n%[1]s SSH_AGENT_PID;\necho Agent pid %d killed;\n", word, pid)
		return 0
	}
	const letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	sock := o.get("a", "")
	pid := p.Procs.Add(shell.Process{PPID: 1, User: p.User.Name, TTY: "?", Stat: "Ss", Start: p.Now(), VSZ: 7972, RSS: 3300, Args: clip(strings.Join(append([]string{"ssh-agent"}, p.Args...), " "), 1024)})
	if sock == "" {
		r := p.Deps.Machine.Seed.Rand(fmt.Sprint("agent/", p.Now().UnixNano(), pid))
		dir := []byte("/tmp/ssh-")
		for range 12 {
			dir = append(dir, letters[r.IntN(len(letters))])
		}
		sock = fmt.Sprintf("%s/agent.%d", dir, pid-1)
		_ = p.FS.Mkdir(string(dir), 0o700)
	}
	if err := p.FS.Mknod(p.Path(sock), fs.ModeSocket|0o600, 0, 0); err != nil {
		p.Procs.Kill(pid)
		warn(p, "bind: %s", pick(exists(p, sock), "Address already in use", "No such file or directory"))
		return 1
	}
	if len(o.args) > 0 {
		defer func() { p.Procs.Kill(pid); closeAgent(p, sock) }()
		return p.Exec(ctx, "env", append([]string{"SSH_AUTH_SOCK=" + sock, fmt.Sprint("SSH_AGENT_PID=", pid)}, o.args...)...)
	}
	if csh {
		say(p, "setenv SSH_AUTH_SOCK %s;\nsetenv SSH_AGENT_PID %d;\necho Agent pid %[2]d;\n", sock, pid)
	} else {
		say(p, "SSH_AUTH_SOCK=%s; export SSH_AUTH_SOCK;\nSSH_AGENT_PID=%d; export SSH_AGENT_PID;\necho Agent pid %[2]d;\n", sock, pid)
	}
	return 0
}

// closeAgent takes away the socket, and the directory that was made for it.
func closeAgent(p *shell.Proc, sock string) {
	if i, err := p.FS.Stat(p.Path(sock)); err == nil && i.Mode&fs.ModeSocket != 0 {
		_ = p.FS.Remove(p.Path(sock))
		if d := path.Dir(sock); strings.HasPrefix(d, "/tmp/ssh-") {
			_ = p.FS.Remove(d)
		}
	}
}

func sshAdd(_ context.Context, p *shell.Proc) int {
	o, bad := getopt("l L d D x X k K q v c C T t: E: e: s: S: H: h:", p.Args)
	if bad != "" {
		warn(p, "unknown option -- %s\nusage: ssh-add [-CcDdKkLlqvXx] [-E fingerprint_hash] [-H hostkey_file]\n               [-h destination_constraint] [-S provider] [-t life]\n               [file ...]\n       ssh-add -s pkcs11 [-Cv] [certificate ...]\n       ssh-add -e pkcs11\n       ssh-add -T pubkey ...", strings.TrimLeft(bad, "-"))
		return 1
	}
	sock := p.Getenv("SSH_AUTH_SOCK")
	i, err := p.FS.Stat(p.Path(sock))
	if sock == "" || err != nil || i.Mode&fs.ModeSocket == 0 {
		if sock != "" && err != nil {
			warn(p, "Error connecting to agent: No such file or directory")
		} else {
			warn(p, "Could not open a connection to your authentication agent.")
		}
		return 2
	}
	key := "agent/" + i.Path
	var held []agentKey
	load(p, key, &held)
	defer func() { store(p, key, held) }()
	switch {
	case o.has("l", "L"):
		if len(held) == 0 {
			put(p, "The agent has no identities.\n")
			return 1
		}
		for _, k := range held {
			f := append(strings.Fields(k.Pub), "", "", "")
			if o.has("L") {
				put(p, k.Pub+"\n")
				continue
			}
			say(p, "%s SHA256:%s %s (%s)\n", pick(f[0] == "ssh-rsa", "3072", "256"), fingerprint(f[1]), pick(f[2] == "", "no comment", f[2]), keyKind(f[0]))
		}
		return 0
	case o.has("D"):
		held = nil
		warn(p, "All identities removed.")
		return 0
	}
	files := o.args
	if len(files) == 0 {
		for _, n := range []string{"id_rsa", "id_ecdsa", "id_ecdsa_sk", "id_ed25519", "id_ed25519_sk"} {
			if f := p.User.Home + "/.ssh/" + n; exists(p, f) {
				files = append(files, f)
			}
		}
		if len(files) == 0 {
			return 1
		}
	}
	status := 0
	for _, f := range files {
		b, err := p.FS.ReadFile(p.Path(f))
		if err != nil {
			warn(p, "%s: No such file or directory", clip(f, 1024))
			status = 1
			continue
		}
		if fi, err := p.FS.Stat(p.Path(f)); err == nil && fi.Mode.Perm()&0o077 != 0 && fi.UID == p.User.UID && !o.has("d") {
			warn(p, "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n@         WARNING: UNPROTECTED PRIVATE KEY FILE!          @\n@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\nPermissions %04o for '%s' are too open.\nIt is required that your private key files are NOT accessible by others.\nThis private key will be ignored.", fi.Mode.Perm(), clip(f, 1024))
			status = 1
			continue
		}
		pub, err := p.FS.ReadFile(p.Path(f) + ".pub")
		if err != nil || !strings.Contains(string(b), "PRIVATE KEY-----") {
			warn(p, "Error loading key \"%s\": %s", clip(f, 1024), pick(strings.Contains(string(b), "PRIVATE KEY-----"), "incorrect passphrase supplied to decrypt private key", "error in libcrypto"))
			status = 1
			continue
		}
		k := agentKey{clip(f, 1024), clip(strings.TrimSpace(string(pub)), 4096)}
		parts := append(strings.Fields(k.Pub), "", "", "")
		at := slices.IndexFunc(held, func(x agentKey) bool { return x.Pub == k.Pub })
		switch {
		case o.has("d") && at < 0:
			warn(p, "Could not remove identity \"%s\": agent refused operation", k.Name)
			status = 1
		case o.has("d"):
			held = slices.Delete(held, at, at+1)
			warn(p, "Identity removed: %s %s (%s)", k.Name, keyKind(parts[0]), parts[2])
		default:
			if at < 0 && len(held) < 64 {
				held = append(held, k)
			}
			if !o.has("q") {
				warn(p, "Identity added: %s (%s)", k.Name, pick(parts[2] == "", k.Name, parts[2]))
			}
		}
	}
	return status
}

func keyKind(name string) string {
	switch {
	case name == "ssh-rsa":
		return "RSA"
	case strings.HasPrefix(name, "ecdsa"):
		return "ECDSA"
	}
	return "ED25519"
}

// sshKeyscan reads the banner of a server and shows the keys it has: this machine's from its files.
func sshKeyscan(ctx context.Context, p *shell.Proc) int {
	const usage = "usage: ssh-keyscan [-46cDHv] [-f file] [-O option] [-p port] [-T timeout]\n                   [-t type] [host | addrlist namelist]"
	o, bad := getopt("4 6 c D H q v f: O: p:port T: t:", p.Args)
	if bad != "" {
		warn(p, "unknown option -- %s\n%s", strings.TrimLeft(bad, "-"), usage)
		return 1
	}
	hosts := o.args
	for _, f := range o.all("f") {
		b := []byte(nil)
		if f == "-" {
			b, _ = io.ReadAll(io.LimitReader(p.Stdin, 1<<20))
		} else if d, err := p.FS.ReadFile(p.Path(f)); err == nil {
			b = d
		} else {
			warn(p, "%s: No such file or directory", clip(f, 1024))
			return 255
		}
		for l := range strings.Lines(string(b)) {
			if x := strings.Fields(l); len(x) > 0 && !strings.HasPrefix(x[0], "#") {
				hosts = append(hosts, x[len(x)-1])
			}
		}
	}
	if len(hosts) == 0 {
		warn(p, "%s", usage)
		return 1
	}
	kinds := strings.Split(o.get("t", "rsa,ecdsa,ed25519"), ",")
	port, limit := o.num("p", 22, 1, 65535), time.Duration(o.num("T", 5, 1, 3600))*time.Second
	status := 1
	for _, h := range hosts[:min(len(hosts), 4096)] {
		if ctx.Err() != nil {
			break
		}
		h = clip(h, 512)
		connectEvent(p, "ssh-keyscan", h, port)
		a, e := reach(ctx, p, h, port, limit)
		if e == noName {
			for range kinds {
				warn(p, "getaddrinfo %s: %s", h, unresolved(p, h))
			}
			continue
		}
		if e != fine {
			continue
		}
		c, e := join(ctx, p, a, port)
		if e != fine {
			continue
		}
		_ = c.SetDeadline(time.Now().Add(min(limit, 5*time.Second)))
		banner, _ := bufio.NewReader(io.LimitReader(c, 512)).ReadString('\n')
		_ = c.Close()
		if !strings.HasPrefix(banner, "SSH-") {
			continue
		}
		name := pick(port == 22, h, fmt.Sprintf("[%s]:%d", h, port))
		for _, k := range hostKeys(p, a) {
			kind, _, _ := strings.Cut(k, " ")
			if !slices.ContainsFunc(kinds, func(x string) bool { return strings.EqualFold(x, keyKind(kind)) || x == kind }) {
				continue
			}
			status = 0
			if !o.has("q") {
				warn(p, "# %s:%d %s", h, port, strings.TrimSpace(banner))
			}
			label := name
			if o.has("H") {
				r := p.Deps.Machine.Seed.Rand(fmt.Sprint("salt/", name, p.Now().UnixNano()))
				salt := make([]byte, sha1.Size)
				for i := range salt {
					salt[i] = byte(r.Uint32())
				}
				m := hmac.New(sha1.New, salt)
				_, _ = io.WriteString(m, name)
				label = "|1|" + base64.StdEncoding.EncodeToString(salt) + "|" + base64.StdEncoding.EncodeToString(m.Sum(nil))
			}
			put(p, label+" "+k+"\n")
		}
	}
	return status
}

// hostKeys are the public keys, without comments, of a server that is here or a neighbour.
func hostKeys(p *shell.Proc, a netip.Addr) []string {
	if locate(p, a) == neighbour {
		m, name := box.Outside(p.Deps).Machine, a.String()
		for _, h := range world.Peers(m) {
			if h.IP == a {
				name = h.Name // as in known_hosts
			}
		}
		_, pub := world.SSHKey(m, "host/"+name, "")
		return []string{strings.TrimSpace(pub)}
	}
	var l []string
	for _, k := range []string{"ed25519", "rsa", "ecdsa"} {
		b, _ := p.FS.ReadFile("/etc/ssh/ssh_host_" + k + "_key.pub")
		if f := strings.Fields(string(b)); len(f) > 1 {
			l = append(l, f[0]+" "+f[1])
		}
	}
	return l
}

// tc shows the queues that ip names, and forgets what it is told to set.
func tc(_ context.Context, p *shell.Proc) int {
	o, bad := getopt("+V,Version s,statistics d,details r,raw o,oneline j,json p,pretty b:,batch n:,netns N,Numeric c,color", p.Args)
	switch {
	case o.has("V"):
		put(p, "tc utility, iproute2-6.1.0, libbpf 1.3.0\n")
		return 0
	case bad != "":
		warn(p, "Option \"%s\" is unknown, try \"tc -help\".", bad)
		return 1
	case len(o.args) == 0 || o.args[0] == "help":
		put(p, "Usage:\ttc [ OPTIONS ] OBJECT { COMMAND | help }\n\ttc [-force] -batch filename\n")
		return 0
	}
	a := o.args
	verb := "show"
	if len(a) > 1 {
		verb = a[1]
	}
	dev := after(a, "dev")
	nics, st := world.NICs(p.Deps.Machine), linkState{}
	load(p, "links", &st)
	if dev != "" && dev != "lo" && !slices.ContainsFunc(nics, func(n world.NIC) bool { return n.Name == dev }) {
		warn(p, "Cannot find device \"%s\"", clip(dev, 64))
		return 1
	}
	switch {
	case !strings.HasPrefix("qdisc", a[0]) && !strings.HasPrefix("class", a[0]) && !strings.HasPrefix("filter", a[0]):
		warn(p, "Object \"%s\" is unknown, try \"tc help\".", clip(a[0], 64))
		return 1
	case !strings.HasPrefix("show", verb) && verb != "list" && verb != "ls":
		if !root(p) {
			warn(p, "RTNETLINK answers: Operation not permitted")
			return 2
		}
		return 0
	case !strings.HasPrefix("qdisc", a[0]):
		return 0
	}
	row := func(name, kind, rest string) {
		if dev != "" && dev != name {
			return
		}
		put(p, "qdisc "+kind+" "+pick(dev == "", "dev "+name+" ", "")+rest+" \n")
		if o.has("s") {
			put(p, " Sent 0 bytes 0 pkt (dropped 0, overlimits 0 requeues 0) \n backlog 0b 0p requeues 0\n")
		}
	}
	row("lo", "noqueue 0:", "root refcnt 2")
	for _, n := range nics {
		switch {
		case n.Driver == "bridge" || n.Driver == "veth":
			row(n.Name, "noqueue 0:", "root refcnt 2")
		case st.up(n):
			row(n.Name, "mq 0:", "root")
			for q := 1; q <= 8; q++ {
				row(n.Name, "fq_codel 0:", fmt.Sprintf("parent :%d limit 10240p flows 1024 quantum %d target 5ms interval 100ms memory_limit 32Mb ecn drop_batch 64", q, n.MTU+14))
			}
		}
	}
	return 0
}

// after is the word that follows w.
func after(a []string, w string) string {
	if i := slices.Index(a, w); i >= 0 && i+1 < len(a) {
		return a[i+1]
	}
	return ""
}

func bridge(_ context.Context, p *shell.Proc) int {
	o, bad := getopt("+V,Version s,statistics d,details o,oneline t,timestamp n:,netns c,compressvlans p,pretty j,json", p.Args)
	switch {
	case o.has("V"):
		put(p, "bridge utility, 6.1.0\n")
		return 0
	case bad != "":
		warn(p, "Option \"%s\" is unknown, try \"bridge help\".", bad)
		return 255
	case len(o.args) == 0 || o.args[0] == "help":
		warn(p, "Usage: bridge [ OPTIONS ] OBJECT { COMMAND | help }\n       bridge [ -force ] -batch filename\nwhere  OBJECT := { link | fdb | mdb | vlan | monitor }")
		return 255
	}
	switch what := o.args[0]; {
	case strings.HasPrefix("link", what):
		for i, n := range world.NICs(p.Deps.Machine) {
			if n.Master != "" {
				say(p, "%d: %s@if2: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu %d master %s state forwarding priority 32 cost 2 \n", i+2, n.Name, n.MTU, n.Master)
			}
		}
	case strings.HasPrefix("fdb", what):
		for _, n := range world.NICs(p.Deps.Machine) {
			switch {
			case n.Master != "":
				say(p, "%s dev %s master %s permanent\n%[1]s dev %s vlan 1 master %s permanent\n33:33:00:00:00:01 dev %[2]s self permanent\n01:00:5e:00:00:01 dev %[2]s self permanent\n", n.MAC, n.Name, n.Master, n.Name, n.Master)
			default:
				say(p, "33:33:00:00:00:01 dev %s self permanent\n01:00:5e:00:00:01 dev %[1]s self permanent\n", n.Name)
			}
		}
	case strings.HasPrefix("vlan", what):
		put(p, "port              vlan-id  \n")
		for _, n := range world.NICs(p.Deps.Machine) {
			if n.Master != "" || n.Driver == "bridge" {
				say(p, "%-18s1 PVID Egress Untagged\n", n.Name)
			}
		}
	case strings.HasPrefix("mdb", what):
	default:
		warn(p, "Object \"%s\" is unknown, try \"bridge help\".", clip(what, 64))
		return 255
	}
	return 0
}
