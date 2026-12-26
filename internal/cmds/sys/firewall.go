package sys

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world"
)

func init() {
	sbin(iptables, "iptables", "ip6tables", "iptables-nft", "iptables-legacy")
	sbin(iptablesSave, "iptables-save", "ip6tables-save")
	sbin(iptablesRestore, "iptables-restore", "ip6tables-restore")
	sbin(ufw, "ufw")
	sbin(nft, "nft")
}

// chain is an iptables chain; each rule is its text after "-A CHAIN ".
type chain struct {
	Name, Policy string // no policy for one a user made
	Rules        []string
}

type tables map[string][]chain

const (
	maxRules  = 1000
	maxChains = 200
)

// firewallOf loads the rules: Docker's own to begin with, for IPv4.
func firewallOf(p *shell.Proc, v6 bool) tables {
	t := tables{}
	key := pick(v6, "ip6tables", "iptables")
	if load(p, key, &t); len(t) > 0 {
		return t
	}
	t = tables{"filter": {{"INPUT", "ACCEPT", nil}, {"FORWARD", "ACCEPT", nil}, {"OUTPUT", "ACCEPT", nil}}, "nat": {{"PREROUTING", "ACCEPT", nil}, {"INPUT", "ACCEPT", nil}, {"OUTPUT", "ACCEPT", nil}, {"POSTROUTING", "ACCEPT", nil}},
		"mangle": {{"PREROUTING", "ACCEPT", nil}, {"INPUT", "ACCEPT", nil}, {"FORWARD", "ACCEPT", nil}, {"OUTPUT", "ACCEPT", nil}, {"POSTROUTING", "ACCEPT", nil}}, "raw": {{"PREROUTING", "ACCEPT", nil}, {"OUTPUT", "ACCEPT", nil}}}
	if v6 {
		return t
	}
	f := t["filter"]
	f[0].Rules = world.Guard(p.Deps.Machine)
	f[1] = chain{"FORWARD", "DROP", []string{"-j DOCKER-USER", "-j DOCKER-FORWARD"}}
	var ports, dnat []string
	n := 2
	for _, c := range world.Containers(p.Deps.Machine) {
		for _, x := range c.Ports {
			if c.Finished.IsZero() {
				ports = append(ports, fmt.Sprintf("-d 172.17.0.%d/32 ! -i docker0 -o docker0 -p tcp -m tcp --dport %d -j ACCEPT", n, x[1]))
				dnat = append(dnat, fmt.Sprintf("! -i docker0 -p tcp -m tcp --dport %d -j DNAT --to-destination 172.17.0.%d:%d", x[0], n, x[1]))
			}
		}
		n++
	}
	t["filter"] = append(f, chain{"DOCKER", "", append(ports, "! -i docker0 -o docker0 -j DROP")}, chain{"DOCKER-BRIDGE", "", []string{"-o docker0 -j DOCKER"}}, chain{"DOCKER-CT", "", []string{"-o docker0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"}},
		chain{"DOCKER-FORWARD", "", []string{"-j DOCKER-CT", "-j DOCKER-ISOLATION-STAGE-1", "-j DOCKER-BRIDGE", "-i docker0 -j ACCEPT"}}, chain{"DOCKER-ISOLATION-STAGE-1", "", []string{"-i docker0 ! -o docker0 -j DOCKER-ISOLATION-STAGE-2"}}, chain{"DOCKER-ISOLATION-STAGE-2", "", []string{"-o docker0 -j DROP"}}, chain{"DOCKER-USER", "", nil})
	nat := t["nat"]
	nat[0].Rules = []string{"-m addrtype --dst-type LOCAL -j DOCKER"}
	nat[2].Rules = []string{"! -d 127.0.0.0/8 -m addrtype --dst-type LOCAL -j DOCKER"}
	nat[3].Rules = []string{"-s 172.17.0.0/16 ! -o docker0 -j MASQUERADE"}
	t["nat"] = append(nat, chain{"DOCKER", "", append([]string{"-i docker0 -j RETURN"}, dnat...)})
	return t
}

func find(l []chain, name string) *chain {
	for i := range l {
		if l[i].Name == name {
			return &l[i]
		}
	}
	return nil
}

// ruleText puts a rule's options in the order and form iptables-save uses. bad says what is wrong with them.
func ruleText(args []string) (rule, bad string) {
	short := map[string]string{"--source": "-s", "--src": "-s", "--destination": "-d", "--dst": "-d", "--protocol": "-p", "--proto": "-p", "--in-interface": "-i", "--out-interface": "-o", "--jump": "-j", "--goto": "-g", "--match": "-m", "--destination-port": "--dport", "--source-port": "--sport"}
	known := map[string]int{"-s": 0, "-d": 1, "-i": 2, "-o": 3, "-p": 4}
	var head [5]string
	var rest, target []string
	proto, loaded := "", false
	for i := 0; i < len(args); i++ {
		a, not := args[i], ""
		if a == "!" && i+1 < len(args) {
			i++
			a, not = args[i], "! "
		}
		if s := short[a]; s != "" {
			a = s
		}
		if !strings.HasPrefix(a, "-") {
			return "", "Bad argument `" + clip(a, 200) + "'"
		}
		var v []string
		for i+1 < len(args) && (!strings.HasPrefix(args[i+1], "-") || len(args[i+1]) == 1) && args[i+1] != "!" {
			i++
			s := clip(args[i], 256)
			if strings.ContainsAny(s, " \t\n\"") {
				s = strconv.Quote(s)
			}
			v = append(v, s)
			if _, one := known[a]; one {
				break
			}
		}
		if n, ok := known[a]; ok || a == "-j" || a == "-m" {
			if len(v) == 0 {
				return "", "option \"" + a + "\" requires an argument"
			}
			if ok {
				s := v[0]
				if n < 2 {
					if !strings.Contains(s, "/") {
						if x, err := netip.ParseAddr(s); err == nil {
							s += fmt.Sprintf("/%d", x.BitLen())
						} else {
							return "", "host/network `" + s + "' not found"
						}
					} else if x, err := netip.ParsePrefix(s); err != nil {
						return "", "invalid mask `" + s[strings.IndexByte(s, '/')+1:] + "' specified"
					} else {
						s = x.Masked().String()
					}
				} else if n == 4 {
					if s = strings.ToLower(s); s == "all" {
						continue
					}
					proto = s
				}
				head[n] = not + a + " " + s
				continue
			}
		}
		text := strings.TrimSpace(not + a + " " + strings.Join(v, " "))
		switch {
		case a == "-j" || a == "-g" || target != nil && a != "-m":
			target = append(target, text)
		case a == "-m":
			loaded = loaded || v[0] == proto
			rest = append(rest, text)
		case (a == "--dport" || a == "--sport") && !loaded:
			if proto != "tcp" && proto != "udp" {
				return "", "unknown option \"" + a + "\""
			}
			loaded = true
			rest = append(rest, "-m "+proto, text)
		default:
			rest = append(rest, text)
		}
	}
	var out []string
	for _, h := range head {
		if h != "" {
			out = append(out, h)
		}
	}
	return strings.Join(append(append(out, rest...), target...), " "), ""
}

// verdicts are the targets that are not chains.
var verdicts = strings.Fields("ACCEPT DROP REJECT RETURN QUEUE LOG MASQUERADE DNAT SNAT REDIRECT MARK CONNMARK TCPMSS NFLOG NFQUEUE NOTRACK CT CHECKSUM TPROXY TEE AUDIT CLASSIFY DSCP TTL SECMARK CONNSECMARK SET TRACE NETMAP")

func iptables(_ context.Context, p *shell.Proc) int {
	v6 := strings.HasPrefix(self(p), "ip6")
	name := self(p)
	args := slices.Clone(p.Args)
	table := "filter"
	var list, numeric, verbose, lines bool
	cmd, target := "", ""
	var rest []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		next := func() string {
			if i+1 < len(args) && (!strings.HasPrefix(args[i+1], "-") || args[i+1] == "-") {
				i++
				return args[i]
			}
			return ""
		}
		long := map[string]string{"--append": "-A", "--insert": "-I", "--delete": "-D", "--flush": "-F", "--list": "-L", "--list-rules": "-S", "--policy": "-P", "--new-chain": "-N", "--new": "-N", "--delete-chain": "-X", "--zero": "-Z", "--check": "-C", "--replace": "-R", "--rename-chain": "-E", "--table": "-t", "--numeric": "-n", "--verbose": "-v", "--wait": "-w", "--version": "-V", "--help": "-h"}
		if s := long[a]; s != "" {
			a = s
		}
		switch {
		case a == "-t":
			table = next()
		case a == "--line-numbers":
			lines = true
		case a == "-w" || a == "-W":
			if i+1 < len(args) {
				if _, err := strconv.Atoi(args[i+1]); err == nil {
					i++
				}
			}
		case a == "-V":
			put(p, name+" v1.8.10 (nf_tables)\n")
			return 0
		case a == "-h":
			say(p, "iptables v1.8.10\n\nUsage: iptables -[ACD] chain rule-specification [options]\n       iptables -I chain [rulenum] rule-specification [options]\n       iptables -R chain rulenum rule-specification [options]\n       iptables -D chain rulenum [options]\n       iptables -[LS] [chain [rulenum]] [options]\n       iptables -[FZ] [chain] [options]\n       iptables -[NX] chain\n       iptables -E old-chain-name new-chain-name\n       iptables -P chain target [options]\n       iptables -h (print this help information)\n")
			return 0
		case cmd == "" && len(a) == 2 && strings.Contains("ACDFILNPRSXZE", a[1:]):
			cmd, target = a, next()
		case cmd == "" && len(a) > 2 && a[0] == '-' && a[1] != '-' && strings.Trim(a[1:], "LSnvx") == "": // -nvL, -Lnv
			cmd = pick(strings.Contains(a, "S"), "-S", "-L")
			numeric, verbose = strings.Contains(a, "n"), strings.Contains(a, "v")
			target = next()
		case a == "-n" || a == "-v" || a == "-x" || a == "-nv" || a == "-vn":
			numeric, verbose = numeric || strings.Contains(a, "n"), verbose || strings.Contains(a, "v")
		default:
			rest = append(rest, args[i])
		}
	}
	list = cmd == "-L" || cmd == "-S"
	fail := func(status int, f string, a ...any) int {
		warn(p, name+" v1.8.10 (nf_tables): "+f, a...)
		return status
	}
	if cmd == "" {
		return fail(2, "no command specified\nTry `%s -h' or '%s --help' for more information.", name, name)
	}
	if !root(p) {
		return fail(4, "Could not fetch rule set generation id: Permission denied (you must be root)")
	}
	t := firewallOf(p, v6)
	l, ok := t[table]
	if !ok {
		return fail(3, "can't initialize %s table `%s': Table does not exist (do you need to insmod?)\nPerhaps %[1]s or your kernel needs to be upgraded.", name, clip(table, 100))
	}
	c := find(l, target)
	if list {
		if target != "" && c == nil {
			warn(p, "%s: No chain/target/match by that name.", name)
			return 1
		}
		if cmd == "-S" {
			for _, x := range l {
				if target == "" || x.Name == target {
					put(p, pick(x.Policy != "", "-P "+x.Name+" "+x.Policy, "-N "+x.Name)+"\n")
				}
			}
			for _, x := range l {
				for _, r := range x.Rules {
					if (target == "" || x.Name == target) && !put(p, "-A "+x.Name+" "+r+"\n") {
						return 1
					}
				}
			}
			return 0
		}
		first := true
		for _, x := range l {
			if target == "" || x.Name == target {
				if !first {
					put(p, "\n")
				}
				first = false
				if !put(p, listChain(l, x, numeric, verbose, lines, v6)) {
					return 1
				}
			}
		}
		return 0
	}
	if target == "" && cmd != "-F" && cmd != "-X" && cmd != "-Z" {
		return fail(2, "option \"%s\" requires an argument\nTry `%s -h' or '%s --help' for more information.", cmd, name, name)
	}
	if c == nil && target != "" && cmd != "-N" {
		warn(p, "%s: No chain/target/match by that name.", name)
		return 1
	}
	number := func() int {
		if len(rest) > 0 {
			if n, err := strconv.Atoi(rest[0]); err == nil {
				rest = rest[1:]
				return n
			}
		}
		return 0
	}
	switch cmd {
	case "-A", "-I", "-D", "-C", "-R":
		n := 0
		if cmd != "-A" && cmd != "-C" {
			n = number()
		}
		rule, bad := ruleText(rest)
		if bad != "" {
			return fail(2, "%s\nTry `%s -h' or '%s --help' for more information.", bad, name, name)
		}
		if _, j, ok := strings.Cut(" "+rule, " -j "); ok {
			if j, _, _ = strings.Cut(j, " "); !slices.Contains(verdicts, j) && find(l, j) == nil {
				return fail(2, "Couldn't load target `%s':No such file or directory\nTry `%s -h' or '%s --help' for more information.", j, name, name)
			}
		}
		at := slices.Index(c.Rules, rule)
		switch {
		case cmd == "-A" || cmd == "-I":
			total := 0
			for _, x := range l {
				total += len(x.Rules)
			}
			if total >= maxRules {
				return fail(4, "RULE_APPEND failed (No space left on device): rule in chain %s", c.Name)
			}
			i := pick(cmd == "-A", len(c.Rules), max(0, n-1))
			if i > len(c.Rules) {
				return fail(1, "Index of insertion too big.")
			}
			c.Rules = slices.Insert(c.Rules, i, rule)
		case cmd == "-D" && n > 0 || cmd == "-R":
			if n < 1 || n > len(c.Rules) {
				return fail(1, "Index of %s too big.", pick(cmd == "-D", "deletion", "replacement"))
			}
			if cmd == "-R" {
				c.Rules[n-1] = rule
			} else {
				c.Rules = slices.Delete(c.Rules, n-1, n)
			}
		case at < 0:
			warn(p, "%s: Bad rule (does a matching rule exist in that chain?).", name)
			return 1
		case cmd == "-D":
			c.Rules = slices.Delete(c.Rules, at, at+1)
		default:
			return 0
		}
	case "-F":
		for i := range l {
			if target == "" || l[i].Name == target {
				l[i].Rules = nil
			}
		}
	case "-X":
		used := func(n string) bool {
			return slices.ContainsFunc(l, func(x chain) bool {
				return slices.ContainsFunc(x.Rules, func(r string) bool { return strings.HasSuffix(" "+r, " -j "+n) })
			})
		}
		for _, x := range l {
			if x.Policy == "" && (target == "" || x.Name == target) && (len(x.Rules) > 0 || used(x.Name)) {
				return fail(4, " CHAIN_DEL failed (Device or resource busy): chain %s", x.Name)
			}
		}
		l = slices.DeleteFunc(l, func(x chain) bool { return x.Policy == "" && (target == "" || x.Name == target) })
	case "-N":
		if c != nil {
			warn(p, "%s: Chain already exists.", name)
			return 1
		}
		if len(l) < maxChains {
			l = append(l, chain{Name: clip(target, 28)})
		}
	case "-P":
		if c.Policy == "" || len(rest) == 0 || rest[0] != "ACCEPT" && rest[0] != "DROP" {
			warn(p, "%s: Bad policy name. Run `dmesg' for more information.", name)
			return 1
		}
		c.Policy = rest[0]
	case "-E":
		if len(rest) > 0 {
			c.Name = clip(rest[0], 28)
		}
	}
	t[table] = l
	saveFirewall(p, v6, t)
	return 0
}

func saveFirewall(p *shell.Proc, v6 bool, t tables) {
	store(p, pick(v6, "ip6tables", "iptables"), t)
	record(p, event.Event{Kind: Firewall, Command: clip(typed(p), 4096)})
}

// listChain is one chain as iptables -L prints it.
func listChain(all []chain, c chain, numeric, verbose, lines, v6 bool) string {
	var b strings.Builder
	any4 := pick(numeric, pick(v6, "::/0", "0.0.0.0/0"), "anywhere")
	if c.Policy != "" {
		fmt.Fprintf(&b, "Chain %s (policy %s%s)\n", c.Name, c.Policy, pick(verbose, " 0 packets, 0 bytes", ""))
	} else {
		n := 0
		for _, x := range all {
			for _, r := range x.Rules {
				if strings.HasSuffix(" "+r, " -j "+c.Name) {
					n++
				}
			}
		}
		fmt.Fprintf(&b, "Chain %s (%d references)\n", c.Name, n)
	}
	b.WriteString(pick(lines, "num  ", ""))
	b.WriteString(pick(verbose, " pkts bytes target     prot opt in     out     source               destination         \n", "target     prot opt source               destination         \n"))
	for i, r := range c.Rules {
		v := map[string]string{"-s": any4, "-d": any4, "-i": pick(verbose && numeric, "*", "any"), "-o": pick(verbose && numeric, "*", "any"), "-p": pick(numeric, "0", "all"), "-j": ""}
		f := strings.Fields(r)
		var extra []string
		for k := 0; k < len(f); k++ {
			not := ""
			if f[k] == "!" && k+1 < len(f) {
				k++
				not = "!"
			}
			arg := ""
			if k+1 < len(f) {
				arg = f[k+1]
			}
			if _, ok := v[f[k]]; ok {
				arg = strings.TrimSuffix(strings.TrimSuffix(arg, "/32"), "/128")
				if f[k] == "-p" && numeric {
					arg = pick(map[string]string{"tcp": "6", "udp": "17", "icmp": "1"}[arg] == "", arg, map[string]string{"tcp": "6", "udp": "17", "icmp": "1"}[arg])
				}
				v[f[k]] = not + arg
				k++
				continue
			}
			switch f[k] {
			case "-m":
				if arg == "tcp" || arg == "udp" || arg == "comment" || arg == "multiport" {
					if arg != "comment" {
						extra = append(extra, pick(arg == "multiport", "multiport", arg))
					}
				} else if arg == "addrtype" {
					extra = append(extra, "ADDRTYPE")
				} else if arg == "conntrack" || arg == "state" {
					break
				} else {
					extra = append(extra, arg)
				}
				k++
			case "--dport":
				extra = append(extra, not+"dpt:"+arg)
				k++
			case "--sport":
				extra = append(extra, not+"spt:"+arg)
				k++
			case "--dports":
				extra = append(extra, "dports "+arg)
				k++
			case "--ctstate", "--state":
				extra = append(extra, f[k][2:]+" "+arg)
				k++
			case "--dst-type":
				extra = append(extra, "match dst-type "+arg)
				k++
			case "--to-destination":
				extra = append(extra, "to:"+arg)
				k++
			case "--comment":
				extra = append(extra, "/* "+strings.Trim(strings.Join(f[k+1:min(len(f), k+2)], " "), `"`)+" */")
				k++
			default:
				extra = append(extra, strings.TrimLeft(f[k], "-"))
			}
		}
		if lines {
			fmt.Fprintf(&b, "%-4d ", i+1)
		}
		if verbose {
			fmt.Fprintf(&b, "%5d %5d %-10s %-4s %-3s %-6s %-6s  %-20s %-20s", 0, 0, v["-j"], v["-p"], "--", v["-i"], v["-o"], v["-s"], v["-d"])
		} else {
			fmt.Fprintf(&b, "%-10s %-4s %-3s %-20s %-20s", v["-j"], v["-p"], "--", v["-s"], v["-d"])
		}
		if len(extra) > 0 {
			b.WriteString(" " + strings.Join(extra, " "))
		}
		b.WriteByte('\n')
	}
	return b.String()
}

var tableOrder = []string{"raw", "mangle", "nat", "filter"}

func iptablesSave(_ context.Context, p *shell.Proc) int {
	v6 := strings.HasPrefix(self(p), "ip6")
	if !root(p) {
		warn(p, "%s v1.8.10 (nf_tables): Could not fetch rule set generation id: Permission denied (you must be root)", self(p))
		return 4
	}
	t := firewallOf(p, v6)
	for _, n := range tableOrder {
		busy := n == "filter" || n == "nat"
		for _, c := range t[n] {
			busy = busy || len(c.Rules) > 0
		}
		if !busy {
			continue
		}
		at := p.Now().UTC().Format("Mon Jan _2 15:04:05 2006")
		say(p, "# Generated by %s v1.8.10 (nf_tables) on %s\n*%s\n", self(p), at, n)
		for _, c := range t[n] {
			say(p, ":%s %s [0:0]\n", c.Name, pick(c.Policy == "", "-", c.Policy))
		}
		for _, c := range t[n] {
			for _, r := range c.Rules {
				if !put(p, "-A "+c.Name+" "+r+"\n") {
					return 1
				}
			}
		}
		say(p, "COMMIT\n# Completed on %s\n", at)
	}
	return 0
}

func iptablesRestore(_ context.Context, p *shell.Proc) int {
	v6 := strings.HasPrefix(self(p), "ip6")
	if !root(p) {
		warn(p, "%s v1.8.10 (nf_tables): Could not fetch rule set generation id: Permission denied (you must be root)", self(p))
		return 4
	}
	var in []byte
	var err error
	if n := len(p.Args); n > 0 && !strings.HasPrefix(p.Args[n-1], "-") {
		in, err = p.FS.ReadFile(p.Path(p.Args[n-1]))
	} else {
		in, err = io.ReadAll(io.LimitReader(p.Stdin, 256<<10))
	}
	if err != nil {
		warn(p, "Can't open %s: No such file or directory", clip(p.Args[len(p.Args)-1], 4096))
		return 1
	}
	t := firewallOf(p, v6)
	table, count := "", 0
	for i, line := range bytes.Split(in[:min(len(in), 256<<10)], []byte("\n")) {
		l := strings.TrimSpace(string(line))
		bad := false
		switch {
		case l == "" || l[0] == '#':
		case l[0] == '*':
			table = l[1:]
			if bad = t[table] == nil; !bad {
				for k := range t[table] {
					t[table][k].Rules = nil
				}
			}
		case l == "COMMIT":
			table = ""
		case table == "":
			bad = true
		case l[0] == ':':
			f := strings.Fields(l[1:])
			if bad = len(f) < 2; bad {
				break
			}
			if c := find(t[table], f[0]); c != nil && f[1] != "-" {
				c.Policy = clip(f[1], 10)
			} else if c == nil && len(t[table]) < maxChains {
				t[table] = append(t[table], chain{Name: clip(f[0], 28)})
			}
		default:
			f := strings.Fields(l)
			if bad = len(f) < 3 || f[0] != "-A" || find(t[table], f[1]) == nil; bad {
				break
			}
			var r, msg string
			if r, msg = ruleText(f[2:]); msg != "" {
				bad = true
			} else if count++; count < maxRules {
				c := find(t[table], f[1])
				c.Rules = append(c.Rules, r)
			}
		}
		if bad {
			warn(p, "%s: line %d failed", self(p), i+1)
			return 1
		}
	}
	saveFirewall(p, v6, t)
	return 0
}

type ufwState struct {
	On    bool
	Rules []string
	Out   string // what it does with what goes out, where somebody has changed that
}

func ufw(_ context.Context, p *shell.Proc) int {
	if !root(p) {
		warn(p, "ERROR: You need to be root to run this script")
		return 1
	}
	var st ufwState
	load(p, "ufw", &st)
	args := slices.DeleteFunc(slices.Clone(p.Args), func(a string) bool { return a == "--force" || a == "--dry-run" })
	if len(args) == 0 {
		warn(p, "ERROR: not enough args")
		return 1
	}
	save := func(say string) int {
		store(p, "ufw", st)
		record(p, event.Event{Kind: Firewall, Command: clip(typed(p), 4096)})
		put(p, say)
		return 0
	}
	switch cmd := args[0]; cmd {
	case "version", "--version":
		put(p, "ufw 0.36.2\nCopyright 2008-2023 Canonical Ltd.\n")
	case "status":
		if !st.On {
			put(p, "Status: inactive\n")
			return 0
		}
		put(p, "Status: active\n")
		if slices.Contains(args, "verbose") {
			say(p, "Logging: on (low)\nDefault: deny (incoming), %s (outgoing), deny (routed)\nNew profiles: skip\n", cmpOr(st.Out, "allow"))
		}
		if len(st.Rules) == 0 {
			return 0
		}
		num := slices.Contains(args, "numbered")
		say(p, "\n%sTo                         Action      From\n%[1]s--                         ------      ----\n", pick(num, "     ", ""))
		for i, r := range st.Rules {
			verb, to, _ := strings.Cut(r, " ")
			if num {
				say(p, "[%2d] ", i+1)
			}
			from := "Anywhere"
			to, out := strings.CutPrefix(to, "out ")
			if a, b, ok := strings.Cut(to, "from "); ok {
				f := strings.Fields(b)
				to = strings.TrimSpace(a)
				if len(f) > 0 {
					from = f[0]
				}
				if _, q, ok := strings.Cut(b, "port "); ok {
					to = q
				}
				if to == "" {
					to = "Anywhere"
				}
			}
			say(p, "%-26s %-11s %s\n", clip(to, 26), strings.ToUpper(verb)+pick(out, " OUT", pick(num, " IN", "")), from)
		}
		put(p, "\n")
	case "enable":
		st.On = true
		return save("Firewall is active and enabled on system startup\n")
	case "disable":
		st.On = false
		return save("Firewall stopped and disabled on system startup\n")
	case "reload":
		put(p, pick(st.On, "Firewall reloaded\n", "Firewall not enabled (skipping reload)\n"))
	case "reset":
		st = ufwState{}
		return save("Resetting all rules to installed defaults.\n")
	case "default", "logging":
		if cmd == "logging" {
			put(p, "Logging enabled\n")
			return 0
		}
		if len(args) < 2 {
			warn(p, "ERROR: Invalid syntax")
			return 1
		}
		way := "incoming"
		if len(args) > 2 {
			way = clip(args[2], 20)
		}
		if way == "outgoing" && slices.Contains([]string{"allow", "deny", "reject"}, args[1]) {
			st.Out = args[1]
		}
		return save(fmt.Sprintf("Default %s policy changed to '%s'\n(be sure to update your rules accordingly)\n", way, clip(args[1], 20)))
	case "allow", "deny", "reject", "limit", "delete", "insert":
		r := clip(strings.Join(args, " "), 300)
		if len(args) < 2 {
			warn(p, "ERROR: Invalid syntax")
			return 1
		}
		if cmd == "delete" {
			r = clip(strings.Join(args[1:], " "), 300)
			i := slices.Index(st.Rules, r)
			if n, err := strconv.Atoi(args[1]); err == nil {
				i = n - 1
			}
			if i < 0 || i >= len(st.Rules) {
				warn(p, "ERROR: Could not delete non-existent rule")
				return 1
			}
			st.Rules = slices.Delete(st.Rules, i, i+1)
			return save(pick(st.On, "Rule deleted\n", "Rules updated\n"))
		}
		if slices.Contains(st.Rules, r) {
			put(p, "Skipping adding existing rule\n")
			return 0
		}
		if len(st.Rules) < maxRules {
			st.Rules = append(st.Rules, r)
		}
		return save(pick(st.On, "Rule added\n", "Rules updated\nRules updated (v6)\n"))
	default:
		warn(p, "ERROR: Invalid syntax")
		return 1
	}
	return 0
}

func nft(_ context.Context, p *shell.Proc) int {
	o, bad := getopt("+f:,file a,handle n,numeric j,json c,check v,version V h,help i,interactive s,stateless y,numeric-priority e,echo o,optimize", p.Args)
	switch {
	case bad != "":
		warn(p, "nft: unrecognized option '%s'", bad)
		return 1
	case o.has("v", "V"):
		put(p, "nftables v1.0.9 (Old Doc Yak #3)\n")
		return 0
	case o.has("h"):
		put(p, "Usage: nft [ options ] [ cmds... ]\n\nOptions (general):\n  -h, --help                      Show this help\n  -v, --version                   Show version information\n\nRuleset input handling:\n  -f, --file <filename>           Read input from <filename>\n")
		return 0
	case !root(p):
		warn(p, "Operation not permitted (you must be root)\nnetlink: Error: cache initialization failed: Operation not permitted")
		return 1
	}
	var own []string // what was added with nft: "table inet x", then its chains and rules in the order given
	load(p, "nft", &own)
	cmd := clip(strings.Join(o.args, " "), 4096)
	if f := o.get("f", ""); f != "" {
		var b []byte
		var err error
		if f == "-" {
			b, err = io.ReadAll(io.LimitReader(p.Stdin, 64<<10))
		} else {
			b, err = p.FS.ReadFile(p.Path(f))
		}
		if err != nil {
			warn(p, "internal:0:0-0: Error: Could not open file \"%s\": No such file or directory", clip(f, 4096))
			return 1
		}
		if strings.Contains(string(b), "flush ruleset") {
			own = nil
		}
		own = append(own, "file\x00"+clip(strings.ReplaceAll(string(b), "flush ruleset", ""), 32<<10))
		store(p, "nft", own)
		record(p, event.Event{Kind: Firewall, Command: clip(typed(p), 4096), File: p.Path(clip(f, 4096))})
		return 0
	}
	f := strings.Fields(cmd)
	if len(f) < 2 {
		warn(p, "nft: no command specified")
		return 1
	}
	switch f[0] {
	case "list":
		for _, v6 := range []bool{false, true} {
			t := firewallOf(p, v6)
			fam := pick(v6, "ip6", "ip")
			for _, n := range []string{"filter", "nat"} {
				rules := 0
				for _, c := range t[n] {
					rules += len(c.Rules)
				}
				if rules == 0 {
					continue
				}
				if f[1] == "tables" {
					say(p, "table %s %s\n", fam, n)
					continue
				}
				var b strings.Builder
				if f[1] != "ruleset" && !strings.Contains(cmd, fam+" "+n) {
					continue
				}
				fmt.Fprintf(&b, "table %s %s {\n", fam, n)
				for _, c := range t[n] {
					b.WriteString("\tchain " + c.Name + " {\n")
					if c.Policy != "" {
						fmt.Fprintf(&b, "\t\ttype %s hook %s priority %s; policy %s;\n", n, strings.ToLower(c.Name), pick(n == "nat", pick(c.Name == "PREROUTING" || c.Name == "OUTPUT", "dstnat", "srcnat"), "filter"), strings.ToLower(c.Policy))
					}
					for _, r := range c.Rules {
						b.WriteString("\t\t" + nftRule(r) + "\n")
					}
					b.WriteString("\t}\n\n")
				}
				put(p, strings.TrimSuffix(b.String(), "\n")+"}\n")
			}
		}
		open := false
		for _, s := range own {
			if t, ok := strings.CutPrefix(s, "file\x00"); ok {
				put(p, strings.TrimSpace(t)+"\n")
			} else if strings.HasPrefix(s, "table ") {
				put(p, pick(open, "}\n", "")+s+" {\n")
				open = true
			} else {
				put(p, "\t"+s+"\n")
			}
		}
		put(p, pick(open, "}\n", ""))
		return 0
	case "add", "create", "insert":
		if len(own) >= maxRules {
			warn(p, "Error: Could not process rule: No space left on device")
			return 1
		}
		if f[1] != "table" && len(own) == 0 {
			warn(p, "Error: No such file or directory\n%s\n%s", cmd, strings.Repeat(" ", min(len(f[0]+f[1])+2, 200))+"^^^^")
			return 1
		}
		s := strings.Join(f[1:], " ")
		if !slices.Contains(own, s) {
			own = append(own, s)
		}
	case "flush", "delete", "destroy":
		if f[1] == "ruleset" {
			own = nil
			for _, v6 := range []bool{false, true} {
				t := firewallOf(p, v6)
				for n, l := range t {
					for i := range l {
						l[i].Rules, l[i].Policy = nil, pick(l[i].Policy == "", "", "ACCEPT")
					}
					t[n] = slices.DeleteFunc(l, func(c chain) bool { return c.Policy == "" })
				}
				store(p, pick(v6, "ip6tables", "iptables"), t)
			}
		} else if len(f) > 3 {
			own = slices.DeleteFunc(own, func(s string) bool { return strings.Contains(s, f[2]+" "+f[3]) })
		}
	default:
		warn(p, "Error: syntax error, unexpected string\n%s\n^^^^", cmd)
		return 1
	}
	store(p, "nft", own)
	record(p, event.Event{Kind: Firewall, Command: clip(typed(p), 4096)})
	return 0
}

// nftRule words an iptables rule the way nft lists it.
func nftRule(r string) string {
	f := strings.Fields(r)
	var out []string
	proto := ""
	for i := 0; i < len(f); i++ {
		not := ""
		if f[i] == "!" && i+1 < len(f) {
			i++
			not = "!= "
		}
		v := ""
		if i+1 < len(f) {
			v = strings.TrimSuffix(f[i+1], "/32")
		}
		switch f[i] {
		case "-s":
			out = append(out, "ip saddr "+not+v)
		case "-d":
			out = append(out, "ip daddr "+not+v)
		case "-i":
			out = append(out, "iifname "+not+strconv.Quote(v))
		case "-o":
			out = append(out, "oifname "+not+strconv.Quote(v))
		case "-p":
			if proto = v; !strings.Contains(r, "port") {
				out = append(out, "ip protocol "+v)
			}
		case "--dport", "--sport":
			out = append(out, proto+" "+f[i][2:]+" "+not+v)
		case "--ctstate", "--state":
			out = append(out, "ct state "+strings.ToLower(v))
		case "--dst-type":
			out = append(out, "fib daddr type "+strings.ToLower(v))
		case "--to-destination":
			out = append(out, "dnat to "+v)
		case "-j":
			switch v {
			case "ACCEPT", "DROP", "REJECT", "RETURN", "MASQUERADE":
				out = append(out, "counter packets 0 bytes 0 "+strings.ToLower(v))
			case "DNAT":
				out = append(out, "counter packets 0 bytes 0")
			default:
				out = append(out, "counter packets 0 bytes 0 jump "+v)
			}
		case "-m":
		default:
			continue
		}
		i++
	}
	return strings.Join(out, " ")
}
