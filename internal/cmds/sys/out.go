package sys

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/names"
	"github.com/the-it-dept/honeypot/internal/shell"
)

// This file is the way out of a machine: what names.Decide says is out there, unless the machine's own firewall, which
// the visitor can change, has something against it.

// fate is what becomes of p's connection to an address in the outside world.
func fate(p *shell.Proc, a netip.Addr, port int) names.Fate { return wayOut(p)(a, port) }

// wayOut is fate for one who asks of many ports, which loads the rules once.
func wayOut(p *shell.Proc) func(a netip.Addr, port int) names.Fate {
	rules := rulesOut(p)
	return func(a netip.Addr, port int) names.Fate {
		switch rules(a, port) {
		case "DROP":
			return names.Silent
		case "REJECT":
			return names.Refused
		}
		return names.Decide(p.Deps, a, port)
	}
}

// walled reports whether the machine's own rules keep p from a server outside. It is asked before those that know their
// answer without a connection.
func walled(p *shell.Proc, host string, port int) bool {
	if !slices.ContainsFunc([]string{"iptables", "ufw", "nft"}, func(k string) bool { return p.FS.Overlay().State(k) != nil }) {
		return false // nobody has changed any
	}
	a, ok := lookup(p, host)
	return ok && locate(p, a) == outside && rulesOut(p)(a, port) != ""
}

// rulesOut is DROP, REJECT or "" for a connection of p's.
func rulesOut(p *shell.Proc) func(a netip.Addr, port int) string {
	var t tables
	var u ufwState
	var own []string
	load(p, "iptables", &t)
	load(p, "ufw", &u)
	load(p, "nft", &own)
	nft := nftOut(own)
	return func(a netip.Addr, port int) string {
		out := packet{to: a, dport: port, state: "NEW", oif: uplink(p), uid: p.User.UID}
		back := packet{from: a, sport: port, state: "ESTABLISHED", iif: out.oif, uid: -1}
		says := []string{u.out(out)}
		if f := t["filter"]; f != nil {
			says = append(says, verdict(f, "OUTPUT", out, map[string]string{}), verdict(f, "INPUT", back, map[string]string{}))
		}
		for _, c := range nft {
			says = append(says, c.verdict(out))
		}
		for _, v := range []string{"DROP", "REJECT"} {
			if slices.Contains(says, v) {
				return v
			}
		}
		return ""
	}
}

// packet is the first of a connection, or the first that comes back.
type packet struct {
	from, to     netip.Addr // not valid for the machine's own
	sport, dport int        // 0 for one that the kernel chose
	state        string
	iif, oif     string
	uid          int
}

// verdict is what a chain says to a packet, or "" where it says nothing and is no built-in one. seen has what the chains
// said that were asked before: a few that send to each other would otherwise be asked without end.
func verdict(l []chain, name string, k packet, seen map[string]string) string {
	v, known := seen[name]
	c := find(l, name)
	if known || c == nil {
		return v
	}
	seen[name] = ""
	v = c.Policy
rules:
	for _, r := range c.Rules {
		to, ok := k.meets(r)
		switch {
		case !ok || to == "":
		case to == "ACCEPT" || to == "DROP" || to == "REJECT":
			v = to
			break rules
		case to == "RETURN":
			break rules
		default:
			if x := verdict(l, to, k, seen); x != "" {
				v = x
				break rules
			}
		}
	}
	seen[name] = v
	return v
}

// meets reports whether a rule of iptables, in the form of ruleText, is about a packet, and where it sends that. A rule
// with something in it that nobody here knows is about none.
func (k packet) meets(rule string) (target string, ok bool) {
	f := strings.Fields(rule)
	for i := 0; i < len(f); i++ {
		not := f[i] == "!"
		if not {
			i++
		}
		if i >= len(f) {
			return "", false
		}
		v := ""
		if i+1 < len(f) {
			v = f[i+1]
		}
		is, args := false, 1
		switch f[i] {
		case "-s":
			is = inNet(k.from, v)
		case "-d":
			is = inNet(k.to, v)
		case "-i":
			is = ifaceIs(k.iif, v)
		case "-o":
			is = ifaceIs(k.oif, v)
		case "-p":
			is = v == "tcp" || v == "6"
		case "--dport", "--dports", "--destination-ports":
			is = amongPorts(k.dport, v, ":")
		case "--sport", "--sports", "--source-ports":
			is = amongPorts(k.sport, v, ":")
		case "--ctstate", "--state":
			is = slices.Contains(strings.Split(v, ","), k.state)
		case "--uid-owner":
			is = v == strconv.Itoa(k.uid) || v == "root" && k.uid == 0
		case "--syn":
			is, args = k.state == "NEW", 0
		case "-m", "--limit", "--limit-burst":
			is = true
		case "--comment": // of words with quotes around them
			for is = true; strings.HasPrefix(v, `"`) && !strings.HasSuffix(f[i+args], `"`) && i+args+1 < len(f); {
				args++
			}
		case "-j", "-g":
			return v, true
		}
		if is == not {
			return "", false
		}
		i += args
	}
	return "", true
}

func inNet(a netip.Addr, s string) bool {
	if x, err := netip.ParseAddr(s); err == nil {
		return x == a
	}
	x, err := netip.ParsePrefix(s)
	return err == nil && (a.IsValid() && x.Contains(a) || !a.IsValid() && x.Bits() == 0)
}

func ifaceIs(have, want string) bool {
	want = strings.Trim(want, `"`)
	if all, ok := strings.CutSuffix(want, "+"); ok {
		return strings.HasPrefix(have, all)
	}
	return have != "" && have == want
}

// amongPorts reads a list with ranges in it.
func amongPorts(n int, list, dash string) bool {
	for _, x := range strings.Split(list, ",") {
		from, to, ranged := strings.Cut(strings.TrimSpace(x), dash)
		a, ok := portOf(from)
		if from == "" {
			a, ok = 0, ranged
		}
		b := a
		if ranged {
			if b, _ = portOf(to); to == "" {
				b = 65535
			}
		}
		if ok && n >= a && n <= b && n > 0 {
			return true
		}
	}
	return false
}

// out is what ufw says to a connection from this machine: the first of its rules that is about it.
func (u ufwState) out(k packet) string {
	if !u.On {
		return ""
	}
	verbs := map[string]string{"allow": "ACCEPT", "limit": "ACCEPT", "deny": "DROP", "reject": "REJECT"}
	for _, r := range u.Rules {
		f := strings.Fields(r)
		if len(f) > 2 && f[0] == "insert" {
			f = f[2:]
		}
		at := slices.Index(f, "out")
		if at != 1 || verbs[f[0]] == "" {
			continue
		}
		ok, more := true, f[2:]
		for i := 0; i < len(more); i++ {
			v := ""
			if i+1 < len(more) {
				v = more[i+1]
			}
			switch more[i] {
			case "on":
				ok = ok && ifaceIs(k.oif, v)
				i++
			case "to":
				ok = ok && (v == "any" || inNet(k.to, v))
				i++
			case "from":
				ok = ok && v == "any"
				i++
				if i+2 < len(more) && more[i+1] == "port" {
					ok = false
				}
			case "port":
				ok = ok && amongPorts(k.dport, v, ":")
				i++
			case "proto":
				ok = ok && v == "tcp"
				i++
			case "comment":
				i = len(more)
			default:
				n, proto, _ := strings.Cut(more[i], "/")
				ok = ok && proto != "udp" && amongPorts(k.dport, n, ":")
			}
		}
		if ok {
			return verbs[f[0]]
		}
	}
	return verbs[u.Out]
}

// nftChain is one that somebody hooked to what goes out, by nft.
type nftChain struct {
	policy string
	rules  []string
}

// nftOut finds those chains among what was given to nft: line by line, or as a file.
func nftOut(own []string) (l []nftChain) {
	at := map[string]int{}
	table, name := "", ""
	def := func(key, body string) {
		if strings.Contains(body, "hook output") {
			l, at[key] = append(l, nftChain{policy: "ACCEPT"}), len(l)
		}
		if i, ok := at[key]; ok && strings.Contains(body, "policy drop") {
			l[i].policy = "DROP"
		}
	}
	for _, s := range own {
		text, file := strings.CutPrefix(s, "file\x00")
		f := strings.Fields(strings.ReplaceAll(s, `\;`, ";"))
		if !file {
			switch {
			case len(f) > 4 && f[0] == "chain":
				def(strings.Join(f[1:4], " "), strings.Join(f[4:], " "))
			case len(f) > 4 && f[0] == "rule":
				if i, ok := at[strings.Join(f[1:4], " ")]; ok && len(l[i].rules) < maxRules {
					l[i].rules = append(l[i].rules, strings.Join(f[4:], " "))
				}
			}
			continue
		}
		for _, x := range strings.FieldsFunc(text, func(r rune) bool { return r == '\n' || r == ';' }) {
			x, _, _ = strings.Cut(strings.TrimSpace(x), "#")
			f := strings.Fields(strings.TrimSuffix(x, "}"))
			switch {
			case len(f) == 0:
				if strings.TrimSpace(x) == "}" {
					name = ""
				}
			case f[0] == "table" && len(f) > 2:
				table, name = f[1]+" "+f[2], ""
				if i := slices.Index(f, "chain"); i > 0 && i+1 < len(f) {
					name = f[i+1]
				}
			case f[0] == "chain" && len(f) > 1:
				if name = f[1]; len(f) > 3 {
					def(table+" "+name, strings.Join(f[3:], " "))
				}
			case name == "":
			case f[0] == "type" || f[0] == "policy":
				def(table+" "+name, strings.Join(f, " "))
			default:
				if i, ok := at[table+" "+name]; ok && len(l[i].rules) < maxRules {
					l[i].rules = append(l[i].rules, strings.Join(f, " "))
				}
			}
		}
	}
	return l
}

func (c nftChain) verdict(k packet) string {
	for _, r := range c.rules {
		if v := k.meetsNft(r); v != "" {
			return v
		}
	}
	return c.policy
}

// meetsNft is the verdict of a rule of nft that is about a packet, or "".
func (k packet) meetsNft(rule string) string {
	f := strings.Fields(rule)
	for i := 0; i < len(f); {
		set := func(from int) (list string, next int) { // "{ 1, 2 }", or one word
			if from < len(f) && strings.HasPrefix(f[from], "{") {
				for next = from; next < len(f) && !strings.HasSuffix(f[next], "}"); {
					next++
				}
				return strings.Trim(strings.Join(f[from:min(next+1, len(f))], ""), "{}"), next + 1
			}
			if from < len(f) {
				return f[from], from + 1
			}
			return "", from + 1
		}
		test := func(words int, is func(string) bool) bool {
			at, not := i+words, false
			if at < len(f) && (f[at] == "!=" || f[at] == "==") {
				not = f[at] == "!="
				at++
			}
			v, next := set(at)
			i = next
			return is(v) != not
		}
		two := f[i]
		if i+1 < len(f) {
			two += " " + f[i+1]
		}
		ok := true
		switch {
		case f[i] == "accept":
			return "ACCEPT"
		case f[i] == "drop":
			return "DROP"
		case f[i] == "reject":
			return "REJECT"
		case f[i] == "counter" || f[i] == "log":
			i++
		case f[i] == "packets" || f[i] == "bytes" || f[i] == "comment" || f[i] == "prefix":
			i += 2
		case two == "ip daddr":
			ok = test(2, func(v string) bool {
				return slices.ContainsFunc(strings.Split(v, ","), func(s string) bool { return inNet(k.to, s) })
			})
		case two == "tcp dport" || two == "th dport":
			ok = test(2, func(v string) bool { return amongPorts(k.dport, v, "-") })
		case two == "ip protocol" || two == "meta l4proto":
			ok = test(2, func(v string) bool { return slices.Contains(strings.Split(v, ","), "tcp") })
		case two == "ct state":
			ok = test(2, func(v string) bool { return slices.Contains(strings.Split(v, ","), strings.ToLower(k.state)) })
		case f[i] == "oifname" || f[i] == "oif":
			ok = test(1, func(v string) bool { return ifaceIs(k.oif, strings.Replace(v, "*", "+", 1)) })
		case two == "meta skuid":
			ok = test(2, func(v string) bool { return v == strconv.Itoa(k.uid) || v == "root" && k.uid == 0 })
		default:
			return ""
		}
		if !ok {
			return ""
		}
	}
	return ""
}
