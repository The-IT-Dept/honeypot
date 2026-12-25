package redis

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/net/wire"
)

const (
	maxUsers  = 64
	maxListed = 32 // passwords or key patterns of one user
)

// user is an account. It is replaced and never changed.
type user struct {
	Name     wire.Raw
	On       bool
	NoPass   bool
	Pass     []string   // SHA-256, as Redis lists them
	Keys     []wire.Raw // patterns
	Topics   []wire.Raw // and those of channels
	Reset    bool       // it says so of itself ever after
	Commands string     // rules, as Redis lists them
}

// open reports whether anybody is that user without a password.
func (u *user) open() bool { return u != nil && u.On && u.NoPass }

func sha(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// may works out which commands a list of rules allows, and what is said of subcommands.
func may(rules string) (can map[string]bool, subs []string) {
	can = map[string]bool{}
	for _, r := range strings.Fields(rules) {
		name, on := r[1:], r[0] == '+'
		if cat, ok := strings.CutPrefix(name, "@"); ok {
			if cat == "all" {
				subs = nil
			}
			for n, c := range commands {
				if c.is(cat) {
					can[n] = on
				}
			}
			continue
		}
		if c, _, ok := strings.Cut(name, "|"); ok {
			if !can[c] && !slices.Contains(subs, name) {
				subs = append(subs, name)
			}
			continue
		}
		can[name] = on
		subs = slices.DeleteFunc(subs, func(s string) bool { return strings.HasPrefix(s, name+"|") })
	}
	return can, subs
}

var categories = strings.Fields("keyspace read write set sortedset list hash string bitmap hyperloglog geo stream pubsub admin fast slow blocking dangerous connection transaction scripting")

// describe is the shortest list of rules that Redis finds for what a user may do: the categories that fit best, then
// single commands.
func describe(can map[string]bool, subs []string, all bool) string {
	out, op := "-@all", "+"
	if all {
		out, op = "+@all", "-"
	}
	names := make([]string, 0, len(commands))
	for n := range commands {
		names = append(names, n)
	}
	slices.Sort(names)
	left, shown := map[string]bool{}, map[string]bool{} // what differs from the start, and what the rules so far say
	for _, n := range names {
		left[n], shown[n] = can[n] != all, all
	}
	used := map[string]bool{}
	for {
		best, fewest, most := "", math.MaxInt, 0
		for _, cat := range categories {
			same, diff := 0, 0
			for _, n := range names {
				if commands[n].is(cat) {
					if left[n] {
						same++
					} else {
						diff++
					}
				}
			}
			if !used[cat] && same > diff && (diff < fewest || diff == fewest && same > most) {
				best, fewest, most = cat, diff, same
			}
		}
		if best == "" {
			break
		}
		used[best] = true
		out += " " + op + "@" + best
		for _, n := range names {
			if commands[n].is(best) {
				left[n], shown[n] = false, !all
			}
		}
	}
	for _, s := range subs {
		out += " +" + s
	}
	for _, n := range names {
		if can[n] != shown[n] {
			out += map[bool]string{true: " +", false: " -"}[can[n]] + n
		}
	}
	return out
}

// String is the user as ACL LIST has it.
func (u *user) String() string {
	b := "user " + string(u.Name) + map[bool]string{true: " on", false: " off"}[u.On]
	if u.NoPass {
		b += " nopass"
	}
	if u.Reset {
		b += " sanitize-payload"
	}
	for _, p := range u.Pass {
		b += " #" + p
	}
	if len(u.Keys) > 0 {
		b += " " + u.keys()
	}
	return b + " " + cmp.Or(u.topics(), "resetchannels") + " " + u.Commands
}

func (u *user) keys() string {
	return strings.TrimSpace(strings.Join(append([]string{""}, plain(u.Keys)...), " ~"))
}

func (u *user) topics() string {
	return strings.TrimSpace(strings.Join(append([]string{""}, plain(u.Topics)...), " &"))
}

// change applies one modifier of ACL SETUSER, or says what is wrong with it.
func (u *user) change(m string) string {
	const nothing = "Syntax error"
	hexed := func(s string) bool { return len(s) == 64 && strings.Trim(s, "0123456789abcdef") == "" }
	add := func(h string) string {
		if u.NoPass = false; !slices.Contains(u.Pass, h) {
			if len(u.Pass) >= maxListed {
				return nothing
			}
			u.Pass = append(u.Pass, h)
		}
		return ""
	}
	drop := func(h string) string {
		if i := slices.Index(u.Pass, h); i >= 0 {
			u.Pass = slices.Delete(u.Pass, i, i+1)
			return ""
		}
		return "The password you are trying to remove from the user does not exist"
	}
	rule := func(r string) {
		can, subs := may(u.Commands + " " + r)
		u.Commands = describe(can, subs, strings.HasPrefix(u.Commands, "+@all"))
	}
	switch l := strings.ToLower(m); l {
	case "on", "off":
		u.On = l == "on"
	case "nopass":
		u.NoPass, u.Pass = true, nil
	case "resetpass":
		u.NoPass, u.Pass = false, nil
	case "allkeys", "~*":
		u.Keys = []wire.Raw{"*"}
	case "resetkeys":
		u.Keys = nil
	case "allchannels", "&*":
		u.Topics = []wire.Raw{"*"}
	case "resetchannels":
		u.Topics = nil
	case "sanitize-payload", "skip-sanitize-payload":
		u.Reset = l == "sanitize-payload"
	case "allcommands", "+@all":
		u.Commands = "+@all"
	case "nocommands", "-@all":
		u.Commands = "-@all"
	case "reset":
		*u = user{Name: u.Name, Commands: "-@all", Reset: true}
	case "":
		return nothing
	default:
		arg := m[1:]
		switch m[0] {
		case '>':
			return add(sha(arg))
		case '<':
			return drop(sha(arg))
		case '#', '!':
			if !hexed(arg) {
				return "The password hash must be exactly 64 characters and contain only lowercase hexadecimal characters"
			}
			if m[0] == '#' {
				return add(arg)
			}
			return drop(arg)
		case '~':
			if len(u.Keys) == 1 && u.Keys[0] == "*" {
				return "Adding a pattern after the * pattern (or the 'allkeys' flag) is not valid and does not have any effect. Try 'resetkeys' to start with an empty list of patterns"
			}
			if len(u.Keys) >= maxListed || len(arg) > 256 {
				return nothing
			}
			if !slices.Contains(u.Keys, wire.Raw(arg)) {
				u.Keys = append(u.Keys, wire.Raw(arg))
			}
		case '&':
			if len(u.Topics) == 1 && u.Topics[0] == "*" {
				return "Adding a pattern after the * pattern (or the 'allchannels' flag) is not valid and does not have any effect. Try 'resetchannels' to start with an empty list of channels"
			}
			if len(u.Topics) >= maxListed || len(arg) > 256 {
				return nothing
			}
			if !slices.Contains(u.Topics, wire.Raw(arg)) {
				u.Topics = append(u.Topics, wire.Raw(arg))
			}
		case '+', '-':
			name, sub, _ := strings.Cut(l[1:], "|")
			_, known := commands[name]
			if cat, ok := strings.CutPrefix(name, "@"); ok {
				known = slices.Contains(categories, cat)
			}
			switch {
			case !known:
				return "Unknown command or category name in ACL"
			case strings.Contains(l, "|") && (m[0] == '-' || sub == "" || len(sub) > 64 || strings.ContainsAny(sub, " \n") || len(u.Commands) > 1024):
				return nothing
			}
			rule(l)
		default:
			return nothing
		}
	}
	return ""
}

// allowed says why the client's user may not run a command, or "".
func (x *conn) allowed(name string, c command, a []string) string {
	u := x.st.users[x.user]
	if u == nil || u.Commands == "+@all" && len(u.Keys) == 1 && u.Keys[0] == "*" {
		return ""
	}
	can, subs := may(u.Commands)
	if !can[name] && (len(a) < 2 || !slices.Contains(subs, name+"|"+strings.ToLower(a[1]))) {
		x.deny("command", name, x.user)
		if len(a) > 1 && c.subs[strings.ToLower(a[1])] != 0 {
			name += "|" + strings.ToLower(a[1])
		}
		return "NOPERM this user has no permissions to run the '" + name + "' command"
	}
	b := slices.Clone(a)
	b[0] = name
	for _, k := range c.where(b) {
		if !slices.ContainsFunc(u.Keys, func(p wire.Raw) bool { return glob(string(p), k) }) {
			x.deny("key", k, x.user)
			return "NOPERM this user has no permissions to access one of the keys used as arguments"
		}
	}
	return ""
}

// denial is an entry of ACL LOG.
type denial struct {
	n                                   int
	reason, context, object, user, info string
	at                                  time.Time
}

func (x *conn) deny(reason, object, user string) {
	d := denial{1, reason, "toplevel", object[:min(len(object), 128)], user[:min(len(user), 128)], x.line(x), time.Now()}
	if x.inside {
		d.context = map[bool]string{true: "lua", false: "multi"}[x.lua]
	}
	for i, o := range x.st.denied {
		if o.reason == d.reason && o.context == d.context && o.object == d.object && o.user == d.user && time.Since(o.at) < time.Minute {
			d.n = o.n + 1
			x.st.denied = slices.Delete(x.st.denied, i, i+1)
			break
		}
	}
	x.st.denied = slices.Insert(x.st.denied, 0, d)
	x.st.denied = x.st.denied[:min(len(x.st.denied), 128)]
}

func acl(x *conn, _ context.Context, a []string) {
	st, sub := x.st, strings.ToLower(a[1])
	names := make([]string, 0, len(st.users))
	for n := range st.users {
		names = append(names, n)
	}
	slices.Sort(names)
	switch {
	case sub == "whoami" && len(a) == 2:
		x.o.bulk(x.user)
	case sub == "users" && len(a) == 2:
		x.o.list(names...)
	case sub == "list" && len(a) == 2:
		x.o.array(len(names))
		for _, n := range names {
			x.o.bulk(st.users[n].String())
		}
	case sub == "getuser" && len(a) == 3:
		u := st.users[a[2]]
		if u == nil {
			x.o.null()
			return
		}
		var flags []string
		for _, f := range []struct {
			is   bool
			name string
		}{{u.On, "on"}, {!u.On, "off"}, {u.NoPass, "nopass"}, {u.Reset, "sanitize-payload"}} {
			if f.is {
				flags = append(flags, f.name)
			}
		}
		x.o.pairs(6)
		x.o.bulk("flags")
		x.o.set(len(flags))
		for _, f := range flags {
			x.o.bulk(f)
		}
		x.o.bulk("passwords")
		x.o.list(u.Pass...)
		x.o.bulk("commands")
		x.o.bulk(u.Commands)
		x.o.pair("keys", u.keys())
		x.o.pair("channels", u.topics())
		x.o.bulk("selectors")
		x.o.array(0)
	case sub == "setuser" && len(a) > 2 && len(a) < 256:
		if strings.ContainsAny(a[2], " \x00") {
			x.o.fail("ERR Usernames can't contain spaces or null characters")
			return
		}
		u := user{Name: wire.Raw(a[2]), Commands: "-@all"}
		if old := st.users[a[2]]; old != nil {
			u = *old
			u.Pass, u.Keys, u.Topics = slices.Clone(old.Pass), slices.Clone(old.Keys), slices.Clone(old.Topics)
		}
		for _, m := range a[3:] {
			if e := u.change(m); e != "" {
				x.o.fail("ERR Error in ACL SETUSER modifier '" + m[:min(len(m), 256)] + "': " + e)
				return
			}
		}
		wire.Note(x.c.Sess, "account.created", "name", a[2], "rules", strings.Join(a[3:], " "), "via", "redis ACL SETUSER")
		if st.users[a[2]] == nil && len(st.users) >= maxUsers || len(a[2]) > 256 || !st.q.Add(256) {
			x.o.fail(full)
			return
		}
		st.users[a[2]] = &u
		x.o.ok()
	case sub == "deluser" && len(a) > 2:
		n := 0
		for _, u := range a[2:] {
			if u == "default" {
				x.o.fail("ERR The 'default' user cannot be removed")
				return
			}
			if st.users[u] != nil {
				delete(st.users, u)
				n++
				for _, c := range st.clients {
					if c.user == u {
						c.kill(x)
					}
				}
			}
		}
		st.q.Add(0)
		x.o.int(n)
	case sub == "cat" && len(a) == 2:
		x.o.list(categories...)
	case sub == "cat" && len(a) == 3:
		if !slices.Contains(categories, strings.ToLower(a[2])) {
			x.o.fail("ERR Unknown category '" + a[2][:min(len(a[2]), 128)] + "'")
			return
		}
		var l []string
		for n, c := range commands {
			if len(c.subs) == 0 && c.is(strings.ToLower(a[2])) {
				l = append(l, n)
			}
			for s, in := range c.subs {
				if (command{in: in}).is(strings.ToLower(a[2])) {
					l = append(l, n+"|"+s)
				}
			}
		}
		slices.SortFunc(l, func(a, b string) int { return cmp.Compare(scatter(a), scatter(b)) })
		x.o.list(l...)
	case sub == "genpass" && len(a) <= 3:
		n := 256
		if len(a) == 3 {
			var err error
			if n, err = strconv.Atoi(a[2]); err != nil || n < 1 || n > 4096 {
				x.o.fail("ERR ACL GENPASS argument must be the number of bits for the output password, a positive number up to 4096")
				return
			}
		}
		b := make([]byte, (n+3)/4)
		for i := range b {
			b[i] = "0123456789abcdef"[rand.IntN(16)] //nolint:gosec // it protects nothing
		}
		x.o.bulk(string(b))
	case sub == "log" && len(a) <= 3:
		n := 10
		if len(a) == 3 {
			if strings.EqualFold(a[2], "reset") {
				st.denied = nil
				x.o.ok()
				return
			}
			var ok bool
			if n, ok = x.whole(a[2]); !ok {
				return
			}
		}
		l := st.denied[:min(max(n, 0), len(st.denied))]
		x.o.array(len(l))
		for _, d := range l {
			x.o.pairs(7)
			x.o.bulk("count")
			x.o.int(d.n)
			for _, kv := range [][2]string{{"reason", d.reason}, {"context", d.context}, {"object", d.object}, {"username", d.user}} {
				x.o.pair(kv[0], kv[1])
			}
			x.o.bulk("age-seconds")
			x.o.float(math.Round(time.Since(d.at).Seconds()*1000) / 1000)
			x.o.pair("client-info", d.info)
		}
	case (sub == "save" || sub == "load") && len(a) == 2:
		x.o.fail("ERR This Redis instance is not configured to use an ACL file. You may want to specify users via the ACL SETUSER command and then issue a CONFIG REWRITE (assuming you have a Redis configuration file set) in order to store users in the Redis configuration.")
	default:
		x.unknown(a)
	}
}

// login checks a user and password, and says what is wrong. With the option auth=password the default user's password is
// whatever the policy for all services takes, until the source sets one.
func (x *conn) login(name, pass string) bool {
	u := x.st.users[name]
	ok := u != nil && u.On && (u.NoPass || slices.Contains(u.Pass, sha(pass)))
	if x.need && name == "default" && u.On && !u.NoPass && len(u.Pass) == 0 {
		if ok = wire.Shared.Password(x.d, x.c.Sess, name, pass, true); ok {
			x.st.lock(pass)
		}
	} else {
		wire.Login(x.c.Sess, name, pass, ok)
	}
	if !ok {
		x.deny("auth", x.last, name)
		x.o.fail("WRONGPASS invalid username-password pair or user is disabled.")
		return false
	}
	x.user = name
	return true
}

// lock sets the default user's password, as requirepass does. An empty one takes it off.
func (s *store) lock(pass string) {
	u := *s.users["default"]
	if u.Pass, u.NoPass = nil, pass == ""; pass != "" {
		u.Pass = []string{sha(pass)}
	}
	s.users["default"], s.config["requirepass"] = &u, pass
	s.q.Add(0)
}

func auth(x *conn, _ context.Context, a []string) {
	x.last = strings.ToUpper(a[0])
	switch {
	case len(a) > 3:
		x.o.fail(syntax)
	case len(a) == 2 && x.st.users["default"].open():
		wire.Login(x.c.Sess, "default", a[1], false)
		x.o.fail("ERR AUTH <password> called without any password configured for the default user. Are you sure your configuration is correct?")
	case len(a) == 2 && x.login("default", a[1]), len(a) == 3 && x.login(a[1], a[2]):
		x.o.ok()
	}
}

func hello(x *conn, _ context.Context, a []string) {
	x.last = "HELLO"
	if len(a) == 1 { // the protocol stays as it is
		a = []string{a[0], "2"}
		if x.o.v3 {
			a[1] = "3"
		}
	}
	if _, err := strconv.Atoi(a[1]); err != nil {
		x.o.fail("ERR Protocol version is not an integer or out of range")
		return
	}
	if a[1] != "2" && a[1] != "3" {
		x.o.fail("NOPROTO unsupported protocol version")
		return
	}
	for i := 2; i < len(a); i++ {
		switch {
		case strings.EqualFold(a[i], "auth") && i+2 < len(a):
			if !x.login(a[i+1], a[i+2]) {
				return
			}
			i += 2
		case strings.EqualFold(a[i], "setname") && i+1 < len(a):
			if !x.call(a[i+1]) {
				return
			}
			i++
		default:
			x.o.fail("ERR Syntax error in HELLO option '" + a[i][:min(len(a[i]), 128)] + "'")
			return
		}
	}
	if x.user == "" {
		x.o.fail("NOAUTH HELLO must be called with the client already authenticated, otherwise the HELLO AUTH <user> <pass> option can be used to authenticate the client and select the RESP protocol version at the same time")
		return
	}
	x.o.v3 = a[1] == "3"
	x.o.pairs(7)
	x.o.pair("server", "redis")
	x.o.pair("version", version)
	x.o.bulk("proto")
	x.o.int(map[bool]int{false: 2, true: 3}[x.o.v3])
	x.o.bulk("id")
	x.o.int(x.id)
	x.o.pair("mode", "standalone")
	x.o.pair("role", map[bool]string{false: "replica", true: "master"}[x.st.master == ""])
	x.o.bulk("modules")
	x.o.modules(x.st.modules)
}

func (x *conn) call(name string) bool {
	if strings.ContainsFunc(name, func(r rune) bool { return r <= ' ' || r > '~' }) || len(name) > 1024 {
		x.o.fail("ERR Client names cannot contain spaces, newlines or special characters.")
		return false
	}
	x.name = name
	return true
}

// line is what CLIENT LIST says of a client.
func (x *conn) line(asked *conn) string {
	flags, sub, psub := "N", 0, 0
	for _, t := range x.topics {
		if t[0] == 'p' {
			psub++
		} else {
			sub++
		}
	}
	switch {
	case x.monitor:
		flags = "O"
	case sub+psub > 0:
		flags = "P"
	case x.multi != nil:
		flags = "x"
	}
	multi := -1
	if x.multi != nil {
		multi = len(x.multi)
	}
	buf := "qbuf=0 qbuf-free=0 argv-mem=0 multi-mem=0 rbs=1024 rbp=0 obl=0 oll=0 omem=0 tot-mem=1800"
	idle := int(time.Since(x.heard).Seconds())
	if x == asked {
		buf, idle = "qbuf=26 qbuf-free=20448 argv-mem=10 multi-mem=0 rbs=1024 rbp=0 obl=0 oll=0 omem=0 tot-mem=22298", 0
	}
	return fmt.Sprintf("id=%d addr=%s laddr=%s:%d fd=%d name=%s age=%d idle=%d flags=%s db=%d sub=%d psub=%d ssub=0 multi=%d %s events=r cmd=%s user=%s redir=-1 resp=%d\n",
		x.id, x.c.Sess.Src, x.d.Machine.PrivateIP, x.c.Sess.DstPort, 8+slices.Index(x.st.clients, x), x.name, int(time.Since(x.c.Sess.Start).Seconds()), idle, flags, x.db, sub, psub, multi, buf, strings.ToLower(cmp.Or(x.last, "NULL")), cmp.Or(x.user, "default"), map[bool]int{false: 2, true: 3}[x.o.v3])
}
