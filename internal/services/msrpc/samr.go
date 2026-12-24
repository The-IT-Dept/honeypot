package msrpc

import (
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/winshell"
	"github.com/the-it-dept/honeypot/internal/winshell/ntlm"
)

func init() {
	register(&iface{name: "samr", uuid: "12345778-1234-abcd-ef00-0123456789ac", version: 1, pipes: "samr", tcp: true, do: accounts})
}

// What the handles to the account database are for.
type (
	database struct{}
	domain   struct{ builtin bool }
	user     struct{ name string }
	group    struct{}
	alias    struct{ name string }
)

func (w *writer) time(t time.Time) *writer {
	if t.IsZero() {
		return w.u32(0, 0)
	}
	v := ntlm.FileTime(t)
	return w.u32(uint32(v), uint32(v>>32)) //nolint:gosec // its halves
}

const never = 0x7fffffff

func control(a winshell.Account) uint32 {
	switch {
	case a.Disabled:
		return 0x215 // disabled, no password needed, normal, does not expire
	case a.RID == 500 || a.RID == 1001:
		return 0x210
	}
	return 0x10
}

func accounts(c *call) (*writer, uint32) {
	w, r, m, sh := &writer{}, c.r, c.D.Machine, c.Shell()
	switch c.op {
	case 0, 57, 62, 64: // connect
		h := c.open(database{})
		if c.op == 64 {
			w.u32(1, 1, 3, 0)
		}
		return w.raw(h[:]).u32(0), 0
	}
	if c.op == 56 { // how long a password must be, which is asked without a handle
		return w.u16(0, 0).u32(0, 0), 0
	}
	h := r.handle()
	if _, ok := c.handles[h]; !ok {
		return nil, 0x1c00001a
	}
	dom, inDomain := use[domain](c.Peer, h)
	who, isUser := use[user](c.Peer, h)
	al, isAlias := use[alias](c.Peer, h)
	find := func(rid uint32) (a winshell.Account, ok bool) {
		all := sh.Accounts()
		i := slices.IndexFunc(all, func(a winshell.Account) bool { return a.RID == int(rid) })
		if i < 0 {
			return a, false
		}
		return all[i], true
	}
	// pairs is an enumeration: numbers with names.
	pairs := func(what string, rids []int, names []string) (*writer, uint32) {
		c.log("list "+what, nil)
		w.u32(0).ref(func() {
			w.n(len(rids)).array(len(rids), func(i int) { w.n(rids[i]).ustr(names[i]) })
		}).flush()
		return w.n(len(rids)).u32(0), 0
	}
	switch c.op {
	case 1: // close
		delete(c.handles, h)
		return w.raw(make([]byte, 20)).u32(0), 0
	case 5: // find a domain
		switch name := r.ustr(); {
		case strings.EqualFold(name, m.WinHostname):
			return w.psid(winshell.MachineSID(m)).flush().u32(0), 0
		case strings.EqualFold(name, "Builtin"):
			return w.psid("S-1-5-32").flush().u32(0), 0
		}
		return w.u32(0, statusNoDomain), 0
	case 6: // list domains
		return pairs("domains", []int{0, 1}, []string{m.WinHostname, "Builtin"})
	case 7: // open a domain
		r.u32()
		switch id := r.sid(); id {
		case winshell.MachineSID(m), "S-1-5-32":
			h := c.open(domain{id == "S-1-5-32"})
			return w.raw(h[:]).u32(0), 0
		}
		return w.raw(make([]byte, 20)).u32(statusNoDomain), 0
	case 8, 46: // about a domain
		class := r.u16()
		info := map[uint16]func(){
			1: func() { w.u16(0, 0).u32(0).u32(0x4b2c0000, 0xffffdaf4).u32(0, 0) }, // 42 days
			2: func() {
				w.u32(0, 1<<31).ustr("").ustr(m.WinHostname).ustr("").u32(1, 0, 1, 3).u8(1).align(4).n(len(sh.Accounts())).u32(1, 0)
			},
			3:  func() { w.u32(0, 1<<31) },
			5:  func() { w.ustr(m.WinHostname) },
			7:  func() { w.u32(3) },
			8:  func() { w.u32(1, 0).time(winshell.Installed(m)) },
			12: func() { w.u64(0xfffffffe9a5f4400, 0xfffffffe9a5f4400).u16(10) }, // ten tries, ten minutes
		}[class]
		if info == nil || !inDomain {
			return w.u32(0, statusClass), 0
		}
		return w.ref(func() {
			w.u16(class).align(4)
			info()
		}).flush().align(4).u32(0), 0
	case 13: // list users
		var rids []int
		var names []string
		if !dom.builtin {
			for _, a := range sh.Accounts() {
				rids, names = append(rids, a.RID), append(names, a.Name)
			}
		}
		if from := r.u32(); int(from) > 0 {
			return w.u32(from, 0, 0, statusNoMore), 0
		}
		return pairs("users", rids, names)
	case 11: // list groups
		if dom.builtin {
			return pairs("groups", nil, nil)
		}
		return pairs("groups", []int{513}, []string{"None"})
	case 15: // list aliases
		var rids []int
		var names []string
		if dom.builtin {
			for _, g := range sh.Groups() {
				rids, names = append(rids, g.RID), append(names, g.Name)
			}
		}
		return pairs("aliases", rids, names)
	case 16: // in which aliases somebody is
		var in []int
		ids := r.sids()
		if dom.builtin {
			for _, g := range sh.Groups() {
				if slices.ContainsFunc(g.Members, func(s string) bool { return slices.Contains(ids, s) }) {
					in = append(in, g.RID)
				}
			}
		}
		return w.n(len(in)).array(len(in), func(i int) { w.n(in[i]) }).flush().u32(0), 0
	case 17: // numbers of names
		n := r.u32()
		r.u32() // the most there may be, then where they begin and how many come
		r.u32()
		r.u32()
		names := r.names(n)
		c.log("look up accounts", map[string]any{"names": names[:min(len(names), 32)]})
		rids, kinds, found := make([]uint32, len(names)), make([]uint32, len(names)), 0
		for i, n := range names {
			kinds[i] = winshell.KindUnknown
			if id := sh.SID(n); id != "" {
				if _, _, base, kind := sh.Named(id); base == "S-1-5-32" == dom.builtin && base != "S-1-5" {
					rids[i], kinds[i] = number(id[strings.LastIndexByte(id, '-')+1:]), uint32(kind) //nolint:gosec // one of a few
					found++
				}
			}
		}
		w.n(len(rids)).array(len(rids), func(i int) { w.u32(rids[i]) }).flush()
		w.n(len(rids)).array(len(rids), func(i int) { w.u32(kinds[i]) }).flush()
		return w.u32(mapped(found, len(names))), 0
	case 18: // names of numbers
		n := r.u32()
		r.u32()
		r.u32()
		r.u32()
		n = min(n, uint32(r.left()/4), maxNames) //nolint:gosec // bounded by the call
		names, kinds, found := make([]string, n), make([]uint32, n), 0
		base := winshell.MachineSID(m)
		if dom.builtin {
			base = "S-1-5-32"
		}
		for i := range names {
			_, name, _, kind := sh.Named(base + "-" + decimal(r.u32()))
			names[i], kinds[i] = name, uint32(kind) //nolint:gosec // one of a few
			if name != "" {
				found++
			}
		}
		w.n(len(names)).array(len(names), func(i int) { w.ustr(names[i]) }).flush()
		w.n(len(kinds)).array(len(kinds), func(i int) { w.u32(kinds[i]) }).flush()
		return w.u32(mapped(found, len(names))), 0
	case 19: // open a group
		r.u32()
		if r.u32() != 513 || dom.builtin {
			return w.raw(make([]byte, 20)).u32(0xc0000066), 0
		}
		h := c.open(group{})
		return w.raw(h[:]).u32(0), 0
	case 20: // about a group
		class := r.u16()
		return w.ref(func() { w.u16(class).align(4).ustr("None").u32(7).n(len(sh.Accounts())).ustr("Ordinary users") }).flush().u32(0), 0
	case 25: // who is in a group
		all := sh.Accounts()
		return w.ref(func() {
			w.n(len(all)).array(len(all), func(i int) { w.n(all[i].RID) }).array(len(all), func(int) { w.u32(7) })
		}).flush().u32(0), 0
	case 27: // open an alias
		r.u32()
		rid := r.u32()
		for _, g := range sh.Groups() {
			if dom.builtin && g.RID == int(rid) {
				h := c.open(alias{g.Name})
				return w.raw(h[:]).u32(0), 0
			}
		}
		return w.raw(make([]byte, 20)).u32(statusNoAlias), 0
	case 28, 33: // about an alias, and who is in it
		i := slices.IndexFunc(sh.Groups(), func(g winshell.Group) bool { return g.Name == al.name })
		if !isAlias || i < 0 {
			return w.u32(0, statusNoAlias), 0
		}
		g := sh.Groups()[i]
		if c.op == 33 {
			c.log("list members of "+g.Name, nil)
			return w.n(len(g.Members)).array(len(g.Members), func(i int) { w.psid(g.Members[i]) }).flush().u32(0), 0
		}
		class := r.u16()
		return w.ref(func() { w.u16(class).align(4).ustr(g.Name).n(len(g.Members)).ustr("") }).flush().u32(0), 0
	case 34: // open a user
		r.u32()
		a, ok := find(r.u32())
		if !ok || dom.builtin {
			return w.raw(make([]byte, 20)).u32(statusNoUser), 0
		}
		h := c.open(user{a.Name})
		return w.raw(h[:]).u32(0), 0
	case 36, 47: // about a user
		all := sh.Accounts()
		i := slices.IndexFunc(all, func(a winshell.Account) bool { return a.Name == who.name })
		class := r.u16()
		if !isUser || i < 0 {
			return w.u32(0, statusNoUser), 0
		}
		info := userInfo(w, class, all[i])
		if info == nil {
			return w.u32(0, statusClass), 0
		}
		return w.ref(func() {
			w.u16(class).align(4)
			info()
		}).flush().align(4).u32(0), 0
	case 39: // groups of a user
		return w.ref(func() { w.u32(1).array(1, func(int) { w.u32(513, 7) }) }).flush().u32(0), 0
	case 40, 48, 51: // users with their descriptions
		class, from := r.u16(), r.u32()
		all := sh.Accounts()
		if class != 1 || int(from) >= len(all) || dom.builtin {
			return w.u32(0, 0).u16(class).align(4).u32(0, 0, 0), 0
		}
		c.log("list users", nil)
		all = all[from:]
		w.n(120 * len(all)).n(120 * len(all)).u16(class).align(4)
		w.n(len(all)).array(len(all), func(i int) {
			w.n(int(from) + i + 1).n(all[i].RID).u32(control(all[i])).ustr(all[i].Name).ustr(all[i].Comment).ustr(all[i].Full)
		}).flush()
		return w.u32(0), 0
	case 44: // rules for a user's password
		return w.u16(0).align(4).u32(0, 0), 0
	case 12, 50: // create a user: with what rights this could be, a domain would decide
		name := r.ustr()
		c.log("create user "+name, nil)
		return w.raw(make([]byte, 20)).u32(0, 0, statusDenied), 0
	}
	return nil, faultOp
}

func decimal(n uint32) string {
	b := []byte{}
	for ok := true; ok; ok = n > 0 {
		b = append(b, byte('0'+n%10))
		n /= 10
	}
	slices.Reverse(b)
	return string(b)
}

// userInfo writes what one of the classes has about a user.
func userInfo(w *writer, class uint16, a winshell.Account) func() {
	hours := func() {
		w.u16(168).align(4).ref(func() { w.u32(1260, 0, 21).raw([]byte(strings.Repeat("\xff", 21))).align(4) })
	}
	expires := func() *writer { return w.u32(0xffffffff, never) }
	return map[uint16]func(){
		1:  func() { w.ustr(a.Name).ustr(a.Full).u32(513).ustr(a.Comment).ustr("") },
		6:  func() { w.ustr(a.Name).ustr(a.Full) },
		7:  func() { w.ustr(a.Name) },
		8:  func() { w.ustr(a.Full) },
		9:  func() { w.u32(513) },
		13: func() { w.ustr(a.Comment) },
		16: func() { w.u32(control(a)) },
		17: func() { expires() },
		21: func() {
			w.time(a.Last).u32(0, 0).time(a.Set)
			expires().time(a.Set)
			expires().ustr(a.Name).ustr(a.Full)
			for range 4 {
				w.ustr("")
			}
			w.ustr(a.Comment)
			for range 3 {
				w.ustr("")
			}
			for range 3 { // two hashes, which nobody gets, and private data
				w.ustr("")
			}
			w.u32(0, 0) // the security descriptor
			w.n(a.RID).u32(513, control(a), 0x00ffffff)
			hours()
			w.u16(0, uint16(a.Logons), 0, 0).u8(0, 0, 0, 0) //nolint:gosec // small
		},
	}[class]
}
