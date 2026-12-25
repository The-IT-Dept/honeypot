package access

import (
	"container/list"
	"encoding/binary"
	"encoding/json"
	"hash/fnv"
	"io"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/source"
)

// A password that somebody set, or a key that they planted, is known to nobody else. Whoever comes with it from
// another address is the same party, or was told by them, and has to find the machine as they left it: people break in
// from one address and come back from another.
//
// That takes a visitor to the machine of another, where strangers must not meet. What tells them apart is how rare the
// thing is. The key of a worm is planted by thousands, so one that is on more than a few machines brings nobody
// together, and neither does any that has brought a few networks already. Only the password that is right at the moment
// counts, and one that is in the lists of bots would have them all come, so it must be a good one that nobody else has
// ever come with. Whoever has tried another before it, as bots do, comes only while it has brought hardly anybody.

const (
	lasting   = 60 * 24 * time.Hour // how long a change made on purpose holds, which is as long as the files do
	maxShared = 20_000              // secrets
	maxEach   = 16                  // of one source
	maxSame   = 8                   // sources with the same one: a campaign sets one password everywhere
	maxTried  = 64                  // of them against a proof
	maxHashes = 3                   // of them against a password
	maxHosts  = 3                   // machines with one key among which there is one for whoever comes with it
	maxCame   = 8                   // networks that one secret brings
	maxLate   = 3                   // the same for those who had another password first
)

// secret is a password or a key with the source on whose machine it is right.
type secret struct {
	User   string       `json:"user"`
	Pass   string       `json:"pass,omitempty"`
	Hash   string       `json:"hash,omitempty"` // of a password that nobody has said yet
	Weak   bool         `json:"weak,omitempty"` // the password alone proves nothing
	Key    string       `json:"key,omitempty"`
	Line   string       `json:"line,omitempty"`   // of authorized_keys
	Proven bool         `json:"proven,omitempty"` // that source has the private half of the key
	By     netip.Prefix `json:"by"`
	At     time.Time    `json:"at"`
	// Came are the networks that it brought here. This was a single one under another name.
	Came []netip.Prefix `json:"came,omitempty"`
}

// proofs are the hashes that a password was found to be right for.
type proofs map[string]bool

func (g proofs) of(r *record) bool { return r != nil && r.Hash != "" && g[r.Hash] }

// verified finds out for which hashes that matter pass is right. It takes a while, so it is done without the lock, and
// not at all for what bots try.
func (p *Policy) verified(src netip.Addr, user, pass string) proofs {
	if Verify == nil || pass == "" {
		return nil
	}
	var l []string
	p.mu.Lock()
	if _, r := p.find(src, user); r != nil && r.Hash != "" {
		l = append(l, r.Hash)
	}
	from := source.Home(src)
	for i, n := len(p.secrets)-1, 0; i >= 0 && n < maxHashes; i-- {
		if x := p.secrets[i]; x.Hash != "" && x.User == user && p.fresh(x) && !slices.Contains(l, x.Hash) {
			if n == 0 && (!p.heard.only(pass, from) || slices.Contains(Candidates(user), pass)) {
				break
			}
			l = append(l, x.Hash)
			n++
		}
	}
	p.mu.Unlock()
	good := proofs{}
	for _, h := range l {
		if ok, _ := Verify(h, pass); ok {
			good[h] = true
		}
	}
	return good
}

// share notes a secret that src made. What anybody could guess proves nothing.
func (p *Policy) share(src netip.Addr, s secret) {
	s.By, s.At = source.Home(src), p.o.Now()
	user, pass, key := s.User, s.Pass, s.Key
	switch {
	case key != "":
		v, _ := p.find(src, user)
		s.Proven = slices.Contains(v.signed, key)
		p.secrets = slices.DeleteFunc(p.secrets, func(x secret) bool {
			if x.By != s.By || x.User != user || x.Key != key {
				return false
			}
			s.Came = x.Came
			if s.Line == "" {
				s.Line = x.Line
			}
			return true
		})
	case s.Hash != "":
		p.unshare(s.By, user)
	default:
		p.unshare(s.By, user)
		s.Weak = guessable(user, pass)
		if s.Weak && (usual(user) || slices.Contains(Candidates(user), pass)) || slices.Contains(p.own[user], pass) || !p.heard.only(pass, source.Home(src)) {
			return
		}
	}
	own, same, first, spare := 0, 0, -1, -1
	for i, x := range p.secrets {
		if x.By == s.By {
			if own++; first < 0 {
				first = i
			}
		}
		if x.User == user && x.Pass == pass && x.Key == key && x.Hash == s.Hash {
			if same++; spare < 0 && !x.Proven {
				spare = i
			}
		}
	}
	switch {
	case own >= maxEach:
		p.secrets = slices.Delete(p.secrets, first, first+1)
	case same >= maxSame && (!s.Proven || spare < 0):
		return
	case same >= maxSame:
		p.secrets = slices.Delete(p.secrets, spare, spare+1)
	case len(p.secrets) >= maxShared:
		p.shorten()
	}
	p.secrets = append(p.secrets, s)
}

// unshare forgets the password of a user on the machine of by, which is right no more.
func (p *Policy) unshare(by netip.Prefix, user string) {
	p.secrets = slices.DeleteFunc(p.secrets, func(x secret) bool { return x.By == by && x.User == user && x.Key == "" })
}

// shorten makes room at the cost of the networks that have the most.
func (p *Policy) shorten() {
	n := map[netip.Prefix]int{}
	for _, x := range p.secrets {
		n[source.Wide(x.By.Addr())]++
	}
	most := 0
	for _, c := range n {
		most = max(most, c)
	}
	for gone := 0; gone < maxShared/10; most-- {
		p.secrets = slices.DeleteFunc(p.secrets, func(x secret) bool {
			w := source.Wide(x.By.Addr())
			if gone >= maxShared/10 || n[w] < most {
				return false
			}
			n[w]--
			gone++
			return true
		})
	}
}

func (p *Policy) fresh(s secret) bool { return p.o.Now().Sub(s.At) < lasting }

// host finds the machine of another on which one of these is right for user, now and not only once, and is a proof that
// src and they are one party.
func (p *Policy) host(src netip.Addr, user, pass, key string, good proofs) (at int, ok bool) {
	home, net := source.Home(src), near(src)
	_, mine := p.find(src, user)
	late := key == "" && mine != nil && mine.Pass != nil // it was let in with another
	at = -1
	var hosts, proven int
	for _, x := range p.secrets {
		if key != "" && x.Key == key && p.fresh(x) {
			if hosts++; x.Proven {
				proven++
			}
		}
	}
	if hosts > maxHosts && proven > maxHosts {
		return -1, false
	}
	best := 0
	for i, x := range p.secrets {
		if x.User != user || x.Key != key || !p.fresh(x) || source.Home(x.By.Addr()) == home || hosts > maxHosts && !x.Proven {
			continue
		}
		neighbour := slices.Contains(x.Came, net) || near(x.By.Addr()) == net
		if !neighbour && (len(x.Came) >= maxCame || late && len(x.Came) >= maxLate) {
			continue
		}
		if key == "" {
			if x.Pass != pass && !good[x.Hash] || x.Hash == "" && x.Pass != pass || !p.heard.only(pass, x.By) {
				continue
			}
			if (x.Weak || x.Hash != "" && guessable(user, pass)) && (mine != nil || usual(user)) {
				continue // it takes a name as well that only they can know
			}
		}
		if !p.right(source.Home(x.By.Addr()), x) {
			continue
		}
		fit := 1
		if x.Proven {
			fit = 2
		}
		if neighbour {
			fit = 3
		}
		if fit >= best { // the latest of those that fit best
			at, best = i, fit
		}
	}
	return at, at >= 0
}

// right reports whether a secret still lets its user in on the machine that it was made on.
func (p *Policy) right(on netip.Prefix, x secret) bool {
	var r *record
	if e := p.sources[on]; e != nil {
		r = e.Value.(*visitor).users[x.User]
	} else {
		r = p.read(on).users[x.User]
	}
	switch {
	case r == nil:
		return false
	case x.Key != "":
		return slices.Contains(r.Keys, x.Key)
	case x.Hash != "":
		return r.Hash == x.Hash || r.Pass != nil // somebody has said it since
	}
	return r.Pass != nil && *r.Pass == x.Pass
}

// planted reports whether anybody has put a key where it lets user in.
func (p *Policy) planted(user, key string) bool {
	return slices.ContainsFunc(p.secrets, func(x secret) bool {
		return x.Key == key && x.User == user && p.fresh(x) && p.right(source.Home(x.By.Addr()), x)
	})
}

// usual are names that people who guess try, so that one of them on two machines says nothing.
func usual(user string) bool {
	return slices.Contains(names, strings.ToLower(user))
}

var names = strings.Fields("root admin administrator test tester testuser user user1 guest ubuntu debian centos fedora ec2-user oracle postgres mysql mongodb redis git gitlab ftp ftpuser ftpadmin www www-data web webmaster " +
	"nginx apache tomcat support operator pi hadoop spark kafka elastic elasticsearch es nagios zabbix jenkins ansible vagrant docker deploy deployer dev developer server steam minecraft ts3 teamspeak backup demo student sysadmin " +
	"manager info mail postfix nobody daemon bin sync games ubnt cisco default service svc system sa sshd app odoo sol solana validator node ai ml gpu nvidia")

// near is the network of a from which one party comes with several addresses.
func near(a netip.Addr) netip.Prefix {
	if a = a.Unmap(); a.Is4() {
		p, _ := a.Prefix(24)
		return p
	}
	return source.Wide(a)
}

// join takes src to the machine on which one of these is right for user, if there is one and it is another's.
func (p *Policy) join(src netip.Addr, user, pass, key string, good proofs) bool {
	i, ok := p.host(src, user, pass, key, good)
	if !ok {
		return false
	}
	x := &p.secrets[i]
	if n := near(src); n != near(x.By.Addr()) && !slices.Contains(x.Came, n) {
		x.Came = append(slices.Clone(x.Came), n)
	}
	if x.Hash != "" { // from now on it is known
		x.Pass, x.Weak, x.Hash = pass, guessable(user, pass), ""
	}
	how := "password"
	if key != "" {
		how = "key"
	}
	return p.move(src, source.Home(x.By.Addr()), user, how)
}

// move lets src see the machine of to, with what it has done on its own so far.
func (p *Policy) move(src netip.Addr, to netip.Prefix, user, how string) bool {
	own := source.Of(src)
	was := source.Home(src)
	if !source.Join(src, to, p.o.Now()) {
		return false
	}
	to = source.Home(src)
	if was == own { // and not one that it was a guest on
		p.carry(own, to)
		if p.world != nil {
			p.after = append(p.after, func() { p.world.Merge(own, to) })
		}
	}
	if p.o.Joined != nil {
		p.after = append(p.after, func() { p.o.Joined(src, to, user, how) })
	}
	return true
}

// carry has the keys that from planted on its own machine count on that of to, where they are from now on.
func (p *Policy) carry(from, to netip.Prefix) {
	e := p.sources[from]
	if e == nil {
		return
	}
	for user, r := range e.Value.(*visitor).users {
		if !r.Planted {
			continue
		}
		for _, k := range r.Keys {
			i := slices.IndexFunc(p.secrets, func(x secret) bool { return x.By == from && x.User == user && x.Key == k })
			if i < 0 {
				continue
			}
			v, t := p.find(to.Addr(), user)
			if t == nil {
				t = p.add(v, user, false)
			}
			if t != nil && !slices.Contains(t.Keys, k) && len(t.Keys) < maxKeys {
				t.Keys, t.Planted = append(t.Keys, k), true
			}
			p.secrets[i].By = to
		}
	}
}

// guest is how a source gets on that sees the machine of another.
type guest struct {
	in      time.Time // the last time it was let in
	refused int       // since then
}

const (
	stay      = 10 * time.Minute // since it was let in, in which a guest stays whatever it does
	maxLost   = 3                // refusals after which it has a machine of its own again
	maxGuests = 10_000
)

// welcome notes how a guest fared, and takes it home when the machine lets it in no more: its owner may have changed
// the password, which must not keep others out for good. It reports whether it did.
func (p *Policy) welcome(src netip.Addr, ok bool) bool {
	k := source.Of(src)
	if source.Home(src) == k {
		return false
	}
	g := p.guests[k]
	if ok {
		g = guest{in: p.o.Now()}
	} else if g.refused++; g.refused >= maxLost && p.o.Now().Sub(g.in) > stay {
		delete(p.guests, k)
		return source.Leave(src)
	}
	if len(p.guests) >= maxGuests {
		clear(p.guests)
	}
	p.guests[k] = g
	return false
}

// shared are the last passwords that somebody set for user, for a proof to be tried against, one for each network.
func (p *Policy) shared(user string) (l []string) {
	seen := map[netip.Prefix]bool{}
	for i := len(p.secrets) - 1; i >= 0 && len(l) < maxTried; i-- {
		if x := p.secrets[i]; x.User == user && x.Pass != "" && !x.Weak && p.fresh(x) && !seen[source.Wide(x.By.Addr())] {
			seen[source.Wide(x.By.Addr())] = true
			l = append(l, x.Pass)
		}
	}
	return l
}

// heard remembers who tried a password first, and which came from others too: those are in somebody's list, and prove
// nothing. When the younger half is full the older is forgotten.
type heard struct {
	now, last map[uint64]heardFrom
	fresh     bool // there is something to write down
}

type heardFrom struct {
	first  netip.Prefix
	others bool
}

const maxHeard = 50_000

func hashed(pass string) uint64 {
	h := fnv.New64a()
	_, _ = io.WriteString(h, pass)
	return h.Sum64()
}

func (h *heard) note(pass string, from netip.Prefix) {
	k := hashed(pass)
	was, ok := h.now[k]
	x := was
	if !ok {
		if x, ok = h.last[k]; !ok {
			x.first = from
		}
		if len(h.now) >= maxHeard {
			h.last, h.now = h.now, map[uint64]heardFrom{}
		}
	}
	if x.others = x.others || x.first != from; !ok || x != was {
		h.now[k], h.fresh = x, true
	}
}

// only reports whether nobody but by has come with a password, as far as that is remembered.
func (h *heard) only(pass string, by netip.Prefix) bool {
	k := hashed(pass)
	x, ok := h.now[k]
	if !ok {
		x, ok = h.last[k]
	}
	return !ok || !x.others && x.first == by
}

const heardSize = 8 + 1 + 1 + 16 // of an entry on disk: the hash, whether there were others, and the first

// pack writes down all that was heard.
func (h *heard) pack() []byte {
	b := make([]byte, 0, heardSize*(len(h.now)+len(h.last)))
	for i, m := range []map[uint64]heardFrom{h.last, h.now} {
		for k, x := range m {
			if _, newer := h.now[k]; i == 0 && newer {
				continue
			}
			a := x.first.Addr().As16()
			b = binary.BigEndian.AppendUint64(b, k)
			b = append(b, pick(x.others, 1, 0), byte(x.first.Bits()))
			if x.first.Addr().Is4() {
				b[len(b)-1] |= 0x80
			}
			b = append(b, a[:]...)
		}
	}
	return b
}

func pick(c bool, a, b byte) byte {
	if c {
		return a
	}
	return b
}

// unpack is the other way round.
func (h *heard) unpack(b []byte) {
	for ; len(b) >= heardSize && len(h.last) < 2*maxHeard; b = b[heardSize:] {
		a := netip.AddrFrom16([16]byte(b[10:26]))
		if b[9]&0x80 != 0 {
			a = a.Unmap()
		}
		if first := netip.PrefixFrom(a, int(b[9]&0x7f)); first.IsValid() {
			h.last[binary.BigEndian.Uint64(b)] = heardFrom{first, b[8] != 0}
		}
	}
}

// Keeper is what the Policy is kept in from one run to the next: svc.Shelf.
type Keeper interface {
	Load(key string) []byte
	Save(key string, b []byte)
}

// Under these keys is kept what belongs to no single source.
const (
	everybody = "*"
	passwords = "*heard"
)

type ledger struct {
	Secrets []secret      `json:"secrets"`
	Links   []source.Link `json:"links"`
}

// kept is a visitor as it is written down.
type kept struct {
	Used    time.Time          `json:"used"`
	Refused int                `json:"refused,omitempty"`
	Users   map[string]*record `json:"users"`
	Signed  []string           `json:"signed,omitempty"`
}

// Keep loads what an earlier run saved, and has the rest looked up in k as each source returns. Call it before the
// first login.
func (p *Policy) Keep(k Keeper) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.keeper = k
	p.heard.unpack(k.Load(passwords))
	var c ledger
	if json.Unmarshal(k.Load(everybody), &c) != nil {
		return
	}
	p.secrets = slices.DeleteFunc(c.Secrets[:min(len(c.Secrets), maxShared)], func(s secret) bool { return !p.fresh(s) || !s.By.IsValid() })
	source.Relink(c.Links)
}

// Save writes down who has got in with what.
func (p *Policy) Save() {
	if p == nil {
		return
	}
	p.mu.Lock()
	k, all := p.keeper, map[string][]byte{}
	if k == nil {
		p.mu.Unlock()
		return
	}
	for e := p.recent.Front(); e != nil; e = e.Next() {
		if v := e.Value.(*visitor); len(v.users) > 0 {
			all[v.from.String()], _ = json.Marshal(kept{v.used, v.refused, v.users, v.signed})
		}
	}
	all[everybody], _ = json.Marshal(ledger{p.secrets, source.Links()})
	if p.heard.fresh {
		all[passwords], p.heard.fresh = p.heard.pack(), false
	}
	p.mu.Unlock()
	for n, b := range all {
		k.Save(n, b)
	}
}

// recall is what an earlier run, or this one before it was short of room, wrote down of a source.
func (p *Policy) recall(from netip.Prefix) *visitor {
	v := p.read(from)
	p.records += len(v.users)
	return v
}

func (p *Policy) read(from netip.Prefix) *visitor {
	v := &visitor{from: from, users: map[string]*record{}}
	if p.keeper == nil {
		return v
	}
	var k kept
	if json.Unmarshal(p.keeper.Load(from.String()), &k) != nil {
		return v
	}
	v.used, v.refused = k.Used, k.Refused
	for u, r := range k.Users {
		if r != nil && len(v.users) < maxUsers {
			if v.users[u] = r; r.Strange {
				v.strange++
			}
		}
	}
	v.signed = k.Signed[:min(len(k.Signed), maxKeys)]
	return v
}

// fade forgets of v what is too old by now.
func (p *Policy) fade(v *visitor) {
	age := p.o.Now().Sub(v.used)
	if age < remember {
		return
	}
	for u, r := range v.users {
		if age >= lasting || !r.Set && !r.Planted {
			delete(v.users, u)
			p.records--
			if r.Strange {
				v.strange--
			}
		}
	}
	v.refused = 0
}

// evict makes room.
func (p *Policy) evict(e *list.Element) {
	v := e.Value.(*visitor)
	if p.keeper != nil {
		for _, r := range v.users {
			if r.Set || r.Planted {
				b, _ := json.Marshal(kept{v.used, v.refused, v.users, v.signed})
				p.keeper.Save(v.from.String(), b)
				break
			}
		}
	}
	p.recent.Remove(e)
	delete(p.sources, v.from)
	p.records -= len(v.users)
}
