package access

import (
	"container/list"
	"encoding/binary"
	"encoding/json"
	"hash/fnv"
	"io"
	"net/netip"
	"slices"
	"time"

	"github.com/the-it-dept/honeypot/internal/source"
)

// A password that somebody set, or a key that they planted, is known to nobody else. Whoever comes with it from
// another address is the same party, or was told by them, and has to find the machine as they left it.
//
// That takes a visitor to the machine of another, so nobody may bring it about by what they alone do: only the password
// that is right at the moment counts, and a key only if both have signed with it. Whoever sets a password that is in
// the lists of bots would have them all come to a machine made to fail, so it counts only while nobody else has ever
// come with it, and brings the sources of one network and no more.

const (
	lasting   = 60 * 24 * time.Hour // how long a change made on purpose holds, which is as long as the files do
	maxShared = 20_000              // secrets
	maxEach   = 16                  // of one source
	maxSame   = 8                   // sources with the same one: a campaign sets one password everywhere
	maxTried  = 64                  // of them against a proof
)

// secret is a password or a key with the source on whose machine it is right.
type secret struct {
	User   string       `json:"user"`
	Pass   string       `json:"pass,omitempty"`
	Key    string       `json:"key,omitempty"`
	Proven bool         `json:"proven,omitempty"` // that source has the private half of the key
	By     netip.Prefix `json:"by"`
	At     time.Time    `json:"at"`
	To     netip.Prefix `json:"to,omitzero"` // the network that a password brought here
}

// share notes a secret that src made. What anybody could guess proves nothing.
func (p *Policy) share(src netip.Addr, user, pass, key string) {
	s := secret{User: user, Pass: pass, Key: key, By: source.Home(src), At: p.o.Now()}
	if key == "" {
		p.unshare(s.By, user)
		if guessable(user, pass) || slices.Contains(p.own[user], pass) || !p.heard.only(pass, source.Of(src)) {
			return
		}
	} else {
		v, _ := p.find(src, user)
		s.Proven = slices.Contains(v.signed, key)
		p.secrets = slices.DeleteFunc(p.secrets, func(x secret) bool { return x.By == s.By && x.User == user && x.Key == key })
	}
	own, same, first, spare := 0, 0, -1, -1
	for i, x := range p.secrets {
		if x.By == s.By {
			if own++; first < 0 {
				first = i
			}
		}
		if x.User == user && x.Pass == pass && x.Key == key {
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

// owner finds the machine of another on which one of these is right for user, now and not only once, and is a proof that
// src and they are one party.
func (p *Policy) owner(src netip.Addr, user, pass, key string) (netip.Prefix, bool) {
	for _, x := range p.secrets {
		if x.User != user || x.Pass != pass || x.Key != key || key != "" && !x.Proven || !p.fresh(x) {
			continue
		}
		if key == "" && (x.To.IsValid() && x.To != near(src) || !p.heard.only(pass, x.By)) {
			continue
		}
		to := source.Home(x.By.Addr())
		if to == source.Home(src) {
			return to, false
		}
		var r *record
		if e := p.sources[to]; e != nil {
			r = e.Value.(*visitor).users[user]
		} else {
			r = p.read(to).users[user]
		}
		if r != nil && (key != "" && slices.Contains(r.Keys, key) || key == "" && r.Pass != nil && *r.Pass == pass) {
			return to, true
		}
	}
	return netip.Prefix{}, false
}

// near is the network of a from which one party comes with several addresses.
func near(a netip.Addr) netip.Prefix {
	if a = a.Unmap(); a.Is4() {
		p, _ := a.Prefix(24)
		return p
	}
	return source.Wide(a)
}

// join takes src to the machine on which one of these is right for user, if there is one and it is another's.
func (p *Policy) join(src netip.Addr, user, pass, key string) bool {
	to, ok := p.owner(src, user, pass, key)
	if !ok || !source.Join(src, to, p.o.Now()) {
		return false
	}
	for i, x := range p.secrets {
		if key == "" && x.User == user && x.Pass == pass && source.Home(x.By.Addr()) == to {
			p.secrets[i].To = near(src)
		}
	}
	if p.o.Joined != nil {
		how := "password"
		if key != "" {
			how = "key"
		}
		p.o.Joined(src, to, user, how)
	}
	return true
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
		if x := p.secrets[i]; x.User == user && x.Key == "" && p.fresh(x) && !seen[source.Wide(x.By.Addr())] {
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
