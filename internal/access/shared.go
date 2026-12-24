package access

import (
	"container/list"
	"encoding/json"
	"net/netip"
	"slices"
	"time"

	"github.com/the-it-dept/honeypot/internal/source"
)

// A password that somebody set, or a key that they planted, is known to nobody else. Whoever comes with it from
// another address is the same party, or was told by them, and has to find the machine as they left it.

const (
	lasting   = 60 * 24 * time.Hour // how long a change made on purpose holds, which is as long as the files do
	maxShared = 20_000              // secrets
	maxTried  = 64                  // of them against a proof
)

// secret is a password or a key with the source on whose machine it is right.
type secret struct {
	User string       `json:"user"`
	Pass string       `json:"pass,omitempty"`
	Key  string       `json:"key,omitempty"`
	By   netip.Prefix `json:"by"`
	At   time.Time    `json:"at"`
}

// share notes a secret that src made. What anybody could guess proves nothing.
func (p *Policy) share(src netip.Addr, user, pass, key string) {
	if key == "" && (pass == "" || slices.Contains(p.own[user], pass) || slices.Contains(Candidates(user), pass)) {
		return
	}
	s := secret{user, pass, key, source.Home(src), p.o.Now()}
	for i, x := range p.secrets {
		if x.User != user || x.Pass != pass || x.Key != key {
			continue
		}
		if x.By != s.By && p.fresh(x) { // it was theirs first
			return
		}
		p.secrets = slices.Delete(p.secrets, i, i+1)
		break
	}
	if len(p.secrets) >= maxShared {
		p.secrets = slices.Delete(p.secrets, 0, maxShared/10)
	}
	p.secrets = append(p.secrets, s)
}

func (p *Policy) fresh(s secret) bool { return p.o.Now().Sub(s.At) < lasting }

// join takes src to the machine on which one of these is right for user, if there is one and it is another's.
func (p *Policy) join(src netip.Addr, user, pass, key string) bool {
	for _, x := range p.secrets {
		if x.User != user || x.Pass != pass || x.Key != key || !p.fresh(x) {
			continue
		}
		if !source.Join(src, x.By, p.o.Now()) {
			return false
		}
		if p.o.Joined != nil {
			how := "password"
			if key != "" {
				how = "key"
			}
			p.o.Joined(src, x.By, user, how)
		}
		return true
	}
	return false
}

// shared are the last passwords that somebody set for user, for a proof to be tried against.
func (p *Policy) shared(user string) (l []string) {
	for i := len(p.secrets) - 1; i >= 0 && len(l) < maxTried; i-- {
		if x := p.secrets[i]; x.User == user && x.Key == "" && p.fresh(x) {
			l = append(l, x.Pass)
		}
	}
	return l
}

// Keeper is what the Policy is kept in from one run to the next: svc.Shelf.
type Keeper interface {
	Load(key string) []byte
	Save(key string, b []byte)
}

// everybody is the key under which that is kept which belongs to no single source.
const everybody = "*"

type ledger struct {
	Secrets []secret      `json:"secrets"`
	Links   []source.Link `json:"links"`
}

// kept is a visitor as it is written down.
type kept struct {
	Used    time.Time          `json:"used"`
	Refused int                `json:"refused,omitempty"`
	Users   map[string]*record `json:"users"`
}

// Keep loads what an earlier run saved, and has the rest looked up in k as each source returns. Call it before the
// first login.
func (p *Policy) Keep(k Keeper) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.keeper = k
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
			all[v.from.String()], _ = json.Marshal(kept{v.used, v.refused, v.users})
		}
	}
	all[everybody], _ = json.Marshal(ledger{p.secrets, source.Links()})
	p.mu.Unlock()
	for n, b := range all {
		k.Save(n, b)
	}
}

// recall is what an earlier run, or this one before it was short of room, wrote down of a source.
func (p *Policy) recall(from netip.Prefix) *visitor {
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
	p.records += len(v.users)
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
				b, _ := json.Marshal(kept{v.used, v.refused, v.users})
				p.keeper.Save(v.from.String(), b)
				break
			}
		}
	}
	p.recent.Remove(e)
	delete(p.sources, v.from)
	p.records -= len(v.users)
}
