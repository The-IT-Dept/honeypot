package wire

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"github.com/the-it-dept/honeypot/internal/svc"
)

// Account is a user of one service, as the source sees it.
type Account struct {
	Name Raw
	Hash Raw      `json:",omitempty"` // of its password, as the service shows it
	Pass *Raw     `json:",omitempty"` // set by the source in this service; without it the policy of all services decides
	Open bool     `json:",omitempty"` // set, but only its hash is known: the next password offered is taken for it
	Gone bool     `json:",omitempty"` // dropped, or locked: nobody gets in with it
	Attr Map[Raw] `json:",omitempty"` // what else the service knows of it
	Made bool     `json:",omitempty"` // by the source
}

// Is reports whether an attribute is "t".
func (a Account) Is(attr string) bool { return a.Attr[Raw(attr)] == "t" }

const maxAccounts = 64

// Accounts are the users of one service as one source sees them: the ones it came with, and what the source changed. A
// nil Accounts is a service whose users cannot be changed.
type Accounts struct {
	mu   sync.Mutex
	list []Account
	q    *Quota
}

// NewAccounts starts with the users in list.
func NewAccounts(list []Account, q *Quota) *Accounts {
	return &Accounts{list: slices.Clone(list), q: q}
}

// List returns them all, with those that are gone.
func (a *Accounts) List() []Account {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.list)
}

// Replace puts back what List returned.
func (a *Accounts) Replace(list []Account) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.list = slices.Clone(list)
}

// Get returns one that is there.
func (a *Accounts) Get(name string) (Account, bool) {
	if a == nil {
		return Account{}, false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if i := a.find(name); i >= 0 && !a.list[i].Gone {
		return a.list[i], true
	}
	return Account{}, false
}

func (a *Accounts) find(name string) int {
	return slices.IndexFunc(a.list, func(x Account) bool { return string(x.Name) == name })
}

// Put adds an account or replaces it. It reports false when there are too many.
func (a *Accounts) Put(x Account) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	x.Name = Raw(strings.Clone(string(x.Name)))
	n := 128 + len(x.Name) + len(x.Hash)
	for k, v := range x.Attr {
		n += len(k) + len(v) + 32
	}
	if n > 64<<10 || !a.q.Add(n) {
		return false
	}
	if i := a.find(string(x.Name)); i >= 0 {
		a.list[i] = x
		return true
	}
	if len(a.list) >= maxAccounts {
		return false
	}
	a.list = append(a.list, x)
	return true
}

// Drop removes one, and reports whether it was there. Its name is remembered, or the shared policy would let it in again.
func (a *Accounts) Drop(name string) bool {
	x, ok := a.Get(name)
	if ok {
		a.Put(Account{Name: x.Name, Gone: true})
	}
	return ok
}

// Password decides on a login with a password in clear, and records it. known says whether every machine that runs the
// service has the user.
func (a *Accounts) Password(d svc.Deps, s *svc.Session, user, pass string, known bool, more ...any) bool {
	ok, sure := a.own(user, func(p string) bool { return p == pass }, func() { a.learn(user, pass) })
	if !sure {
		_, has := a.Get(user)
		ok = d.Access.Password(s.Src.Addr(), user, pass, known || has)
	}
	Login(s, user, pass, ok, more...)
	return ok
}

// Proof decides on a login in which the client only sent something made from its password, and records it. match says
// whether a candidate explains what was sent; it is tried at most guesses times. hash is in the form hashcat reads.
func (a *Accounts) Proof(d svc.Deps, s *svc.Session, user, hash string, known bool, guesses int, match func(pass string) bool, more ...any) bool {
	_, _, ok := a.prove(d, s, d.Access.Prove, user, hash, known, guesses, match, more...)
	return ok
}

// Mutual is Proof for a protocol in which the server has to know the password too. Without it nobody gets in.
func (a *Accounts) Mutual(d svc.Deps, s *svc.Session, user, hash string, known bool, guesses int, match func(pass string) bool, more ...any) (pass string, ok bool) {
	pass, found, ok := a.prove(d, s, func(src netip.Addr, user string, known bool, guesses int, match func(string) bool) (string, bool, bool) {
		pass, found, ok := d.Access.Guess(src, user, known, guesses, match)
		return pass, found, ok && found
	}, user, hash, known, guesses, match, more...)
	return pass, ok && found
}

func (a *Accounts) prove(d svc.Deps, s *svc.Session, policy func(netip.Addr, string, bool, int, func(string) bool) (string, bool, bool), user, hash string, known bool, guesses int, match func(string) bool, more ...any) (pass string, found, ok bool) {
	ok, sure := a.own(user, func(p string) bool {
		if match(p) {
			pass, found = p, true
		}
		return found
	}, nil)
	if !sure {
		_, has := a.Get(user)
		pass, found, ok = policy(s.Src.Addr(), user, known || has, guesses, match)
	} else if !found {
		pass, found = d.Access.Lured(match)
	}
	if !found { // it is worth knowing, even if it is wrong
		pass, found = Crack(user, limit(guesses, match))
	}
	if !found {
		more = append(more, "hash", hash, "note", "sent, not readable")
	}
	Login(s, user, pass, ok, more...)
	return pass, found, ok
}

// limit lets a function be asked so many times.
func limit(n int, f func(string) bool) func(string) bool {
	return func(p string) bool { n--; return n >= 0 && f(p) }
}

// own decides by a password that was set in this service. sure is false when there is none.
func (a *Accounts) own(user string, match func(string) bool, learn func()) (ok, sure bool) {
	if a == nil {
		return false, false
	}
	a.mu.Lock()
	i := a.find(user)
	if i < 0 {
		a.mu.Unlock()
		return false, false
	}
	x := a.list[i]
	a.mu.Unlock()
	switch {
	case x.Gone:
		return false, true
	case x.Pass != nil:
		return match(string(*x.Pass)), true
	case x.Open:
		if learn != nil {
			learn()
		}
		return true, true
	}
	return false, false
}

func (a *Accounts) learn(user, pass string) {
	if x, ok := a.Get(user); ok {
		p := Raw(strings.Clone(pass))
		x.Pass, x.Open = &p, false
		a.Put(x)
	}
}

// Save gives them as JSON.
func (a *Accounts) Save() json.RawMessage {
	b, err := json.Marshal(a.List()) //nolint:gosec // the passwords of a pretend machine
	if err != nil {
		return nil
	}
	return b
}

// Load reads what Save gave, which may be damaged.
func (a *Accounts) Load(b []byte) {
	var l []Account
	if json.Unmarshal(b, &l) != nil || len(l) == 0 || len(l) > maxAccounts {
		return
	}
	a.Replace(nil)
	for _, x := range l {
		a.Put(x)
	}
}

// Shared is for a service whose users cannot be changed: the policy of all services decides alone.
var Shared *Accounts
