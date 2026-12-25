// Package access decides who gets in. The owner wants every password and every key to work, but a machine that takes
// two different passwords for one user is plainly a honeypot. So the first credential a source offers for a user name is
// right, and stays the only right one for that source. All services share one Policy, so that a password found on SSH
// also opens the database, and one refused there is refused everywhere.
package access

import (
	"container/list"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/source"
)

const (
	remember    = 24 * time.Hour // since the credential was last used
	maxStrange  = 3              // user names a source may have that the machine does not know
	maxUsers    = 64             // user names remembered for one source
	maxKeys     = 16             // for one user
	maxSources  = 20_000
	maxRecords  = 60_000 // user names in total
	maxPassword = 128    // bytes of a password that are kept and compared
)

// Options are the operator's choices.
type Options struct {
	Any         bool // accept everything, always, instead of only the first credential of each kind
	RejectFirst int  // how many credentials to refuse from a source before any is accepted
	// Joined is told that from showed a credential of user, a password or a key, which only to can have made, and that
	// it sees the machine of to from now on. It must not call the Policy.
	Joined func(from netip.Addr, to netip.Prefix, user, how string)
	// Seen is told that from signed with a key that to let in for user, without a sign that to has more than its public
	// half, which anybody may have. Each keeps its own machine. It must not call the Policy either.
	Seen func(from netip.Addr, to netip.Prefix, user, key string)
	Now  func() time.Time
}

// Policy is the memory of who got in with what. It is safe for concurrent use. A nil Policy accepts everything, for
// tests that have no use for one.
type Policy struct {
	o       Options
	mu      sync.Mutex
	sources map[netip.Prefix]*list.Element // of *visitor
	recent  *list.List                     // the last used at the front
	records int
	own     map[string][]string // credentials that are right for everybody
	lures   []string            // what lies about as bait, and somebody may try
	secrets []secret            // credentials that somebody made, the oldest first
	public  map[string]bool     // keys whose private half lies about as bait
	heard   heard
	guests  map[netip.Prefix]guest
	keeper  Keeper
}

// visitor is what one source has shown.
type visitor struct {
	from    netip.Prefix
	refused int
	strange int
	used    time.Time
	users   map[string]*record
	signed  []string // keys whose private half it has
}

// record is what is right for one user name, as one source sees it.
type record struct {
	Strange bool     `json:"strange,omitempty"`
	Pass    *string  `json:"pass,omitempty"`   // nil until a password has been accepted or set
	Hidden  bool     `json:"hidden,omitempty"` // a challenge was accepted whose password nobody could guess
	Set     bool     `json:"set,omitempty"`    // changed on purpose, which also ends what Own says
	Keys    []string `json:"keys,omitempty"`
	Planted bool     `json:"planted,omitempty"` // one of the keys was put there on purpose
}

// New makes a Policy.
func New(o Options) *Policy {
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Policy{o: o, sources: map[netip.Prefix]*list.Element{}, recent: list.New(), own: map[string][]string{}, public: map[string]bool{}, guests: map[netip.Prefix]guest{},
		heard: heard{now: map[uint64]heardFrom{}, last: map[uint64]heardFrom{}}}
}

// Own adds a password that is right for everybody, such as one that lies about as bait. It works beside the one a
// source was accepted with, until that source changes the password. Services call it when they are made.
func (p *Policy) Own(user, pass string) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if pass = cut(pass); !slices.Contains(p.own[user], pass) {
		p.own[user] = append(p.own[user], pass)
	}
}

// Lures are passwords that lie about on the machine, by which nobody is let in who would not be otherwise. When only
// something made from a password is sent they are tried with the rest, so that it is known when one comes. Call it before
// anything listens.
func (p *Policy) Lures(l []string) { p.lures = l }

// Lured returns the one of the lures that match accepts.
func (p *Policy) Lured(match func(pass string) bool) (string, bool) {
	if p != nil {
		for _, s := range p.lures {
			if match(s) {
				return s, true
			}
		}
	}
	return "", false
}

// Password reports whether pass lets user in from src. known says whether the machine has a user of that name: a source
// gets only a few names that it does not have.
func (p *Policy) Password(src netip.Addr, user, pass string, known bool) bool {
	if p == nil {
		return true
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	v, r := p.find(src, user)
	pass = cut(pass)
	ok, sure := p.settled(r, user, pass)
	if !ok && p.join(src, user, pass, "") {
		v, r = p.find(src, user)
		ok, sure = p.settled(r, user, pass)
	} else {
		p.heard.note(pass, source.Of(src))
	}
	if p.welcome(src, ok || !sure) {
		v, r = p.find(src, user)
		ok, sure = p.settled(r, user, pass)
	}
	if sure {
		return ok
	}
	if r = p.admit(v, r, user, known); r == nil {
		return false
	}
	r.Pass = &pass
	return true
}

// settled compares pass with what is already right for a user. sure is false when nothing is, so the first may win.
func (p *Policy) settled(r *record, user, pass string) (ok, sure bool) {
	if p.o.Any {
		return false, false
	}
	if r != nil && r.Pass != nil && *r.Pass == pass || (r == nil || !r.Set) && slices.Contains(p.own[user], pass) {
		return true, true
	}
	if r != nil && r.Hidden && !slices.Contains(Candidates(user), pass) {
		r.Pass, r.Hidden = &pass, false // this must be the one that could not be guessed
		return true, true
	}
	return false, r != nil && (r.Pass != nil || r.Set || r.Hidden)
}

// Prove answers a protocol in which the client never shows its password, only something made from it. match says
// whether a candidate explains what the client sent. The right password is tried first, then up to guesses common ones,
// because the first password somebody tries is nearly always one of those; give a small number if match is slow.
//
// ok says whether the user gets in. found says that pass is the password, for the log; without it the client got in
// with one that could not be guessed, and will again.
func (p *Policy) Prove(src netip.Addr, user string, known bool, guesses int, match func(pass string) bool) (pass string, found, ok bool) {
	if pass, found, ok = p.Guess(src, user, known, guesses, match); found {
		return pass, true, ok
	}
	if p == nil {
		return "", false, true
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	v, r := p.find(src, user)
	switch {
	case p.o.Any || r == nil || r.Pass == nil && !r.Set && !r.Hidden:
		if r = p.admit(v, r, user, known); r != nil {
			r.Hidden = true
		}
		return "", false, r != nil
	default: // a second password that cannot be guessed is most likely the first one again
		return "", false, r.Hidden
	}
}

// Guess is Prove for a protocol that cannot go on without the password, because its session key is made from it. It looks
// for the password in the same way, but when it finds none it remembers nothing, so that a later one still can be the
// first. ok then says whether that could be: nothing is right yet for the user, as src sees it.
func (p *Policy) Guess(src netip.Addr, user string, known bool, guesses int, match func(pass string) bool) (pass string, found, ok bool) {
	var try []string
	if p != nil {
		p.mu.Lock()
		if _, r := p.find(src, user); r != nil && r.Pass != nil {
			try = append(try, *r.Pass)
		}
		try = slices.Concat(try, p.own[user], p.shared(user), p.lures)
		p.mu.Unlock()
	}
	try = append(try, "")
	common := Candidates(user)
	try = append(try, common[:min(max(guesses, 0), len(common))]...)
	for _, c := range try { // without the lock, since match may take a while
		if match(c) {
			return c, true, p.Password(src, user, c, known)
		}
	}
	if p == nil {
		return "", false, true
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	_, r := p.find(src, user)
	return "", false, p.o.Any || r == nil || r.Pass == nil && !r.Set
}

// Current is the password that is right for user as src sees the machine, if one was accepted or set. A dump of the
// accounts shows its hash.
func (p *Policy) Current(src netip.Addr, user string) (pass string, ok bool) {
	if p == nil {
		return "", false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, r := p.find(src, user); r != nil && r.Pass != nil {
		return *r.Pass, true
	}
	return "", false
}

// Key reports whether the key with this fingerprint would let user in from src. Whoever shows only the public half has
// proved nothing: call Signed once they have signed.
func (p *Policy) Key(src netip.Addr, user, fingerprint string, known bool) bool {
	if p == nil {
		return true
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	v, r := p.find(src, user)
	if r != nil && slices.Contains(r.Keys, fingerprint) {
		return true
	}
	if _, ok := p.owner(src, user, "", fingerprint); ok {
		return true
	}
	if !p.o.Any && r != nil && len(r.Keys) > 0 {
		return false
	}
	if r = p.admit(v, r, user, known); r == nil {
		return false
	}
	if len(r.Keys) == 0 {
		r.Keys = []string{fingerprint}
	}
	return true
}

// Signed follows a login with a key: src has its private half. If it was let in for user on another's machine, and that
// one has the private half too, the two are one party.
func (p *Policy) Signed(src netip.Addr, user, fingerprint string) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.public[fingerprint] {
		return
	}
	p.prove(src, fingerprint)
	if _, r := p.find(src, user); r != nil && r.Planted && slices.Contains(r.Keys, fingerprint) { // on its own machine too
		return
	}
	if p.join(src, user, "", fingerprint) || p.o.Seen == nil {
		return
	}
	for i := len(p.secrets) - 1; i >= 0; i-- {
		if x := p.secrets[i]; x.Key == fingerprint && x.User == user && !x.Proven && x.By != source.Home(src) && p.fresh(x) {
			p.o.Seen(src, x.By, user, fingerprint)
			return
		}
	}
}

// Made says that a key was generated on the machine src sees, so that nobody else has the private half.
func (p *Policy) Made(src netip.Addr, fingerprint string) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.prove(src, fingerprint)
}

// prove notes that src has the private half of a key.
func (p *Policy) prove(src netip.Addr, fingerprint string) {
	v, _ := p.find(src, "")
	if !slices.Contains(v.signed, fingerprint) {
		v.signed = append(v.signed[max(0, len(v.signed)-maxKeys+1):], fingerprint)
	}
	for i := range p.secrets {
		if x := &p.secrets[i]; x.Key == fingerprint && x.By == v.from {
			x.Proven = true
		}
	}
}

// Public says that everybody can have the private half of a key, because it lies about as bait.
func (p *Policy) Public(fingerprint string) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.public[fingerprint] = true
}

// Set makes pass the only right password for user, as src sees the machine: passwd, chpasswd, CREATE USER.
func (p *Policy) Set(src netip.Addr, user, pass string) {
	p.change(src, user, func(r *record) {
		pass = cut(pass)
		r.Pass, r.Set, r.Hidden = &pass, true, false
		p.share(src, user, pass, "")
	})
}

// Lock lets no password in for user: passwd -l, userdel.
func (p *Policy) Lock(src netip.Addr, user string) {
	p.change(src, user, func(r *record) {
		r.Pass, r.Set, r.Hidden = nil, true, false
		p.unshare(source.Home(src), user)
	})
}

// Forget makes the next password right, for a change whose outcome is not known, such as a hash put in /etc/shadow.
func (p *Policy) Forget(src netip.Addr, user string) {
	p.change(src, user, func(r *record) {
		r.Pass, r.Set, r.Hidden = nil, false, false
		p.unshare(source.Home(src), user)
	})
}

// AddKey also accepts the key with this fingerprint for user: a line added to authorized_keys. A key that was accepted
// before goes on working, but no other becomes the first.
func (p *Policy) AddKey(src netip.Addr, user, fingerprint string) {
	p.change(src, user, func(r *record) {
		if !slices.Contains(r.Keys, fingerprint) {
			r.Keys = append(r.Keys[max(0, len(r.Keys)-maxKeys+1):], fingerprint)
		}
		r.Planted = true
		p.share(src, user, "", fingerprint)
	})
}

func (p *Policy) change(src netip.Addr, user string, f func(*record)) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	v, r := p.find(src, user)
	if r == nil {
		if r = p.add(v, user, false); r == nil {
			return
		}
	}
	f(r)
}

// find returns what is remembered of src, making room for it, and of the user as src sees it, if anything.
func (p *Policy) find(src netip.Addr, user string) (*visitor, *record) {
	k := source.Home(src)
	e := p.sources[k]
	if e == nil {
		for len(p.sources) >= maxSources {
			p.evict(p.recent.Back())
		}
		e = p.recent.PushFront(p.recall(k))
		p.sources[k] = e
	}
	v := e.Value.(*visitor)
	p.fade(v)
	v.used = p.o.Now()
	p.recent.MoveToFront(e)
	return v, v.users[user]
}

// admit lets a new credential in, unless the source has yet to be refused or has made up too many names. It returns nil
// when it does not.
func (p *Policy) admit(v *visitor, r *record, user string, known bool) *record {
	if v.refused < p.o.RejectFirst {
		v.refused++
		return nil
	}
	if r != nil {
		return r
	}
	if !p.o.Any && !known && v.strange >= maxStrange {
		return nil
	}
	if r = p.add(v, user, !known); r == nil && p.o.Any {
		return &record{} // accepted, and not remembered
	}
	return r
}

func (p *Policy) add(v *visitor, user string, strange bool) *record {
	if len(v.users) >= maxUsers || len(user) > 256 {
		return nil
	}
	for p.records >= maxRecords && p.recent.Len() > 1 { // never v, which is at the front
		p.evict(p.recent.Back())
	}
	r := &record{Strange: strange}
	if v.users[user] = r; strange {
		v.strange++
	}
	p.records++
	return r
}

func cut(s string) string {
	if len(s) > maxPassword {
		s = s[:maxPassword]
	}
	return s
}

// Windows is the name under which a Windows account is remembered, whichever way it was written: Administrator,
// CORP\administrator or administrator@corp.lan. known says whether every Windows machine has it.
func Windows(user string) (name string, known bool) {
	if i := strings.LastIndexByte(user, '\\'); i >= 0 {
		user = user[i+1:]
	} else if i := strings.IndexByte(user, '@'); i > 0 {
		user = user[:i]
	}
	name = strings.ToLower(user)
	return name, name == "administrator" || name == "guest" || name == "sa"
}
