package ldap

import (
	"bytes"
	"crypto/sha1" //nolint:gosec // {SSHA} is made of it
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
	"sync"

	"github.com/the-it-dept/honeypot/internal/services/net/wire"
)

// store is the directory as one source sees it: the one it came to, and what it changed.
type store struct {
	mu      sync.Mutex
	entries []entry // replaced and never changed
	q       *wire.Quota
	users   *wire.Accounts
}

// kept is a store as it is saved: for each entry its name, then its attributes.
type kept struct {
	Entries [][][]wire.Raw
	Users   json.RawMessage
}

func (e entry) size() int {
	n := 64 + len(e.dn)
	for _, a := range e.attrs {
		for _, v := range a {
			n += len(v) + 16
		}
	}
	return n
}

// Save implements wire.Kept.
func (s *store) Save() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := kept{Users: s.users.Save()}
	for _, e := range s.entries {
		l := [][]wire.Raw{{wire.Raw(e.dn)}}
		for _, a := range e.attrs {
			v := make([]wire.Raw, len(a))
			for i := range a {
				v[i] = wire.Raw(a[i])
			}
			l = append(l, v)
		}
		k.Entries = append(k.Entries, l)
	}
	b, err := json.Marshal(k)
	if err != nil {
		return nil
	}
	return b
}

// Load implements wire.Kept.
func (s *store) Load(b []byte) {
	var k kept
	if json.Unmarshal(b, &k) != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.entries = nil
	for _, l := range k.Entries {
		if len(l) == 0 || len(l[0]) != 1 {
			continue
		}
		e := entry{dn: string(l[0][0])}
		for _, a := range l[1:] {
			if len(a) == 0 {
				continue
			}
			v := make([]string, len(a))
			for i := range a {
				v[i] = string(a[i])
			}
			e.attrs = append(e.attrs, v)
		}
		if !s.q.Add(e.size()) {
			break
		}
		s.entries = append(s.entries, e)
	}
	s.users.Load(k.Users)
}

func (s *store) index(dn string) int {
	dn = normal(dn)
	return slices.IndexFunc(s.entries, func(e entry) bool { return normal(e.dn) == dn })
}

// The results of a change.
const (
	noSuchAttribute = 16
	valueExists     = 20
	noSuchObject    = 32
	unwilling       = 53
	badClass        = 65
	notLeaf         = 66
	alreadyExists   = 68
	otherError      = 80
)

// put replaces the entry at i, or adds one if i is negative.
func (s *store) put(i int, e entry) (code int, msg string) {
	n := e.size()
	if i >= 0 {
		n -= s.entries[i].size()
	}
	if len(s.entries) >= maxEntries && i < 0 || !s.q.Add(n) {
		return otherError, "internal error"
	}
	if i < 0 {
		s.entries = append(s.entries, e)
		return 0, ""
	}
	s.entries[i] = e
	return 0, ""
}

// parent is the name one level up.
func parent(dn string) string { _, p, _ := strings.Cut(dn, ","); return strings.TrimSpace(p) }

// matched is the part of a name that is there.
func (s *store) matched(dn string) string {
	for dn = parent(dn); dn != ""; dn = parent(dn) {
		if i := s.index(dn); i >= 0 {
			return s.entries[i].dn
		}
	}
	return ""
}

func attribute(e wire.Element) ([]string, bool) {
	f, err := wire.Seq(e.Val, 2)
	if err != nil || len(f) != 2 || len(f[0].Val) == 0 {
		return nil, false
	}
	vals, err := wire.Seq(f[1].Val, maxValues)
	if err != nil {
		return nil, false
	}
	a := []string{string(f[0].Val)}
	for _, v := range vals {
		a = append(a, string(v.Val))
	}
	return a, true
}

func (s *store) add(base, dn string, list []byte) (code int, matched, msg string) {
	l, err := wire.Seq(list, maxValues)
	if err != nil {
		return 2, "", "decoding error"
	}
	e := entry{dn: dn}
	for _, x := range l {
		a, ok := attribute(x)
		if !ok {
			return 2, "", "decoding error"
		}
		e.attrs = append(e.attrs, a)
	}
	switch n := normal(dn); {
	case n != normal(base) && !strings.HasSuffix(n, ","+normal(base)):
		return unwilling, "", "no global superior knowledge"
	case s.index(dn) >= 0:
		return alreadyExists, "", ""
	case n != normal(base) && s.index(parent(dn)) < 0:
		return noSuchObject, s.matched(dn), ""
	case e.get("objectClass") == nil:
		return badClass, "", "no objectClass attribute"
	}
	code, msg = s.put(-1, e)
	return code, "", msg
}

func (s *store) modify(dn string, list []byte) (code int, matched, msg string) {
	l, err := wire.Seq(list, maxValues)
	if err != nil {
		return 2, "", "decoding error"
	}
	i := s.index(dn)
	if i < 0 {
		return noSuchObject, s.matched(dn), ""
	}
	e := entry{dn: s.entries[i].dn}
	for _, a := range s.entries[i].attrs {
		e.attrs = append(e.attrs, slices.Clone(a))
	}
	for _, x := range l {
		f, err := wire.Seq(x.Val, 2)
		if err != nil || len(f) != 2 {
			return 2, "", "decoding error"
		}
		a, ok := attribute(f[1])
		if !ok {
			return 2, "", "decoding error"
		}
		at := slices.IndexFunc(e.attrs, func(o []string) bool { return strings.EqualFold(o[0], a[0]) })
		switch f[0].Int() {
		case 0:
			if at < 0 {
				e.attrs = append(e.attrs, a)
				continue
			}
			for _, v := range a[1:] {
				if slices.Contains(e.attrs[at][1:], v) {
					return valueExists, "", "modify/add: " + a[0] + ": value #0 already exists"
				}
				e.attrs[at] = append(e.attrs[at], v)
			}
		case 1:
			if at < 0 {
				return noSuchAttribute, "", "modify/delete: " + a[0] + ": no such attribute"
			}
			for _, v := range a[1:] {
				j := slices.Index(e.attrs[at][1:], v)
				if j < 0 {
					return noSuchAttribute, "", "modify/delete: " + a[0] + ": no such value"
				}
				e.attrs[at] = slices.Delete(e.attrs[at], j+1, j+2)
			}
			if len(a) == 1 || len(e.attrs[at]) == 1 {
				e.attrs = slices.Delete(e.attrs, at, at+1)
			}
		case 2:
			switch {
			case at >= 0 && len(a) > 1:
				e.attrs[at] = a
			case at >= 0:
				e.attrs = slices.Delete(e.attrs, at, at+1)
			case len(a) > 1:
				e.attrs = append(e.attrs, a)
			}
		default:
			return 2, "", "unrecognized modify operation"
		}
	}
	code, msg = s.put(i, e)
	return code, "", msg
}

func (s *store) remove(dn string) (code int, matched, msg string) {
	i := s.index(dn)
	if i < 0 {
		return noSuchObject, s.matched(dn), ""
	}
	if slices.ContainsFunc(s.entries, func(e entry) bool { return strings.HasSuffix(normal(e.dn), ","+normal(dn)) }) {
		return notLeaf, "", "subordinate objects must be deleted first"
	}
	s.q.Add(-s.entries[i].size())
	s.entries = slices.Delete(slices.Clone(s.entries), i, i+1)
	s.users.Drop(normal(dn))
	return 0, "", ""
}

// rename gives an entry another name, and those under it with it.
func (s *store) rename(dn, rdn string, dropOld bool, up string) (code int, matched, msg string) {
	i := s.index(dn)
	if i < 0 {
		return noSuchObject, s.matched(dn), ""
	}
	if up == "" {
		up = parent(s.entries[i].dn)
	}
	k, v, ok := strings.Cut(rdn, "=")
	to := rdn + "," + up
	switch {
	case !ok:
		return 34, "", "invalid new RDN"
	case s.index(up) < 0:
		return noSuchObject, s.matched(to), "new superior not found"
	case s.index(to) >= 0:
		return alreadyExists, "", ""
	case strings.HasSuffix(","+normal(up), ","+normal(dn)):
		return unwilling, "", "cannot place an entry below itself"
	}
	was := s.entries[i].dn
	e := entry{dn: to}
	ok2, ov, _ := strings.Cut(was[:max(0, strings.IndexByte(was+",", ','))], "=")
	have := false
	for _, a := range s.entries[i].attrs {
		a = slices.Clone(a)
		if dropOld && strings.EqualFold(a[0], ok2) {
			a = slices.DeleteFunc(a, func(x string) bool { return strings.EqualFold(x, ov) })
			if len(a) == 0 || !strings.EqualFold(a[0], ok2) {
				a = slices.Insert(a, 0, ok2)
			}
		}
		if strings.EqualFold(a[0], k) {
			if have = true; !slices.Contains(a[1:], v) {
				a = append(a, v)
			}
		}
		if len(a) > 1 {
			e.attrs = append(e.attrs, a)
		}
	}
	if !have {
		e.attrs = append(e.attrs, []string{k, v})
	}
	if code, msg = s.put(i, e); code != 0 {
		return code, "", msg
	}
	for j, c := range s.entries {
		if n := len(c.dn) - len(was); n > 1 && strings.EqualFold(c.dn[n:], was) && c.dn[n-1] == ',' {
			c.dn = c.dn[:n] + to
			s.put(j, c)
		}
	}
	return 0, "", ""
}

// ssha is a password as slapd stores it.
func ssha(password, salt string) string {
	h := sha1.Sum([]byte(password + salt)) //nolint:gosec // {SSHA} is made of it
	return "{SSHA}" + base64.StdEncoding.EncodeToString(append(h[:], salt...))
}

// is reports whether a password explains a stored value. sure is false for a hash of a kind that is not read here.
func is(password, stored string) (ok, sure bool) {
	scheme, v, found := strings.Cut(strings.TrimPrefix(stored, "{"), "}")
	if !strings.HasPrefix(stored, "{") || !found {
		return password == stored, true
	}
	b, err := base64.StdEncoding.DecodeString(v)
	if s := strings.ToUpper(scheme); err != nil || len(b) < sha1.Size || s != "SSHA" && s != "SHA" {
		return false, false
	}
	h := sha1.Sum(append([]byte(password), b[sha1.Size:]...)) //nolint:gosec // {SSHA} is made of it
	return bytes.Equal(h[:], b[:sha1.Size]), true
}
