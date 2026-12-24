// Package ldap is a pretend OpenLDAP server. Simple binds carry the password in clear, and any is accepted; a search finds
// a small directory of the machine's people.
package ldap

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
)

func init() { svc.Register("ldap", New) }

const maxMsg = 256 << 10 // slapd's own limit before a bind

type entry struct {
	dn    string
	attrs [][]string // name, then values
}

type service struct {
	d       svc.Deps
	base    string
	root    entry
	entries []entry
}

// New makes the service. The option "tls" set to "implicit" starts TLS at once, as port 636 always does.
func New(d svc.Deps) (any, error) {
	if _, err := wire.Choice(d, "ldap", "tls", "auto", "implicit"); err != nil {
		return nil, err
	}
	s := &service{d: d, base: "dc=" + strings.ReplaceAll(d.Machine.Domain, ".", ",dc=")}
	s.fill(d.Machine)
	return s, wire.Options(d, "ldap", "tls")
}

func (s *service) fill(m *identity.Machine) {
	b, people := world.Bait(m), world.Staff(m)
	dc, _, _ := strings.Cut(m.Domain, ".")
	s.root = entry{"", [][]string{{"objectClass", "top", "OpenLDAProotDSE"}, {"structuralObjectClass", "OpenLDAProotDSE"}, {"configContext", "cn=config"}, {"namingContexts", s.base},
		{"supportedControl", "2.16.840.1.113730.3.4.18", "2.16.840.1.113730.3.4.2", "1.2.840.113556.1.4.319", "1.2.826.0.1.3344810.2.3", "1.3.6.1.1.12"},
		{"supportedExtension", "1.3.6.1.4.1.1466.20037", "1.3.6.1.4.1.4203.1.11.1", "1.3.6.1.4.1.4203.1.11.3", "1.3.6.1.1.8"},
		{"supportedFeatures", "1.3.6.1.1.14", "1.3.6.1.4.1.4203.1.5.1", "1.3.6.1.4.1.4203.1.5.3"}, {"supportedLDAPVersion", "3"}, {"supportedSASLMechanisms", "SCRAM-SHA-256", "DIGEST-MD5", "PLAIN", "LOGIN"},
		{"entryDN", ""}, {"subschemaSubentry", "cn=Subschema"}}}
	add := func(dn string, attrs ...[]string) { s.entries = append(s.entries, entry{dn, attrs}) }
	add(s.base, []string{"objectClass", "top", "dcObject", "organization"}, []string{"o", "GPU platform"}, []string{"dc", dc})
	ssha := func(p string) string {
		return "{SSHA}" + base64.StdEncoding.EncodeToString([]byte(world.Token(m.Seed, "ldap/"+p, "abcdefghijklmnopqrstuvwxyz0123456789", 24)))
	}
	add("cn=admin,"+s.base, []string{"objectClass", "simpleSecurityObject", "organizationalRole"}, []string{"cn", "admin"}, []string{"description", "LDAP administrator"}, []string{"userPassword", ssha("admin")})
	add("ou=people,"+s.base, []string{"objectClass", "organizationalUnit"}, []string{"ou", "people"})
	add("ou=groups,"+s.base, []string{"objectClass", "organizationalUnit"}, []string{"ou", "groups"})
	add("ou=services,"+s.base, []string{"objectClass", "organizationalUnit"}, []string{"ou", "services"})
	for i, u := range people[:2] {
		id := fmt.Sprint(1000 + i)
		add("uid="+u+",ou=people,"+s.base, []string{"objectClass", "inetOrgPerson", "posixAccount", "shadowAccount"}, []string{"uid", u}, []string{"cn", u}, []string{"sn", u}, []string{"mail", u + "@" + m.Domain},
			[]string{"uidNumber", id}, []string{"gidNumber", id}, []string{"homeDirectory", "/home/" + u}, []string{"loginShell", "/bin/bash"}, []string{"userPassword", ssha(u)})
	}
	add("cn="+people[2]+",ou=services,"+s.base, []string{"objectClass", "simpleSecurityObject", "organizationalRole"}, []string{"cn", people[2]}, []string{"description", "scheduler bind account, pw " + b.DBPassword}, []string{"userPassword", ssha(people[2])})
	add("cn=gpu-admins,ou=groups,"+s.base, []string{"objectClass", "posixGroup"}, []string{"cn", "gpu-admins"}, []string{"gidNumber", "2000"}, []string{"memberUid", people[0], people[1]})
}

type conn struct {
	*service
	c     *svc.Conn
	r     *wire.Reader
	who   string
	bound bool
}

func (s *service) Serve(ctx context.Context, c *svc.Conn) {
	x := &conn{service: s, c: c, r: wire.NewReader(c)}
	defer func() { x.r.Release() }()
	if wire.Implicit(s.d, c, 636) {
		var err error
		if x.c, x.r, err = wire.StartTLS(ctx, c, x.r, s.d); err != nil {
			x.r = wire.NewReader(c)
			return
		}
	}
	for ctx.Err() == nil {
		x.r.Release()
		b, err := x.message()
		if err != nil {
			wire.Payload(c.Sess, b, "not LDAP")
			return
		}
		out, more, tls := x.handle(b)
		if _, err := x.c.Write(out); err != nil || !more {
			return
		}
		if tls {
			nc, nr, err := wire.StartTLS(ctx, x.c, x.r, s.d)
			if err != nil {
				return
			}
			x.r.Release()
			x.c, x.r = nc, nr
		}
	}
}

// message reads the inside of the next LDAPMessage. With an error comes what was read.
func (x *conn) message() ([]byte, error) {
	h, err := x.r.Peek(2)
	if err != nil {
		return bytes.Clone(h), err
	}
	n := 2
	if h[1] > 0x80 && h[1] <= 0x84 {
		n += int(h[1] & 0x7f)
	}
	if h, err = x.r.Peek(n); err != nil || h[0] != 0x30 || h[1] == 0x80 || h[1] > 0x84 {
		return x.r.Rest(), wire.ErrBER
	}
	size := int(h[1])
	if n > 2 {
		size = 0
		for _, c := range h[2:n] {
			size = size<<8 | int(c)
		}
	}
	if size > maxMsg {
		return x.r.Rest(), wire.ErrTooBig
	}
	_, _ = x.r.Discard(n)
	return x.r.Next(size, maxMsg)
}

func result(op byte, code int, dn, msg string, more ...[]byte) []byte {
	return wire.BER(op, append([][]byte{wire.BERInt(0x0a, int64(code)), wire.BER(4, []byte(dn)), wire.BER(4, []byte(msg))}, more...)...)
}

// handle answers one message.
func (x *conn) handle(b []byte) (out []byte, more, tls bool) {
	m, err := wire.Seq(b, 4)
	if err != nil || len(m) < 2 || m[0].Tag != 2 {
		wire.Payload(x.c.Sess, b, "not LDAP")
		return nil, false, false
	}
	send := func(op []byte) { out = append(out, wire.BER(0x30, wire.BER(2, m[0].Val), op)...) }
	op := m[1]
	f, err := wire.Seq(op.Val, 16)
	str := func(i int) string {
		if i < len(f) {
			return string(f[i].Val)
		}
		return ""
	}
	const denied = 50 // insufficientAccessRights
	switch op.Tag {
	case 0x60:
		if err != nil || len(f) < 3 {
			send(result(0x61, 2, "", "decoding bindRequest"))
			return out, false, false
		}
		send(x.bind(str(1), f[2]))
	case 0x42:
		return nil, false, false
	case 0x63:
		if err != nil || len(f) < 7 {
			send(result(0x65, 2, "", "decoding error"))
			return out, true, false
		}
		filter, depth := f[6], 0
		text := filterText(filter.Tag, filter.Val, &depth)
		attrs, _ := wire.Seq([]byte(str(7)), 64)
		var want []string
		for _, a := range attrs {
			want = append(want, string(a.Val))
		}
		wire.Command(x.c.Sess, "search "+text, "base", str(0), "scope", f[1].Int(), "attributes", want, "as", x.who)
		n, code := 0, 0
		for _, e := range x.find(str(0), f[1].Int(), &code) {
			depth = 0
			if x.match(e, filter, &depth) {
				if limit := f[3].Int(); limit > 0 && int64(n) == limit {
					code = 4
					break
				}
				n++
				send(e.encode(want, f[5].Int() != 0))
			}
		}
		send(result(0x65, code, "", ""))
	case 0x66, 0x68, 0x4a, 0x6c:
		name := map[byte]string{0x66: "modify", 0x68: "add", 0x4a: "delete", 0x6c: "modifyDN"}[op.Tag]
		dn := str(0)
		if op.Tag == 0x4a {
			dn = string(op.Val)
		}
		wire.Command(x.c.Sess, name+" "+dn, "request", op.Val, "as", x.who)
		reply := op.Tag + 1
		if op.Tag == 0x4a {
			reply = 0x6b
		}
		send(result(reply, denied, "", "no write access to parent"))
	case 0x6e:
		wire.Command(x.c.Sess, "compare "+str(0), "request", op.Val)
		send(result(0x6f, 5, "", ""))
	case 0x50: // abandon has no answer
	case 0x77:
		switch oid := str(0); oid {
		case "1.3.6.1.4.1.1466.20037":
			wire.Command(x.c.Sess, "StartTLS")
			send(result(0x78, 0, "", ""))
			return out, true, true
		case "1.3.6.1.4.1.4203.1.11.3":
			wire.Command(x.c.Sess, "whoami")
			who := ""
			if x.who != "" {
				who = "dn:" + x.who
			}
			send(result(0x78, 0, "", "", wire.BER(0x8b, []byte(who))))
		default:
			wire.Command(x.c.Sess, "extended "+oid)
			send(result(0x78, 2, "", "unsupported extended operation"))
		}
	default:
		wire.Payload(x.c.Sess, b, "an operation LDAP does not have")
		return nil, false, false
	}
	return out, true, false
}

func (x *conn) bind(dn string, auth wire.Element) []byte {
	const badCredentials, badMethod = 49, 7
	switch auth.Tag {
	case 0x80:
		pw := string(auth.Val)
		if dn == "" && pw == "" {
			wire.Command(x.c.Sess, "bind anonymously")
			x.who, x.bound = "", false
			return result(0x61, 0, "", "")
		}
		if pw == "" { // OpenLDAP refuses a name with no password
			wire.Login(x.c.Sess, dn, "", false, "method", "simple")
			return result(0x61, 53, "", "unauthenticated bind (DN with no password) disallowed")
		}
		wire.Login(x.c.Sess, dn, pw, true, "method", "simple")
		x.who, x.bound = dn, true
		return result(0x61, 0, "", "")
	case 0xa3:
		f, _ := wire.Seq(auth.Val, 2)
		if len(f) == 0 {
			break
		}
		mech := string(f[0].Val)
		if strings.EqualFold(mech, "PLAIN") && len(f) == 2 {
			if p := strings.Split(string(f[1].Val), "\x00"); len(p) == 3 {
				wire.Login(x.c.Sess, p[1], p[2], true, "method", "PLAIN")
				x.who, x.bound = "uid="+p[1]+",ou=people,"+x.base, true
				return result(0x61, 0, "", "")
			}
			return result(0x61, badCredentials, "", "SASL(-13): authentication failure")
		}
		more := []any{"mechanism", mech}
		if len(f) == 2 {
			more = append(more, "credentials", f[1].Val)
		}
		wire.Note(x.c.Sess, "ldap.sasl", more...)
		return result(0x61, badMethod, "", "SASL(-4): no mechanism available: ")
	}
	return result(0x61, badMethod, "", "unknown authentication method")
}

func normal(dn string) string { return strings.ToLower(strings.ReplaceAll(dn, ", ", ",")) }

// find returns the entries in scope. What only a logged-in user may see is left out until then.
func (x *conn) find(base string, scope int64, code *int) []entry {
	base = normal(base)
	if base == "" && scope == 0 {
		return []entry{x.root}
	}
	var out []entry
	found := base == ""
	for _, e := range x.entries {
		dn := normal(e.dn)
		found = found || dn == base
		_, parent, _ := strings.Cut(dn, ",")
		if dn == base && scope != 1 || base != "" && scope == 1 && parent == base || base != "" && scope >= 2 && strings.HasSuffix(dn, ","+base) {
			out = append(out, e)
		}
	}
	if !found || base == "" {
		*code = 32 // noSuchObject
		return nil
	}
	return out
}

func (e entry) get(name string) []string {
	for _, a := range e.attrs {
		if strings.EqualFold(a[0], name) {
			return a[1:]
		}
	}
	return nil
}

func (e entry) encode(want []string, namesOnly bool) []byte {
	var list [][]byte
	for _, a := range e.attrs {
		if len(want) > 0 && !slices.ContainsFunc(want, func(w string) bool { return w == "*" || w == "+" || strings.EqualFold(w, a[0]) }) {
			continue
		}
		// The root's own attributes are operational: a client that asks for none of them by name sees only its class.
		if e.dn == "" && !strings.EqualFold(a[0], "objectClass") && !slices.ContainsFunc(want, func(w string) bool { return w == "+" || strings.EqualFold(w, a[0]) }) {
			continue
		}
		var vals [][]byte
		if !namesOnly {
			for _, v := range a[1:] {
				vals = append(vals, wire.BER(4, []byte(v)))
			}
		}
		list = append(list, wire.BER(0x30, wire.BER(4, []byte(a[0])), wire.BER(0x31, vals...)))
	}
	return wire.BER(0x64, wire.BER(4, []byte(e.dn)), wire.BER(0x30, list...))
}

const maxDepth = 32

// match applies a filter to an entry.
func (x *conn) match(e entry, f wire.Element, depth *int) bool {
	if *depth++; *depth > maxDepth*8 {
		return false
	}
	switch f.Tag {
	case 0xa0, 0xa1, 0xa2:
		l, err := wire.Seq(f.Val, 64)
		if err != nil {
			return false
		}
		if f.Tag == 0xa2 {
			return len(l) == 1 && !x.match(e, l[0], depth)
		}
		for _, g := range l {
			if x.match(e, g, depth) != (f.Tag == 0xa0) {
				return f.Tag == 0xa1
			}
		}
		return f.Tag == 0xa0
	case 0x87:
		return e.get(string(f.Val)) != nil && (x.bound || !strings.EqualFold(string(f.Val), "userPassword"))
	case 0xa3, 0xa4, 0xa5, 0xa6, 0xa8:
		l, err := wire.Seq(f.Val, 2)
		if err != nil || len(l) != 2 {
			return false
		}
		for _, v := range e.get(string(l[0].Val)) {
			if f.Tag == 0xa4 && substrings(strings.ToLower(v), l[1].Val) || f.Tag != 0xa4 && strings.EqualFold(v, string(l[1].Val)) {
				return true
			}
		}
	}
	return false
}

func substrings(v string, parts []byte) bool {
	l, err := wire.Seq(parts, 16)
	if err != nil || len(l) == 0 {
		return false
	}
	for _, p := range l {
		s := strings.ToLower(string(p.Val))
		switch p.Tag {
		case 0x80:
			if !strings.HasPrefix(v, s) {
				return false
			}
			v = v[len(s):]
		case 0x81:
			i := strings.Index(v, s)
			if i < 0 {
				return false
			}
			v = v[i+len(s):]
		case 0x82:
			return strings.HasSuffix(v, s)
		}
	}
	return true
}

// filterText writes a filter as people do.
func filterText(tag byte, b []byte, depth *int) string {
	if *depth++; *depth > maxDepth*8 {
		return "(...)"
	}
	inner := func(limit int) (l []wire.Element) { l, _ = wire.Seq(b, limit); return l }
	switch tag {
	case 0xa0, 0xa1, 0xa2:
		var s strings.Builder
		s.WriteString("(" + string("&|!"[tag-0xa0]))
		for _, e := range inner(64) {
			s.WriteString(filterText(e.Tag, e.Val, depth))
		}
		return s.String() + ")"
	case 0x87:
		return "(" + string(b) + "=*)"
	case 0xa4:
		if l := inner(2); len(l) == 2 {
			parts, _ := wire.Seq(l[1].Val, 16)
			s := "(" + string(l[0].Val) + "="
			end := "*"
			for _, p := range parts {
				if p.Tag != 0x80 {
					s += "*"
				}
				if s += string(p.Val); p.Tag == 0x82 {
					end = ""
				}
			}
			return s + end + ")"
		}
	case 0xa3, 0xa5, 0xa6, 0xa8:
		if l := inner(2); len(l) == 2 {
			return "(" + string(l[0].Val) + map[byte]string{0xa3: "=", 0xa5: ">=", 0xa6: "<=", 0xa8: "~="}[tag] + string(l[1].Val) + ")"
		}
	}
	return fmt.Sprintf("(?%x:%x)", tag, b[:min(len(b), 64)])
}
