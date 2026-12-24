package ldap

import (
	"crypto/tls"
	"encoding/base64"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/services/net/wire/wiretest"
	"github.com/the-it-dept/honeypot/internal/testkit"
)

const (
	bind    = "3023 020101 60 1e 020103 0414 636e3d61646d696e2c64633d6e6f646f6d61696e 80 03 626164"
	rootDSE = "3025020102 6320 0400 0a0100 0a0100 020100 020100 010100 870b 6f626a656374636c617373 3000"
)

func search(id int64, base string, scope int64, filter []byte, attrs ...string) string {
	var a [][]byte
	for _, s := range attrs {
		a = append(a, wire.BER(4, []byte(s)))
	}
	return string(wire.BER(0x30, wire.BERInt(2, id), wire.BER(0x63, wire.BER(4, []byte(base)), wire.BERInt(10, scope), wire.BERInt(10, 0), wire.BERInt(2, 0), wire.BERInt(2, 0), []byte{1, 1, 0}, filter, wire.BER(0x30, a...))))
}

func equal(k, v string) []byte { return wire.BER(0xa3, wire.BER(4, []byte(k)), wire.BER(4, []byte(v))) }

const done = "\x65\x07\x0a\x01\x00\x04\x00\x04\x00"

func TestBindAndSearch(t *testing.T) {
	c := wiretest.Dial(t, wiretest.Make(t, New), "ldap")
	c.Ask(string(wiretest.Hex(bind)), string(wiretest.Hex("300c 020101 6107 0a0100 0400 0400")))
	c.Send(string(wiretest.Hex(rootDSE)))
	if got := c.Until(done); !strings.Contains(got, "OpenLDAProotDSE") || strings.Contains(got, "namingContexts") {
		t.Errorf("root DSE %q", got)
	}
	c.Send(search(3, "", 0, wire.BER(0x87, []byte("objectClass")), "+"))
	got := c.Until(done)
	_, base, _ := strings.Cut(got, "namingContexts1")
	if len(base) < 6 || base[3:6] != "dc=" {
		t.Fatalf("naming contexts %q", got)
	}
	base = base[3 : 3+int(base[2])]
	c.Send(search(4, base, 2, wire.BER(0xa0, equal("objectclass", "posixAccount"), wire.BER(0xa4, wire.BER(4, []byte("mail")), wire.BER(0x30, wire.BER(0x81, []byte("@"))))), "uid", "userPassword"))
	if got := c.Until(done); strings.Count(got, "{SSHA}") != 2 || strings.Contains(got, "homeDirectory") {
		t.Errorf("people %q", got)
	}
	c.Send(string(wire.BER(0x30, wire.BERInt(2, 5), wire.BER(0x77, wire.BER(0x80, []byte("1.3.6.1.4.1.4203.1.11.3"))))))
	c.Until("dn:cn=admin,dc=nodomain")
	c.Send(string(wire.BER(0x30, wire.BERInt(2, 6), wire.BER(0x4a, []byte(base)))))
	c.Until("no write access to parent")
	ev := c.End()
	wiretest.Login(t, ev, "cn=admin,dc=nodomain", "bad")
	wiretest.Find(t, ev, event.Command, func(e event.Event) bool { return e.Command == "search (&(objectclass=posixAccount)(mail=*@*))" })
}

func op(id int64, tag byte, parts ...[]byte) string {
	return string(wire.BER(0x30, wire.BERInt(2, id), wire.BER(tag, parts...)))
}

func attr(k string, vals ...string) []byte {
	var l [][]byte
	for _, v := range vals {
		l = append(l, wire.BER(4, []byte(v)))
	}
	return wire.BER(0x30, wire.BER(4, []byte(k)), wire.BER(0x31, l...))
}

func simple(id int64, dn, pw string) string {
	return op(id, 0x60, wire.BERInt(2, 3), wire.BER(4, []byte(dn)), wire.BER(0x80, []byte(pw)))
}

func answered(id int64, tag byte, code int, matched, msg string) string {
	return string(wire.BER(0x30, wire.BERInt(2, id), result(tag, code, matched, msg)))
}

// The administrator changes the directory, and the account made there works, also after a restart.
func TestChanges(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	base := "dc=" + strings.ReplaceAll(d.Machine.Domain, ".", ",dc=")
	admin, evil := "cn=admin,"+base, "uid=evil,ou=people,"+base
	str := func(s string) []byte { return wire.BER(4, []byte(s)) }
	s := wiretest.Restart(t, New, d, func(s any) {
		c := wiretest.Dial(t, s, "ldap")
		add := func(id int64) string {
			return op(id, 0x68, str(evil), wire.BER(0x30, attr("objectClass", "inetOrgPerson"), attr("uid", "evil"), attr("userPassword", "s3cret"), attr("mail", "a\xff@x")))
		}
		c.Ask(add(1), answered(1, 0x69, 8, "", "modifications require authentication"))
		c.Ask(simple(2, admin, "x"), answered(2, 0x61, 0, "", ""))
		c.Ask(add(3), answered(3, 0x69, 0, "", ""))
		c.Ask(add(4), answered(4, 0x69, alreadyExists, "", ""))
		c.Ask(op(5, 0x4a, []byte("ou=people,"+base)), answered(5, 0x6b, notLeaf, "", "subordinate objects must be deleted first"))
		c.Ask(op(6, 0x4a, []byte("uid=no,ou=nowhere,"+base)), answered(6, 0x6b, noSuchObject, base, ""))
		mod := func(id int64, how int64, a []byte) string {
			return op(id, 0x66, str(evil), wire.BER(0x30, wire.BER(0x30, wire.BERInt(10, how), a)))
		}
		c.Ask(mod(7, 0, attr("mail", "b@x")), answered(7, 0x67, 0, "", ""))
		c.Ask(mod(8, 1, attr("nosuch")), answered(8, 0x67, noSuchAttribute, "", "modify/delete: nosuch: no such attribute"))
		c.Ask(op(9, 0x6c, str(evil), str("uid=root2"), []byte{1, 1, 0xff}), answered(9, 0x6d, 0, "", ""))
		c.Ask(op(10, 0x6e, str("uid=root2,ou=people,"+base), wire.BER(0x30, str("uid"), str("root2"))), answered(10, 0x6f, 6, "", ""))
		ev := c.End()
		wiretest.Find(t, ev, "account.created", func(e event.Event) bool { return e.Data["password"] == "s3cret" })
	})
	c := wiretest.Dial(t, s, "ldap")
	c.Ask(simple(1, admin, "y"), answered(1, 0x61, 49, "", ""))
	c.Ask(simple(2, evil, "s3cret"), answered(2, 0x61, 0, "", ""))
	c.Send(search(3, base, 2, equal("uid", "root2")))
	if got := c.Until(done); !strings.Contains(got, "a\xff@x") || !strings.Contains(got, "b@x") {
		t.Errorf("after a restart %q", got)
	}
	c.End()
}

// The passwords are what slapd makes of one, and they are not shown to everybody.
func TestHashes(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	s, err := New(d)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range s.(*service).entries {
		for _, v := range e.get("userPassword") {
			b, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(v, "{SSHA}"))
			if n++; err != nil || len(b) != 24 || utf8.Valid(b) {
				t.Errorf("%s: %q", e.dn, v)
			}
		}
		if strings.Contains(string(e.encode(nil, false, false)), "SSHA") {
			t.Errorf("%s shows its password to anybody", e.dn)
		}
		if desc := e.get("description"); len(desc) > 0 && strings.Contains(desc[0], ", pw ") {
			_, pw, _ := strings.Cut(desc[0], ", pw ")
			if ok, _ := is(pw, e.get("userPassword")[0]); !ok {
				t.Error("the password in the description is not the one that was hashed")
			}
		}
	}
	if n != 4 {
		t.Errorf("%d passwords", n)
	}
}

func FuzzLoad(f *testing.F) {
	f.Add([]byte(`{"Entries":[[["ZGM9eA=="],["b2JqZWN0Q2xhc3M=","dG9w"]]]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		s := &store{q: &wire.Quota{}, users: wire.NewAccounts(nil, &wire.Quota{})}
		s.Load(b)
		s.Load(s.Save())
		s.rename("dc=x", "cn=y", true, "")
		s.remove("dc=x")
	})
}

func TestStartTLS(t *testing.T) {
	c := wiretest.Dial(t, wiretest.Make(t, New), "ldap")
	c.Send(string(wire.BER(0x30, wire.BERInt(2, 1), wire.BER(0x77, wire.BER(0x80, []byte("1.3.6.1.4.1.1466.20037"))))))
	c.Read(14)
	tc := tls.Client(c.Conn, &tls.Config{InsecureSkipVerify: true, ServerName: "ldap.example.test"}) //nolint:gosec // a test
	if _, err := tc.Write(wiretest.Hex(bind)); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 14)
	if n, _ := tc.Read(b); n != 14 {
		t.Errorf("no answer over TLS: %x", b[:n])
	}
	wiretest.Login(t, c.End(), "cn=admin,dc=nodomain", "bad")
}

func TestJunk(t *testing.T) {
	deep := wire.BER(0x87, []byte("x"))
	for range 3000 {
		deep = wire.BER(0xa2, deep)
	}
	wiretest.Junk(t, wiretest.Make(t, New), "\x30\x84\xff\xff\xff\xff", "\x30\x80", "\x30\x84\x00\x00\x00\x05\x02\x01\x01\x60\x00", "\x30\x03\x02\x01\x01", search(1, "x", 2, deep), search(1, "", 9, nil), "\x30\x85\x01\x01\x01\x01\x01")
}

func FuzzServe(f *testing.F) {
	f.Add(wiretest.Hex(bind))
	f.Add(wiretest.Hex(rootDSE))
	f.Add([]byte(search(3, "dc=x", 2, wire.BER(0xa1, equal("a", "b"), wire.BER(0xa4, wire.BER(4, []byte("cn")), wire.BER(0x30, wire.BER(0x80, []byte("a")), wire.BER(0x82, []byte("n"))))), "cn")))
	f.Add([]byte(simple(1, "cn=admin,dc=x", "y") + op(2, 0x68, wire.BER(4, []byte("cn=a,dc=x")), wire.BER(0x30, attr("objectClass", "top"))) + op(3, 0x66, wire.BER(4, []byte("dc=x")), wire.BER(0x30, wire.BER(0x30, wire.BERInt(10, 2), attr("o", "z"))))))
	d, _, stop := testkit.Deps()
	f.Cleanup(stop)
	s, _ := New(d)
	f.Fuzz(func(t *testing.T, b []byte) { wiretest.Script(t, s, b) })
}
