package ldap

import (
	"crypto/tls"
	"strings"
	"testing"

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
	d, _, stop := testkit.Deps()
	f.Cleanup(stop)
	s, _ := New(d)
	f.Fuzz(func(t *testing.T, b []byte) { wiretest.Script(t, s, b) })
}
