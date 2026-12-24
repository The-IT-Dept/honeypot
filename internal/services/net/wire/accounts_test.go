package wire

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/access"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/svc"
)

func desk(t *testing.T) (svc.Deps, *svc.Session, func(user, pass string, ok bool)) {
	t.Helper()
	mem := &event.Memory{}
	bus := event.NewBus("test", mem)
	t.Cleanup(bus.Close)
	n := 0
	return svc.Deps{Access: access.New(access.Options{})}, svc.NewSession(bus, "test", netip.MustParseAddrPort("198.51.100.7:1"), 1), func(user, pass string, ok bool) {
		t.Helper()
		l := mem.Events(event.Login)
		for ; len(l) <= n; l = mem.Events(event.Login) { // the bus has a goroutine of its own
		}
		if e := l[n]; e.User != user || e.Password != strings.ToValidUTF8(pass, "\ufffd") || e.Data["accepted"] != ok {
			t.Errorf("recorded %+v, want %s and %q, %v", e, user, pass, ok)
		}
		n++
	}
}

func TestAccounts(t *testing.T) {
	d, s, logged := desk(t)
	a := NewAccounts([]Account{{Name: "root"}}, &Quota{})
	in := func(user, pass string, want bool) {
		t.Helper()
		if got := a.Password(d, s, user, pass, false); got != want {
			t.Errorf("%s with %q: %v", user, pass, got)
		}
		logged(user, pass, want)
	}
	in("root", "a", true)
	in("root", "b", false)
	set := func(p string) *Raw { r := Raw(p); return &r }
	a.Put(Account{Name: "root", Pass: set("b")}) // ALTER USER
	in("root", "a", false)
	in("root", "b", true)
	a.Put(Account{Name: "eve", Pass: set("e\xff")})
	a.Put(Account{Name: "by hash", Open: true})
	in("by hash", "x", true)
	in("by hash", "y", false)
	if !a.Drop("root") || a.Drop("nobody") {
		t.Error("the wrong ones could be dropped")
	}
	in("root", "b", false)

	b := NewAccounts(nil, &Quota{})
	b.Load(a.Save())
	a = b
	in("eve", "e\xff", true)
	in("root", "b", false)
	in("by hash", "x", true)

	// A wrong password that was only sent as a hash is recorded all the same.
	if a.Proof(d, s, "eve", "hash", false, 100, func(p string) bool { return p == "changeme" }) {
		t.Error("eve got in with another password")
	}
	logged("eve", "changeme", false)
	if p, ok := a.Mutual(d, s, "eve", "hash", false, 100, func(p string) bool { return p == "e\xff" }); !ok || p != "e\xff" {
		t.Errorf("%q, %v", p, ok)
	}
	logged("eve", "e\xff", true)
	for i := range 200 {
		a.Put(Account{Name: Raw(rune('a' + i))})
	}
	if n := len(a.List()); n > maxAccounts {
		t.Errorf("%d accounts", n)
	}
}

func TestMap(t *testing.T) {
	b, err := json.Marshal(Map[Raw]{"a\xff": "\x00b", "": "c"})
	if err != nil {
		t.Fatal(err)
	}
	var m Map[Raw]
	if err := json.Unmarshal(b, &m); err != nil || len(m) != 2 || m["a\xff"] != "\x00b" || m[""] != "c" {
		t.Errorf("%q, %v from %s", m, err, b)
	}
	if json.Unmarshal([]byte(`{"?":"YQ=="}`), &m) == nil {
		t.Error("a broken key was read")
	}
}

func FuzzAccounts(f *testing.F) {
	f.Add([]byte(`[{"Name":"cm9vdA==","Pass":"YQ==","Attr":{"c3VwZXI=":"dA=="}}]`))
	f.Fuzz(func(_ *testing.T, b []byte) {
		a := NewAccounts(nil, &Quota{})
		a.Load(b)
		a.Load(a.Save())
	})
}
