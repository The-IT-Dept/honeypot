package x11

import (
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/net/wire/wiretest"
	"github.com/the-it-dept/honeypot/internal/testkit"
)

func TestDenied(t *testing.T) {
	s := wiretest.Make(t, New)
	c := wiretest.Dial(t, s, "x11")
	c.Ask("l\x00\x0b\x00\x00\x00\x00\x00\x00\x00\x00\x00", "\x00\x16\x0b\x00\x00\x00\x06\x00No protocol specified\n\x00\x00")
	c.End()
	c = wiretest.Dial(t, s, "x11")
	c.Ask("B\x00\x00\x0b\x00\x00\x00\x12\x00\x10\x00\x00MIT-MAGIC-COOKIE-1\x00\x00"+strings.Repeat("k", 16), "\x00\x16\x00\x0b\x00\x00\x00\x06No protocol")
	wiretest.Find(t, c.End(), event.Command, func(e event.Event) bool { return e.Data["auth"] == "MIT-MAGIC-COOKIE-1" })
	wiretest.Junk(t, s, "l\x00\x0b\x00\x00\x00\xff\xff\xff\xff\x00\x00", "l\x00\x0b\x00\x00\x00\x01\x00\x00\x00\x00\x00a")
}

func FuzzServe(f *testing.F) {
	f.Add([]byte("l\x00\x0b\x00\x00\x00\x01\x00\x02\x00\x00\x00a\x00\x00\x00bc\x00\x00"))
	d, _, stop := testkit.Deps()
	f.Cleanup(stop)
	s, _ := New(d)
	f.Fuzz(func(t *testing.T, b []byte) { wiretest.Script(t, s, b) })
}
