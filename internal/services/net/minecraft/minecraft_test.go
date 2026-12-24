package minecraft

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/net/wire/wiretest"
	"github.com/the-it-dept/honeypot/internal/testkit"
)

func hello(next byte) string {
	return string(frame(0, append(append(varint(nil, protocol), str("mc.example.test")...), 0x63, 0xdd, next)))
}

func TestStatus(t *testing.T) {
	c := wiretest.Dial(t, wiretest.Make(t, New), "minecraft")
	c.Send(hello(1) + "\x01\x00")
	c.Until(`{"version"`)
	var got struct {
		Players     struct{ Online int }
		Description string
	}
	body := `{"version"` + c.Until(`"enforcesSecureChat":true}`)
	if err := json.Unmarshal([]byte(body), &got); err != nil || got.Players.Online != 8 || !strings.Contains(got.Description, "8× B300") {
		t.Errorf("%+v %v", got, err)
	}
	c.Ask("\x09\x01ABCDEFGH", "\x09\x01ABCDEFGH")
	wiretest.Find(t, c.End(), event.Command, func(e event.Event) bool { return e.Data["host"] == "mc.example.test" })
	c = wiretest.Dial(t, wiretest.Make(t, New), "minecraft")
	c.Send("\xfe\x01")
	if got := c.All(); !strings.HasPrefix(got[3:], "\x00\xa7\x001\x00\x00\x001\x002\x007\x00\x00\x002\x006") || int(got[1])<<8|int(got[2]) != (len(got)-3)/2 {
		t.Errorf("%q", got)
	}
	c.End()
}

func TestJoin(t *testing.T) {
	s := wiretest.Make(t, New)
	c := wiretest.Dial(t, s, "minecraft")
	c.Send(hello(2) + string(frame(0, append(str("Griefer99"), make([]byte, 16)...))))
	if got := c.All(); !strings.HasSuffix(got, "not_whitelisted\"}") {
		t.Errorf("%q", got)
	}
	wiretest.Login(t, c.End(), "Griefer99", "")
	wiretest.Junk(t, s, "\xff\xff\xff\xff\x0f", "\xff\xff\xff\xff\xff\xff", "\x05\x00\xff\xff\xff\xff", hello(9), hello(2)+"\x06\x00\xff\xff\xff\xff\x0f")
}

func FuzzServe(f *testing.F) {
	f.Add([]byte(hello(1) + "\x01\x00\x09\x01ABCDEFGH"))
	f.Add([]byte(hello(2) + string(frame(0, append(str("x"), make([]byte, 16)...)))))
	d, _, stop := testkit.Deps()
	f.Cleanup(stop)
	s, _ := New(d)
	f.Fuzz(func(t *testing.T, b []byte) { wiretest.Script(t, s, b) })
}
