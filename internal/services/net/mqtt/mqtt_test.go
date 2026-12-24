package mqtt

import (
	"bytes"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/net/wire/wiretest"
	"github.com/the-it-dept/honeypot/internal/testkit"
)

const connect = "\x10\x16\x00\x04MQTT\x04\xc2\x00\x3c\x00\x00\x00\x03lab\x00\x03bad"

func subscribe(id byte, filter string) string {
	return string(packet(0x82, []byte{0, id}, str(nil, filter), []byte{1}))
}

func TestSession(t *testing.T) {
	c := wiretest.Dial(t, wiretest.Make(t, New), "mqtt")
	c.Ask(connect, "\x20\x02\x00\x00")
	c.Ask(subscribe(1, "$SYS/broker/version"), "\x90\x03\x00\x01\x01\x31\x2d\x00\x13$SYS/broker/versionmosquitto version 2.0.18")
	c.Ask("\xc0\x00", "\xd0\x00")
	c.Ask(subscribe(2, "dc/+/crah/#"), "\x90\x03\x00\x02\x01")
	c.Until("supply_temp_c")
	c.Until("fan_pct")
	c.Read(4)
	c.Ask(string(packet(0x32, str(nil, "dc/hall1/crah/1/setpoint_c"), []byte{0, 9}, []byte("99"))), string(packet(0x30, str(nil, "dc/hall1/crah/1/setpoint_c"), []byte("99")))+"\x40\x02\x00\x09")
	c.Send("\xe0\x00")
	if got := c.All(); got != "" {
		t.Errorf("%q", got)
	}
	ev := c.End()
	wiretest.Login(t, ev, "lab", "bad")
	wiretest.Find(t, ev, event.Command, func(e event.Event) bool {
		return e.Command == "PUBLISH dc/hall1/crah/1/setpoint_c" && e.Data["payload"] == "99"
	})
}

// Version 5 has an answer of its own shape; one of version 3's to it is how a well-known honeypot is found.
func TestVersion5(t *testing.T) {
	c := wiretest.Dial(t, wiretest.Make(t, New), "mqtt")
	c.Ask("\x10\x10\x00\x04MQTT\x05\x02\x00\x3c\x03\x21\x00\x14\x00\x00", "\x20\x35\x00\x00\x32\x22\x00\x0a\x12\x00\x29auto-")
	c.Read(36)
	c.Ask("", "\x21\x00\x14")
	c.Ask("\x82\x0a\x00\x01\x00\x00\x04none\x00", "\x90\x04\x00\x01\x00\x00")
	c.End()
}

func TestMatches(t *testing.T) {
	for _, c := range []struct {
		filter, topic string
		want          bool
	}{{"#", "a/b", true}, {"#", "$SYS/x", false}, {"a/#", "a", true}, {"a/+", "a", false}, {"+/b", "a/b", true}, {"a/b", "a/b/c", false}, {"$SYS/#", "$SYS/x/y", true}, {"", "a", false}} {
		if matches(c.filter, c.topic) != c.want {
			t.Errorf("%q and %q", c.filter, c.topic)
		}
	}
}

func TestJunk(t *testing.T) {
	wiretest.Junk(t, wiretest.Make(t, New), "\x10\xff\xff\xff\xff\x01", "\x10\xff\xff\xff\x7f", "\x10\x05\x00\xffMQT", connect+"\x30\x02\x00\xff", connect+"\x82\x02\x00\x01", connect+"\x82\x00", connect+"\x00\x00", connect+subscribe(1, strings.Repeat("+/", 20000)+"#"), connect+string(bytes.Repeat([]byte("\xc0\x00"), 5000)))
}

func FuzzServe(f *testing.F) {
	f.Add([]byte(connect + subscribe(1, "#") + "\x30\x05\x00\x01aXY\xa2\x05\x00\x02\x00\x01#\x62\x02\x00\x01\xe0\x00"))
	f.Add([]byte("\x10\x10\x00\x04MQTT\x05\x02\x00\x3c\x03\x21\x00\x14\x00\x00\x82\x0a\x00\x01\x00\x00\x04none\x00"))
	d, _, stop := testkit.Deps()
	f.Cleanup(stop)
	s, _ := New(d)
	f.Fuzz(func(t *testing.T, b []byte) { wiretest.Script(t, s, b) })
}
