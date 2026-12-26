package mqtt

import (
	"bytes"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/services/net/wire/wiretest"
	"github.com/the-it-dept/honeypot/internal/story"
	"github.com/the-it-dept/honeypot/internal/testkit"
)

const connect = "\x10\x16\x00\x04MQTT\x04\xc2\x00\x3c\x00\x00\x00\x03lab\x00\x03bad"

func subscribe(id byte, filter string) string {
	return string(packet(0x82, []byte{0, id}, str(nil, filter), []byte{1}))
}

// supply and setpoint are topics of the machine that the tests have, and cool is what they begin with.
var supply, setpoint, inlet, cool = func() (a, b, c, d string) {
	x, _, stop := testkit.Deps()
	defer stop()
	l := (&service{d: x}).topics(x.Machine)
	i := slices.IndexFunc(l, func(t [2]string) bool { return !strings.HasPrefix(t[0], "$") })
	return l[i][0], l[i+2][0], l[i+6][0], x.Machine.Story.Name(story.Topic, "cooling")
}()

func TestSession(t *testing.T) {
	c := wiretest.Dial(t, wiretest.Make(t, New), "mqtt")
	c.Ask(connect, "\x20\x02\x00\x00")
	c.Ask(subscribe(1, "$SYS/broker/version"), "\x90\x03\x00\x01\x01\x31\x2d\x00\x13$SYS/broker/versionmosquitto version 2.0.18")
	c.Ask("\xc0\x00", "\xd0\x00")
	c.Ask(subscribe(2, cool+"/#"), "\x90\x03\x00\x02\x01")
	c.Until(supply)
	c.Until(inlet)
	c.Read(4)
	c.Ask(string(packet(0x32, str(nil, setpoint), []byte{0, 9}, []byte("99"))), string(packet(0x30, str(nil, setpoint), []byte("99")))+"\x40\x02\x00\x09")
	c.Send("\xe0\x00")
	if got := c.All(); got != "" {
		t.Errorf("%q", got)
	}
	ev := c.End()
	wiretest.Login(t, ev, "lab", "bad")
	wiretest.Find(t, ev, event.Command, func(e event.Event) bool {
		return e.Command == "PUBLISH "+setpoint && e.Data["payload"] == "99"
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

// TestShared has one connection of a source hear another, now and after a restart.
func TestShared(t *testing.T) {
	d, _, stop := testkit.Deps()
	t.Cleanup(stop)
	pub := func(kind byte, topic, msg string) string { return string(packet(kind, str(nil, topic), []byte(msg))) }
	anon := "\x10\x0f\x00\x04MQTT\x04\x02\x00\x3c\x00\x03abc"
	s := wiretest.Restart(t, New, d, func(s any) {
		a, b := wiretest.Dial(t, s, "mqtt"), wiretest.Dial(t, s, "mqtt")
		a.Ask(anon, "\x20\x02\x00\x00")
		a.Ask(subscribe(1, "bots/#"), "\x90\x03\x00\x01\x01")
		// With a will, which is published when it goes without a word.
		b.Ask(string(packet(0x10, str(nil, "MQTT"), []byte{4, 2 | 4, 0, 60}, str(nil, "b"), str(nil, "bots/b"), str(nil, "gone"))), "\x20\x02\x00\x00")
		b.Send(pub(0x31, "bots/cmd", "wget x"))
		a.Ask("", pub(0x30, "bots/cmd", "wget x"))
		b.Send(pub(0x31, setpoint, "99") + pub(0x31, "$SYS/broker/version", "mine") + pub(0x31, "x/y", "1") + pub(0x31, "x/y", ""))
		b.Ask("\xc0\x00", "\xd0\x00")
		b.End()
		a.Ask("", pub(0x30, "bots/b", "gone"))
		a.End()
	})
	c := wiretest.Dial(t, s, "mqtt")
	c.Ask(anon, "\x20\x02\x00\x00")
	c.Ask(subscribe(1, "bots/#"), "\x90\x03\x00\x01\x01"+pub(0x31, "bots/cmd", "wget x"))
	c.Ask(subscribe(2, setpoint), "\x90\x03\x00\x02\x01"+pub(0x31, setpoint, "99"))
	c.Ask(subscribe(3, "x/#"), "\x90\x03\x00\x03\x01")
	c.Ask(subscribe(4, "$SYS/broker/version"), "\x90\x03\x00\x04\x01"+pub(0x31, "$SYS/broker/version", "mosquitto version 2.0.18")) //nolint:misspell // the broker's name
	c.End()
	// The password that worked first is the password.
	c = wiretest.Dial(t, s, "mqtt")
	c.Ask(connect, "\x20\x02\x00\x00")
	c.End()
	c = wiretest.Dial(t, s, "mqtt")
	c.Ask(strings.Replace(connect, "bad", "BAD", 1), "\x20\x02\x00\x05")
	c.End()
}

// TestWhoeverStopsReading has a client that asks for a topic and never reads what comes: the others of its source go on.
func TestWhoeverStopsReading(t *testing.T) {
	s := wiretest.Make(t, New)
	anon := "\x10\x0f\x00\x04MQTT\x04\x02\x00\x3c\x00\x03abc"
	a, b := wiretest.Dial(t, s, "mqtt"), wiretest.Dial(t, s, "mqtt")
	a.Ask(anon, "\x20\x02\x00\x00")
	a.Ask(subscribe(1, "bots/#"), "\x90\x03\x00\x01\x01")
	b.Ask(anon, "\x20\x02\x00\x00")
	_ = b.SetDeadline(time.Now().Add(5 * time.Second))
	for range 200 {
		b.Send(string(packet(0x30, str(nil, "bots/cmd"), bytes.Repeat([]byte("x"), 60_000))))
	}
	b.Ask("\xc0\x00", "\xd0\x00")
	_ = a.Close()
	a.End()
	b.End()
}

func FuzzLoad(f *testing.F) {
	f.Add([]byte(`{"YS9i":"eA=="}`))
	f.Fuzz(func(_ *testing.T, b []byte) {
		all := &wire.Sources[*broker]{New: newBroker}
		x := all.For(netip.MustParseAddr("127.0.0.1"))
		x.Load(b)
		x.Load(x.Save())
	})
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
