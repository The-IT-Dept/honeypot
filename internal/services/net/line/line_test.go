package line

import (
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/net/wire/wiretest"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

func TestOneLiners(t *testing.T) {
	d, _, stop := testkit.Deps()
	t.Cleanup(stop)
	who := world.Staff(d.Machine)[1]
	menu := wiretest.Dial(t, wiretest.With(t, NewGopher, d), "gopher")
	menu.Send("\r\n")
	var files []string
	for _, l := range strings.Split(menu.All(), "\r\n") {
		if f := strings.Split(l, "\t"); len(f) == 4 && l[0] != 'i' {
			files = append(files, f[1][1:])
		}
	}
	menu.End()
	if len(files) != 3 {
		t.Fatalf("a menu of %q", files)
	}
	for _, c := range []struct {
		f          svc.Factory
		send, want string
	}{
		{NewFinger, "\r\n", "No one logged on.\r\n"}, {NewFinger, who + "\r\n", " (UTC) on pts/"}, {NewFinger, "daemon\r\n", "Never logged in.\r\n"}, {NewFinger, "root@example.com\r\n", "forwarding service denied"}, {NewFinger, "nobody\x1b[2J\r\n", "finger: nobody[2J: no such user.\r\n"},
		{NewGopher, "\r\n", "\t70\r\n.\r\n"}, {NewGopher, "/" + files[1] + "\r\n", "\r\n7  "}, {NewGopher, "/" + files[0] + "\r\n", d.Machine.Hostname}, {NewGopher, "/" + files[2] + "\r\n", "0" + files[2] + "/" + world.Served(d.Machine) + "\t"}, {NewGopher, "/x\r\n", "3'/x' does not exist"},
		{NewWhois, "example.com\r\n", "%ERROR:101: no entries found"}, {NewWhois, d.Machine.FQDN() + "\r\n", "NVIDIA B300"},
	} {
		c1 := wiretest.Dial(t, wiretest.With(t, c.f, d), "line")
		c1.Send(c.send)
		if got := c1.All(); !strings.Contains(got, c.want) {
			t.Errorf("%q: %q", c.send, got)
		}
		wiretest.Find(t, c1.End(), event.Command, nil)
		wiretest.Junk(t, wiretest.With(t, c.f, d))
	}
}

// TestFinger shows the visitor who is logged in, since a time that stands still.
func TestFinger(t *testing.T) {
	d, _, stop := testkit.Deps()
	t.Cleanup(stop)
	o := d.Homes.For("127.0.0.1")
	in := time.Now().Add(-time.Hour).UTC()
	v := box.Arrive(d.Machine, o, box.Visit{User: "root", From: "198.51.100.7", In: in})
	box.Sit(d.Machine, o, v.ID)
	s := wiretest.With(t, NewFinger, d)
	for ask, want := range map[string]string{"": "root      root       pts/0     1:00 " + in.Format("Jan _2 15:04") + " (198.51.100.7)\r\n", "root": "On since " + in.Format("Mon Jan _2 15:04") + " (UTC) on pts/0 from 198.51.100.7\r\n"} {
		c := wiretest.Dial(t, s, "finger")
		c.Send(ask + "\r\n")
		if got := c.All(); !strings.Contains(got, want) {
			t.Errorf("%q is not in %q", want, got)
		}
		c.End()
	}
	for _, mail := range []string{"No mail.\r\n", "Mail last read ", "New mail received "} { // none, made this moment, and with one more
		c := wiretest.Dial(t, s, "finger")
		c.Send("root\r\n")
		if got := c.All(); !strings.Contains(got, mail) {
			t.Errorf("%q is not in %q", mail, got)
		}
		c.End()
		if err := o.As(0, 0).AppendFile("/var/mail/root", []byte("From a\n\nhello\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestIRC(t *testing.T) {
	c := wiretest.Dial(t, wiretest.Make(t, NewIRC), "irc")
	c.Send("PASS letmein\r\nNICK [USA|00]bot\r\nUSER bot 8 * :a bot\r\n")
	if got := c.Until(" 376 [USA|00]bot :End of MOTD command\r\n"); !strings.Contains(got, " 001 [USA|00]bot :Welcome") {
		t.Errorf("%q", got)
	}
	c.Ask("JOIN #cnc key\r\n", ":[USA|00]bot!~bot@127.0.0.1 JOIN :#cnc\r\n")
	c.Until(" 366 [USA|00]bot #cnc :End of NAMES list\r\n")
	c.Send("PRIVMSG #cnc :!ddos 192.0.2.1\r\nPING :x y\r\n")
	c.Until(" :x y\r\n")
	c.Send("QUIT\r\n")
	c.Until("ERROR :Closing connection\r\n")
	ev := c.End()
	wiretest.Login(t, ev, "[USA|00]bot", "letmein")
	wiretest.Find(t, ev, event.Command, func(e event.Event) bool { return e.Command == "PRIVMSG #cnc :!ddos 192.0.2.1" })
	in := "NICK a\r\nUSER a a a a\r\n"
	wiretest.Junk(t, wiretest.Make(t, NewIRC), ":\r\n: \r\n :\r\n", in+"JOIN "+strings.Repeat("#a,", 500)+"\r\n", in+strings.Repeat("JOIN #a\r\n", 50), in+"NICK\r\nMODE\r\nPART\r\nWHO\r\nOPER\r\nPRIVMSG\r\n")
}

// ngIRCd asks who has said nothing for two minutes whether he is still there, and gives him twenty seconds.
func TestIRCPing(t *testing.T) {
	short := func(d svc.Deps) (any, error) {
		s, err := NewIRC(d)
		s.(*irc).ping, s.(*irc).pong = 300*time.Millisecond, 150*time.Millisecond
		return s, err
	}
	c := wiretest.Dial(t, wiretest.Make(t, short), "irc")
	c.Send("NICK a\r\nUSER a a a a\r\n")
	c.Until(" 376 a :End of MOTD command\r\n")
	c.Until("PING :")
	c.Send("PONG :x\r\n")
	c.Until("PING :")
	c.Until("ERROR :Ping timeout\r\n")
	c.End()
}

func FuzzIRC(f *testing.F) {
	f.Add([]byte("NICK a\r\nUSER a a a :a b\r\nJOIN #x,#y\r\nMODE #x\r\nPART #x\r\nLIST\r\nOPER a b\r\n:a!b PRIVMSG a :b\r\n"))
	d, _, stop := testkit.Deps()
	f.Cleanup(stop)
	s, _ := NewIRC(d)
	f.Fuzz(func(t *testing.T, b []byte) { wiretest.Script(t, s, b) })
}
