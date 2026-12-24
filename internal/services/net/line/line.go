// Package line holds small services that speak in lines: finger, gopher, whois and IRC. Few attackers call on them, and
// those who do are welcome to look round.
package line

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/world"
)

func init() {
	svc.Register("finger", NewFinger)
	svc.Register("gopher", NewGopher)
	svc.Register("whois", NewWhois)
	svc.Register("irc", NewIRC)
}

// once is a service that reads one line and answers it.
type once func(s *svc.Session, l string) string

func (f once) Serve(_ context.Context, c *svc.Conn) {
	r := wire.NewReader(c)
	defer r.Release()
	l, err := r.Line(1024)
	if err != nil {
		wire.Payload(c.Sess, []byte(l), "no line")
		return
	}
	if g := wire.Guess([]byte(l + "\r\n")); g != "" {
		wire.Payload(c.Sess, append([]byte(l+"\r\n"), r.Rest()...), "another protocol")
	} else {
		wire.Command(c.Sess, l)
	}
	if _, err := io.WriteString(c, f(c.Sess, l)); err == nil {
		wire.Linger(c)
	}
}

// NewFinger makes the finger service. It has no options.
func NewFinger(d svc.Deps) (any, error) {
	m := d.Machine
	people := world.Staff(m)
	return once(func(s *svc.Session, l string) string {
		now := time.Now()
		long := strings.HasPrefix(l, "/W")
		name := strings.TrimSpace(strings.TrimPrefix(l, "/W"))
		if user, host, ok := strings.Cut(name, "@"); ok {
			wire.Forward(s, host, "finger", "user", user)
			return "finger: forwarding service denied\r\n"
		}
		since := now.Add(-time.Duration(40+m.Seed.Int("finger/on", 300)) * time.Minute).UTC()
		if name == "" {
			return fmt.Sprintf("Login     Name       Tty      Idle  Login Time   Office     Office Phone\r\n%-9.9s %-10.10s pts/0       3  %s (%s)\r\n", people[1], people[1], since.Format("Jan _2 15:04"), world.Peers(m)[5].Name)
		}
		for _, p := range people[:2] {
			if strings.EqualFold(p, name) {
				out := fmt.Sprintf("Login: %-32s Name: %s\r\nDirectory: /home/%-23s Shell: /bin/bash\r\n", p, p, p)
				if p == people[1] {
					out += fmt.Sprintf("On since %s (UTC) on pts/0 from %s\r\n   3 minutes idle\r\n", since.Format("Mon Jan _2 15:04"), world.Peers(m)[5].Name)
				} else {
					out += "Never logged in.\r\n"
				}
				if long || p == people[1] {
					out += "No mail.\r\nPlan:\r\nFree some GPU memory. Any GPU memory.\r\n"
				}
				return out
			}
		}
		return "finger: " + wire.OneLine(name, 64) + ": no such user.\r\n"
	}), wire.Options(d, "finger")
}

// NewWhois makes the whois service. It has no options.
func NewWhois(d svc.Deps) (any, error) {
	m := d.Machine
	return once(func(_ *svc.Session, l string) string {
		q := strings.ToLower(strings.TrimSpace(l))
		head := "% " + strings.ToUpper(m.Domain) + " whois server\r\n% Information related to '" + wire.OneLine(l, 128) + "'\r\n\r\n"
		if q != "" && (q == m.Domain || q == m.PrivateIP.String() || strings.TrimSuffix(q, "."+m.Domain) == m.Hostname) {
			return head + fmt.Sprintf("inetnum:        %s\r\nnetname:        GPU-HALL1\r\ndescr:          %s, %d x %s\r\nadmin-c:        %s\r\nstatus:         ASSIGNED PRIVATE\r\nsource:         INTERNAL\r\n\r\n", m.PrivateIP, m.Hostname, len(m.GPUs), m.GPUName, world.Staff(m)[0])
		}
		return head + "%ERROR:101: no entries found\r\n%\r\n% No entries found in source INTERNAL.\r\n\r\n"
	}), wire.Options(d, "whois")
}

// NewGopher makes the gopher service. It has no options.
func NewGopher(d svc.Deps) (any, error) {
	m := d.Machine
	return once(func(s *svc.Session, l string) string {
		here := "\t" + m.FQDN() + "\t70\r\n"
		sel, _, _ := strings.Cut(l, "\t")
		text := func(t string) string { return t + ".\r\n" }
		switch strings.Trim(sel, "/ ") {
		case "":
			return "i" + m.Hostname + " gopher hole\tfake\t(NULL)\t0\r\ni\tfake\t(NULL)\t0\r\n0What is this place\t/about.txt" + here + "0GPU weather\t/weather.txt" + here + "1Models we have weighed\t/models" + here + ".\r\n"
		case "about.txt":
			return text(fmt.Sprintf("You have found the slowest interface to a %s.\r\n\r\nIt was somebody's idea of a joke in 1991 and somebody's idea of a\r\nstatus page now. Please do not feed the gophers.\r\n", m.Model))
		case "weather.txt":
			var b strings.Builder
			b.WriteString("Hall 1, now\r\n\r\n")
			for _, g := range telemetry.Read(m, time.Now()) {
				fmt.Fprintf(&b, "  GPU %d  %3d C  %6.1f W  %3d%%  %s\r\n", g.Index, g.TempC, g.PowerW, g.UtilPct, strings.Repeat("*", g.UtilPct/10))
			}
			return text(b.String() + "\r\nOutlook: warm.\r\n")
		case "models":
			return "0" + world.Served(m) + "\t/models/card.txt" + here + ".\r\n"
		case "models/card.txt":
			return text(world.Served(m) + "\r\n\r\nHeavy. Do not lift alone.\r\n")
		}
		return "3'" + wire.OneLine(strings.ReplaceAll(sel, "\t", " "), 128) + "' does not exist (no handler found)\terror.host\t1\r\n.\r\n"
	}), wire.Options(d, "gopher")
}
