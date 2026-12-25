// Package line holds small services that speak in lines: finger, gopher, whois and IRC. Few attackers call on them, and
// those who do are welcome to look round.
package line

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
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

// NewFinger makes the finger service, which reads the same logins as who and last. It has no options.
func NewFinger(d svc.Deps) (any, error) {
	return once(func(s *svc.Session, l string) string {
		name := strings.TrimSpace(strings.TrimPrefix(l, "/W"))
		if user, host, ok := strings.Cut(name, "@"); ok {
			wire.Forward(s, host, "finger", "user", user)
			return "finger: forwarding service denied\r\n"
		}
		disk := wire.FS(d, s)
		logins := box.History(d.Machine, disk.Overlay(), time.Now())
		if name == "" {
			var b strings.Builder
			for _, x := range logins {
				if x.Out.IsZero() {
					full, _, _ := user(disk, x.User)
					fmt.Fprintf(&b, "%-9.9s %-10.10s %-8.8s %5s %s (%s)\r\n", x.User, full, x.TTY, idle(time.Since(x.In)), x.In.UTC().Format("Jan _2 15:04"), x.From)
				}
			}
			if b.Len() == 0 {
				return "No one logged on.\r\n"
			}
			return "Login     Name       Tty      Idle  Login Time   Office     Office Phone\r\n" + b.String()
		}
		full, home, sh := user(disk, name)
		if home == "" {
			return "finger: " + wire.OneLine(name, 64) + ": no such user.\r\n"
		}
		out := fmt.Sprintf("Login: %-32s Name: %s\r\nDirectory: %-28s Shell: %s\r\n", name, full, home, sh)
		seen := "Never logged in.\r\n"
		for _, x := range slices.Backward(logins) { // ends with the latest
			switch at := x.In.UTC().Format("Mon Jan _2 15:04"); {
			case x.User != name:
			case x.Out.IsZero():
				seen = "On since " + at + " (UTC) on " + x.TTY + " from " + x.From + "\r\n"
			default:
				seen = "Last login " + at + " (UTC) on " + x.TTY + " from " + x.From + "\r\n"
			}
		}
		out += seen
		mail := "No mail.\r\n"
		if i, err := disk.Stat("/var/mail/" + name); err == nil && i.Len() > 0 {
			const day = "Mon Jan _2 15:04 2006"
			mail = "New mail received " + i.MTime.UTC().Format(day) + " (UTC)\r\n     Unread since " + i.Accessed().UTC().Format(day) + " (UTC)\r\n"
			if !i.Accessed().Before(i.MTime) {
				mail = "Mail last read " + i.Accessed().UTC().Format(day) + " (UTC)\r\n"
			}
		}
		if plan, err := disk.ReadFile(home + "/.plan"); err == nil {
			out += mail + "Plan:\r\n" + strings.ReplaceAll(strings.TrimSuffix(string(plan[:min(len(plan), 4096)]), "\n"), "\n", "\r\n") + "\r\n"
		} else {
			out += mail + "No Plan.\r\n"
		}
		return out
	}), wire.Options(d, "finger")
}

// idle is how long a terminal has been quiet, which is since its login, as w has it too.
func idle(d time.Duration) string {
	switch m := int(d.Minutes()); {
	case m >= 24*60:
		return fmt.Sprintf("%dd", m/60/24)
	case m >= 60:
		return fmt.Sprintf("%d:%02d", m/60, m%60)
	case m >= 1:
		return fmt.Sprint(m)
	}
	return ""
}

// user reads /etc/passwd as the visitor's machine has it. home is empty if there is no such user.
func user(disk *vfs.FS, name string) (full, home, sh string) {
	b, _ := disk.ReadFile("/etc/passwd")
	for l := range strings.SplitSeq(string(b), "\n") {
		if f := strings.Split(l, ":"); len(f) == 7 && f[0] == name {
			full, _, _ = strings.Cut(f[4], ",")
			return wire.OneLine(full, 64), cmp.Or(wire.OneLine(f[5], 200), "/"), wire.OneLine(f[6], 200)
		}
	}
	return "", "", ""
}

// NewWhois makes the whois service. It has no options.
func NewWhois(d svc.Deps) (any, error) {
	m := d.Machine
	source := strings.ToUpper(m.Story.Short)
	return once(func(_ *svc.Session, l string) string {
		q := strings.ToLower(strings.TrimSpace(l))
		head := "% " + strings.ToUpper(m.Domain) + " whois server\r\n% Information related to '" + wire.OneLine(l, 128) + "'\r\n\r\n"
		if q != "" && (q == m.Domain || q == m.PrivateIP.String() || strings.TrimSuffix(q, "."+m.Domain) == m.Hostname) {
			return head + fmt.Sprintf("inetnum:        %s\r\nnetname:        %s\r\ndescr:          %s, %d x %s\r\nadmin-c:        %s\r\nstatus:         ASSIGNED PRIVATE\r\nsource:         %s\r\n\r\n", m.PrivateIP, strings.ToUpper(m.Story.Short+"-"+m.Story.Hall()), m.Hostname, len(m.GPUs), m.GPUName, world.Staff(m)[0], source)
		}
		return head + "%ERROR:101: no entries found\r\n%\r\n% No entries found in source " + source + ".\r\n\r\n"
	}), wire.Options(d, "whois")
}

// NewGopher makes the gopher service, which has the machine's readings and the card of its model. It has no options.
func NewGopher(d svc.Deps) (any, error) {
	m := d.Machine
	s := m.Story
	about := m.Pick("gopher/about", "README", "about.txt", "readme.txt", "INDEX", "contact.txt", "motd", s.Hostname+".txt", s.Slug+".txt")
	load := m.Pick("gopher/load", "status", "gpus", "gpu.txt", "nvidia-smi.txt", "load.txt", "now", "util.txt", "power.txt", s.Word("metrics")+".txt")
	models := s.Word("models")
	return once(func(_ *svc.Session, l string) string {
		here := "\t" + m.FQDN() + "\t70\r\n"
		item := func(kind, name string) string { return kind + name + "\t/" + name + here }
		sel, _, _ := strings.Cut(l, "\t")
		text := func(t string) string { return t + ".\r\n" }
		switch strings.Trim(sel, "/ ") {
		case "":
			return "i" + s.Title("status") + "\tfake\t(NULL)\t0\r\ni\tfake\t(NULL)\t0\r\n" + item("0", about) + item("0", load) + item("1", models) + ".\r\n"
		case about:
			return text(fmt.Sprintf("%s, %s\r\n%s, %s\r\n%s@%s\r\n", s.Organisation, s.Site.City, m.Hostname, m.Model, world.Staff(m)[0], m.Domain))
		case load:
			var b strings.Builder
			for _, g := range telemetry.Read(m, time.Now()) {
				fmt.Fprintf(&b, "%d  %3d C  %6.1f W  %3d%%\r\n", g.Index, g.TempC, g.PowerW, g.UtilPct)
			}
			return text(b.String())
		case models:
			return item("0", models+"/"+world.Served(m)) + ".\r\n"
		case models + "/" + world.Served(m):
			return text(world.Served(m) + "\r\n")
		}
		return "3'" + wire.OneLine(strings.ReplaceAll(sel, "\t", " "), 128) + "' does not exist (no handler found)\terror.host\t1\r\n.\r\n"
	}), wire.Options(d, "gopher")
}
