package cli

import (
	"context"
	"fmt"
	"io"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/cmds/core/unix"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/rxsize"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/svc"
)

// CLI is a session at the command line, or one request to the eAPI.
type CLI struct {
	Seat
	Sess    *svc.Session
	User    string
	Tool    string // what the visitor came with, for the log
	enabled bool
	section []string // of the configuration, from the outermost; the first is "" for the whole
}

// Result is what a command prints, and what the eAPI has for it if it has anything but text.
type Result struct {
	Text string
	JSON any
	Err  string // in the words of the command line
	Gone bool   // the session ends
}

// New is a session of user, who has logged in.
func New(s Seat, sess *svc.Session, user, tool string) *CLI {
	return &CLI{Seat: s, Sess: sess, User: user, Tool: tool}
}

// Banner is what comes before the first prompt.
func (c *CLI) Banner() string { return "" }

// Prompt is the prompt.
func (c *CLI) Prompt() string {
	p := c.state().Host
	if len(c.section) > 0 {
		p += "(config"
		if len(c.section) > 1 {
			p += "-" + short(c.section[len(c.section)-1])
		}
		p += ")"
	}
	if c.enabled {
		return p + "#"
	}
	return p + ">"
}

// short is what the prompt calls a section of the configuration.
func short(s string) string {
	f := strings.Fields(s)
	switch {
	case f[0] == "interface" && len(f) > 1:
		n := strings.TrimLeft(f[1], "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")
		return "if-" + f[1][:min(2, len(f[1]))] + n
	case f[0] == "vlan" && len(f) > 1:
		return "vlan-" + f[1]
	case f[0] == "management" && len(f) > 1:
		return "mgmt-" + strings.TrimSuffix(f[1], "-commands")
	case f[0] == "router" && len(f) > 1:
		return "router-" + f[1]
	}
	return f[0]
}

// Talk is the session at a terminal. read gives a line without its end, which the terminal has shown.
func (c *CLI) Talk(read func() (string, error), w io.Writer, now func() time.Time) {
	for {
		if _, err := io.WriteString(w, c.Prompt()); err != nil {
			return
		}
		l, err := read()
		if err != nil {
			return
		}
		r := c.Do(l, now())
		if r.Err != "" {
			r.Text = "% " + r.Err + "\n"
		}
		if _, err := io.WriteString(w, r.Text); err != nil || r.Gone {
			return
		}
	}
}

// command is one of those that there are. Its words may be cut short as long as no other fits.
type command struct {
	words  string
	enable bool // only for those who have typed enable
	do     func(c *CLI, args []string, now time.Time) Result
}

func text(f func(c *CLI, now time.Time) string) func(*CLI, []string, time.Time) Result {
	return func(c *CLI, _ []string, now time.Time) Result { return Result{Text: f(c, now)} }
}

var commands []command

func init() {
	commands = []command{
		{"show version", false, (*CLI).version}, {"show hostname", false, (*CLI).hostname},
		{"show interfaces status", false, (*CLI).statuses}, {"show interfaces", false, (*CLI).interfaces}, {"show ip interface brief", false, (*CLI).addresses}, {"show ip arp", false, (*CLI).arp}, {"show arp", false, (*CLI).arp},
		{"show mac address-table", false, (*CLI).macs}, {"show lldp neighbors", false, (*CLI).lldp}, {"show vlan", false, text((*CLI).vlans)},
		{"show ip route", false, text((*CLI).routes)}, {"show ip bgp summary", false, text((*CLI).bgp)}, {"show bgp summary", false, text((*CLI).bgp)}, {"show running-config", true, (*CLI).running}, {"show startup-config", true, (*CLI).running}, {"show inventory", false, text((*CLI).inventory)},
		{"show users", false, text((*CLI).users)}, {"show clock", false, text(func(_ *CLI, now time.Time) string {
			return now.UTC().Format("Mon Jan _2 15:04:05 2006") + "\nTimezone: UTC\nClock source: NTP server\n"
		})},
		{"show boot-config", true, text(func(c *CLI, _ time.Time) string {
			return "Software image: flash:/EOS-" + c.Version + ".swi\nConsole speed: (not set)\nAboot password (encrypted): (not set)\nMemory test iterations: (not set)\n"
		})},
		{"show mlag", false, text((*CLI).mlag)}, {"show logging", false, text((*CLI).logging)}, {"show privilege", false, text(func(c *CLI, _ time.Time) string {
			return "Current privilege level is " + map[bool]string{true: "15", false: "1"}[c.enabled] + "\n"
		})},
		{"show management api http-commands", false, text((*CLI).api)}, {"dir", true, text(func(c *CLI, _ time.Time) string {
			at := c.up().Add(-9 * time.Minute).UTC().Format("Jan 02 15:04")
			return "Directory of flash:/\n\n       -rwx  " + strconv.Itoa(1012734976+c.D.Machine.Seed.Int("eos/swi", 90000000)) + "           " + at + "  EOS-" + c.Version + ".swi\n       -rwx          27           " + at + "  boot-config\n       drwx        4096           " + at + "  debug\n       drwx        4096           " + at + "  persist\n       drwx        4096           " + at + "  schedule\n       -rwx        6188           " + at + "  startup-config\n\n3519041536 bytes total (1620316160 bytes free)\n"
		})},
		{"enable", false, func(c *CLI, _ []string, _ time.Time) Result { c.enabled = true; return Result{JSON: web.O{}} }},
		{"disable", false, func(c *CLI, _ []string, _ time.Time) Result { c.enabled = false; return Result{JSON: web.O{}} }},
		{"configure", true, func(c *CLI, _ []string, _ time.Time) Result { c.section = []string{""}; return Result{JSON: web.O{}} }},
		{"write", true, text(func(*CLI, time.Time) string { return "Copy completed successfully.\n" })},
		{"copy", true, (*CLI).copy}, {"reload", true, (*CLI).reload}, {"bash", true, (*CLI).bash}, {"ping", false, (*CLI).ping}, {"terminal", false, func(*CLI, []string, time.Time) Result { return Result{JSON: web.O{}} }},
		{"exit", false, leave}, {"logout", false, leave}, {"quit", false, leave},
	}
}

func leave(*CLI, []string, time.Time) Result { return Result{Gone: true} }

// find is the command that words begin, and how many of them it took.
func find(words []string) (hit *command, n int, vague bool) {
	for i := range commands {
		w := strings.Fields(commands[i].words)
		if len(w) > len(words) || !slices.EqualFunc(w, words[:len(w)], func(a, b string) bool { return strings.HasPrefix(a, strings.ToLower(b)) }) {
			continue
		}
		if hit != nil && len(w) == n {
			vague = vague || !strings.EqualFold(words[0], commands[i].words) && !strings.EqualFold(words[0], hit.words)
			if strings.EqualFold(words[0], commands[i].words) {
				hit = &commands[i]
			}
		} else if len(w) > n {
			hit, n, vague = &commands[i], len(w), false
		}
	}
	return hit, n, vague
}

// Do runs a line. Everything typed is recorded.
func (c *CLI) Do(l string, now time.Time) Result {
	l = strings.TrimSpace(cut(l))
	if l == "" || l[0] == '!' {
		return Result{}
	}
	c.Sess.Log(event.Event{Kind: event.Command, Command: l, User: c.User, Host: c.Name, Data: map[string]any{"device": "switch", "tool": c.Tool, "mode": c.Prompt()}})
	l, pipe, piped := strings.Cut(l, "|")
	words := strings.Fields(l)
	if len(words) == 0 {
		return Result{Err: "Incomplete command"}
	}
	if words[0] == "?" || strings.HasSuffix(words[len(words)-1], "?") {
		return Result{Text: help(c, words)}
	}
	if len(c.section) > 0 {
		if r, ok := c.configure(words, now); ok {
			return r
		}
	}
	hit, n, vague := find(words)
	switch {
	case hit == nil && len(words) == 1 && slices.ContainsFunc(commands, func(x command) bool { return strings.HasPrefix(x.words, strings.ToLower(words[0])) }):
		return Result{Err: "Incomplete command"}
	case hit == nil:
		return Result{Err: "Invalid input"}
	case vague:
		return Result{Err: "Ambiguous command"}
	case hit.enable && !c.enabled:
		return Result{Err: "Invalid input (privileged mode required)"}
	}
	r := hit.do(c, words[n:], now)
	if piped && r.Err == "" {
		r = through(r, strings.TrimSpace(pipe))
	}
	return r
}

// help lists the commands that may follow.
func help(c *CLI, words []string) string {
	last := strings.TrimSuffix(words[len(words)-1], "?")
	words = words[:len(words)-1]
	seen := map[string]bool{}
	var l []string
	for _, x := range commands {
		w := strings.Fields(x.words)
		if len(w) <= len(words) || x.enable && !c.enabled || !slices.EqualFunc(w[:len(words)], words, strings.HasPrefix) || !strings.HasPrefix(w[len(words)], last) || seen[w[len(words)]] {
			continue
		}
		seen[w[len(words)]] = true
		l = append(l, "  "+w[len(words)]+"\n")
	}
	slices.Sort(l)
	return strings.Join(l, "")
}

// indented is the JSON of the command line, which has four blanks.
var indented = web.Format{Comma: ",", Colon: ": ", Indent: "    ", End: "\n"}

// through is what follows the pipe.
func through(r Result, pipe string) Result {
	verb, what, _ := strings.Cut(pipe, " ")
	what = strings.Trim(strings.TrimSpace(what), `"'`)
	switch {
	case verb == "json" && r.JSON != nil:
		return Result{Text: indented.JSON(r.JSON), JSON: r.JSON}
	case verb == "json":
		return Result{Err: "This is an unconverted command"}
	case strings.HasPrefix(verb, "no") || what == "":
		return r
	}
	re, err := rxsize.Compile("(?i)" + what)
	if err != nil {
		return Result{Err: "Invalid input"}
	}
	var out strings.Builder
	in := false
	for l := range strings.Lines(r.Text) {
		hit := re.MatchString(rxsize.Within(re, l))
		switch {
		case strings.HasPrefix("section", verb):
			if l[0] != ' ' {
				in = hit
			}
			hit = in
		case strings.HasPrefix("begin", verb):
			in = in || hit
			hit = in
		case strings.HasPrefix("exclude", verb):
			hit = !hit
		}
		if hit {
			out.WriteString(l)
		}
	}
	return Result{Text: out.String()}
}

// sections are the lines of a configuration that others stand under.
var sections = []string{"interface", "vlan", "router", "management", "ip access-list", "class-map", "policy-map", "mlag", "vrf", "aaa group", "event-handler", "daemon"}

// configure takes a line of the configuration. ok is false for one that is for the command line after all.
func (c *CLI) configure(words []string, _ time.Time) (r Result, ok bool) {
	l := strings.Join(words, " ")
	switch w := strings.ToLower(words[0]); w {
	case "end", "abort":
		c.section = nil
		return Result{JSON: web.O{}}, true
	case "exit":
		c.section = c.section[:len(c.section)-1]
		return Result{JSON: web.O{}}, true
	case "do", "show", "sh", "write", "wr", "copy", "bash", "reload":
		if w != "do" {
			return Result{}, false
		}
		n := c.section
		c.section = nil
		defer func() { c.section = n }()
		return c.Do(strings.Join(words[1:], " "), time.Now()), true
	}
	c.Sess.Log(event.Event{Kind: "device.config", Command: l, User: c.User, Host: c.Name, Data: map[string]any{"section": strings.TrimSpace(strings.Join(c.section, " "))}})
	switch {
	case words[0] == "hostname" && len(words) == 2:
		c.change(func(s *state) { s.Host = cut(words[1]) })
	case words[0] == "username" && len(words) > 2, words[0] == "no" && len(words) > 2 && words[1] == "username":
		c.account(words)
	case !strings.ContainsAny(l[:1], "abcdefghijklmnopqrstuvwxyz"):
		return Result{Err: "Invalid input"}, true
	case len(words[0]) > 2 && strings.HasPrefix("interface", strings.ToLower(words[0])) && len(words) > 1:
		c.section = append(c.section[:1], "interface "+full(words[1:]))
	case slices.ContainsFunc(sections, func(s string) bool { return strings.HasPrefix(l, s) }) && len(words) > 1:
		c.section = append(c.section[:1], l)
	default:
		at := cut(c.section[len(c.section)-1]) + "\t"
		not, off := strings.CutPrefix(l, "no ")
		if !off {
			not = "no " + l
		}
		c.change(func(s *state) { // the last word on it counts
			s.Lines = append(slices.DeleteFunc(s.Lines, func(x string) bool { return x == at+l || x == at+not }), at+l)
		})
	}
	return Result{JSON: web.O{}}, true
}

// account is "username NAME [privilege 15] [role ROLE] secret [0|5|sha512] PASSWORD", or the opposite.
func (c *CLI) account(words []string) {
	action, name := "create", words[1]
	if words[0] == "no" {
		action, name = "delete", words[2]
	}
	u := user{Name: cut(name), Role: "network-operator", Set: true}
	hashed := false
	for i, w := range words {
		switch {
		case i+1 >= len(words):
		case w == "role":
			u.Role = words[i+1]
		case w == "privilege" && words[i+1] == "15":
			u.Role = "network-admin"
		case w == "secret" || w == "password":
			hashed = words[i+1] == "5" || words[i+1] == "sha512"
			u.Pass = words[len(words)-1]
		}
	}
	u.Pass = cut(u.Pass)
	if u.Hash = u.Pass; !hashed && action != "delete" {
		u.Hash = unix.SHACrypt(context.Background(), u.Pass, "$6$", c.D.Machine.Seed.Hex("eos/salt/"+u.Name, 16))
	}
	c.change(func(s *state) {
		old := slices.IndexFunc(s.Users, func(x user) bool { return x.Name == u.Name })
		if old >= 0 {
			if action == "create" {
				action = "password"
			}
			s.Users = slices.Delete(s.Users, old, old+1)
		}
		if action != "delete" {
			s.Users = append(s.Users, u)
		}
	})
	data := map[string]any{"action": action, "via": "switch", "role": u.Role}
	if hashed {
		data["hashed"] = true
	}
	c.Sess.Log(event.Event{Kind: "persistence.account", User: u.Name, Password: u.Pass, Host: c.Name, Data: data})
}

func (c *CLI) copy(args []string, _ time.Time) Result {
	for _, a := range args {
		if _, _, ok := strings.Cut(a, "://"); ok || strings.HasPrefix(a, "scp:") || strings.HasPrefix(a, "tftp:") {
			c.Sess.Log(event.Event{Kind: event.Download, URL: a, User: c.User, Host: c.Name, Data: map[string]any{"tool": "eos copy", "outcome": "timed out"}})
			return Result{Err: "Error copying " + args[0] + " to " + args[len(args)-1] + " (Connection timed out)"}
		}
	}
	return Result{Text: "Copy completed successfully.\n", JSON: web.O{"messages", web.A{"Copy completed successfully."}}}
}

// reload takes the switch down. The machine keeps its network by the other one.
func (c *CLI) reload(_ []string, now time.Time) Result {
	c.Sess.Log(event.Event{Kind: "system.power", Command: "reload", User: c.User, Host: c.Name, Data: map[string]any{"device": "switch"}})
	c.change(func(s *state) { s.Started = now.Add(4 * time.Minute).Unix() })
	return Result{Text: "\nBroadcast message from root@" + c.state().Host + " (" + now.UTC().Format("Mon Jan _2 15:04:05 2006") + "):\n\nThe system is going down for reboot NOW!\n", JSON: web.O{}, Gone: true}
}

// bash is the way to the Linux below, of which there is only what somebody looks at first.
func (c *CLI) bash(args []string, now time.Time) Result {
	l := strings.Join(args, " ")
	if len(args) > 1 && args[0] == "timeout" {
		l = strings.Join(args[2:], " ")
	}
	l = strings.TrimPrefix(strings.TrimPrefix(l, "sudo "), "-c ")
	switch strings.Trim(l, `"' `) {
	case "":
		return Result{Err: "Error: bash is disabled by command authorization"}
	case "id", "whoami":
		return Result{Text: map[bool]string{true: c.User + "\n", false: "uid=1000(" + c.User + ") gid=88(eosadmin) groups=88(eosadmin)\n"}[strings.Contains(l, "whoami")]}
	case "uname -a":
		return Result{Text: "Linux " + c.state().Host + " 4.19.142.Ar-" + strings.Split(c.Build, "-")[1] + " #1 SMP PREEMPT " + c.up().AddDate(-1, 0, 0).UTC().Format("Mon Jan _2 15:04:05 UTC 2006") + " x86_64 x86_64 x86_64 GNU/Linux\n"}
	case "hostname":
		return Result{Text: c.state().Host + "\n"}
	case "date":
		return Result{Text: now.UTC().Format("Mon Jan _2 15:04:05 UTC 2006") + "\n"}
	case "pwd":
		return Result{Text: "/home/" + c.User + "\n"}
	}
	return Result{Err: "Authorization denied for command 'bash " + l + "'"}
}

func (c *CLI) ping(args []string, now time.Time) Result {
	if len(args) == 0 {
		return Result{Err: "Incomplete command"}
	}
	var a netip.Addr
	for _, x := range args { // it may be behind the name of a VRF, or before how often
		if at, err := netip.ParseAddr(x); err == nil && !a.IsValid() {
			a = at
		}
	}
	if !a.IsValid() {
		return Result{Err: "Invalid input"}
	}
	near := slices.ContainsFunc(c.arps(), func(x neighbour) bool { return x.at == a })
	out := fmt.Sprintf("PING %s (%s) 72(100) bytes of data.\n", a, a)
	if !near {
		return Result{Text: out + fmt.Sprintf("\n--- %s ping statistics ---\n5 packets transmitted, 0 received, 100%% packet loss, time 41ms\n\n", a)}
	}
	var took []int
	total := 0
	for i := range 5 {
		took = append(took, 60+c.D.Machine.Seed.Int(fmt.Sprint("eos/ping", a, i, now.Unix()), 160))
		total += took[i]
		out += fmt.Sprintf("80 bytes from %s: icmp_seq=%d ttl=64 time=0.%03d ms\n", a, i+1, took[i])
	}
	avg, spread := total/5, 0.0
	for _, x := range took {
		spread += float64((x - avg) * (x - avg))
	}
	return Result{Text: out + fmt.Sprintf("\n--- %s ping statistics ---\n5 packets transmitted, 5 received, 0%% packet loss, time 1ms\nrtt min/avg/max/mdev = 0.%03d/0.%03d/0.%03d/0.%03d ms, ipg/ewma 0.%03d/0.%03d ms\n\n", a, slices.Min(took), avg, slices.Max(took), int(math.Sqrt(spread/5)), avg+140, (took[0]*7+avg)/8)}
}
