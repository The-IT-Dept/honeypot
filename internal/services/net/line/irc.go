package line

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
)

type irc struct {
	d          svc.Deps
	ping, pong time.Duration // PingTimeout and PongTimeout
	// What somebody set in ngircd.conf: how long a name may be, how many channels one may join, and the channel that is
	// always there with what is said over it.
	nick, joins    int
	channel, topic string
	motd           string
}

// NewIRC makes the IRC service, posing as ngIRCd. It has no options. What is said in a channel is recorded and heard by
// nobody.
func NewIRC(d svc.Deps) (any, error) {
	m := d.Machine
	served := world.Served(m)
	number := func(label string, l ...string) int { n, _ := strconv.Atoi(m.Pick(label, l...)); return n }
	return &irc{d: d, ping: 120 * time.Second, pong: 20 * time.Second, nick: number("irc/nick", "16", "20", "24", "30", "31", "32"), joins: number("irc/joins", "10", "20", "25", "30", "50", "100"),
		channel: m.Pick("irc/channel", "#ops", "#gpu", "#cluster", "#infra", "#mlops", "#oncall", "#alerts", "#hpc", "#training", "#general", "#compute"),
		topic: m.Pick("irc/topic", served+" is back up", "scheduler: ask before you drain", "down for firmware on Friday", "no secrets in here please", "queue is long, be nice", "new image on all nodes", "who broke the build", "storage at 80%, clean up",
			served+" moved to port 8000", "on call: see the wiki"),
		motd: m.Pick("irc/motd", "Authorised users only.", "Internal chat of "+m.Domain+".", "Welcome. Be nice.", "Bots go to their own channel.", "This server is for staff of "+m.Domain+".", "Logs are kept for 30 days.", "Questions? Ask in the channel.", "Hello from "+m.Hostname+".")}, wire.Options(d, "irc")
}

var ircVersion = "ngircd-" + world.NgIRCd.Version

type ircConn struct {
	*irc
	c          *svc.Conn
	nick, user string
	pass       string
	in         bool
	joined     []string
	begun      time.Time
	got, sent  int
}

func (s *irc) Serve(ctx context.Context, c *svc.Conn) {
	x := &ircConn{irc: s, c: c, begun: time.Now()}
	r := wire.NewReader(c)
	defer r.Release()
	asked := false // whether it is still there
	for n := 0; ctx.Err() == nil; n++ {
		if x.in && !asked {
			c.SetIdle(s.ping)
		} else { // who has not registered is not asked, and has no longer than an answer may take
			c.SetIdle(s.pong)
		}
		l, err := r.Line(2048)
		if late := net.Error(nil); l == "" && errors.As(err, &late) && late.Timeout() && x.in {
			if asked {
				x.say("ERROR :Ping timeout")
				return
			}
			if asked = true; !x.say("PING :%s", x.d.Machine.FQDN()) {
				return
			}
			continue
		}
		asked, x.got = false, x.got+len(l)+2
		if err != nil {
			wire.Payload(c.Sess, []byte(l), "no line")
			return
		}
		if g := wire.Guess([]byte(l + "\r\n")); g != "" && n == 0 {
			wire.Payload(c.Sess, append([]byte(l+"\r\n"), r.Rest()...), "another protocol")
			return
		}
		if l = strings.TrimSpace(l); l == "" {
			continue
		}
		if !x.command(l) {
			return
		}
	}
}

func (x *ircConn) say(f string, a ...any) bool {
	n, err := io.WriteString(x.c, fmt.Sprintf(f, a...)+"\r\n")
	x.sent += n
	return err == nil
}

// num sends a numbered reply.
func (x *ircConn) num(code int, text string) bool {
	nick := x.nick
	if nick == "" {
		nick = "*"
	}
	return x.say(":%s %03d %s %s", x.d.Machine.FQDN(), code, nick, text)
}

// words splits a command. The last word may have spaces if it starts with a colon.
func words(l string) (w []string) {
	if strings.HasPrefix(l, ":") {
		_, l, _ = strings.Cut(l, " ")
	}
	head, tail, long := strings.Cut(l, " :")
	w = strings.Fields(head)
	if len(w) > 15 {
		w = w[:15]
	}
	if long {
		w = append(w, tail)
	}
	return w
}

func (x *ircConn) command(l string) bool {
	w := words(l)
	if len(w) == 0 {
		return true
	}
	verb := strings.ToUpper(w[0])
	arg := func(i int) string {
		if i < len(w) {
			return wire.OneLine(w[i], 400)
		}
		return ""
	}
	if verb != "PASS" {
		wire.Command(x.c.Sess, l)
	}
	switch verb {
	case "PASS":
		x.pass = arg(1)
		return true
	case "CAP":
		if strings.EqualFold(arg(1), "LS") {
			return x.say(":%s CAP * LS :multi-prefix", x.d.Machine.FQDN())
		}
		return true
	case "PING":
		return x.say(":%s PONG %s :%s", x.d.Machine.FQDN(), x.d.Machine.FQDN(), arg(1))
	case "PONG":
		return true
	case "QUIT":
		if x.in {
			x.say(":%s NOTICE %s :Connection statistics: client %.1f kb, server %.1f kb.", x.d.Machine.FQDN(), x.nick, float64(x.got)/1024, float64(x.sent)/1024)
		}
		x.say("ERROR :Closing connection")
		return false
	case "NICK":
		n := arg(1)
		if len(n) > x.irc.nick {
			return x.num(432, fmt.Sprintf("%s :Nickname too long, max. %d characters", n, x.irc.nick))
		}
		if n == "" || strings.ContainsAny(n, " :@!#") {
			return x.num(432, n+" :Erroneous nickname")
		}
		if x.in && !x.say(":%s!~%s@%s NICK :%s", x.nick, x.user, x.c.Sess.Src.Addr(), n) {
			return false
		}
		x.nick = n
		return x.welcome()
	case "USER":
		if x.in {
			return x.num(462, ":Connection already registered")
		}
		if len(w) < 5 {
			return x.num(461, "USER :Syntax error")
		}
		x.user = arg(1)
		return x.welcome()
	}
	if !x.in {
		return x.num(451, ":Connection not registered")
	}
	me := func() string { return fmt.Sprintf(":%s!~%s@%s", x.nick, x.user, x.c.Sess.Src.Addr()) }
	switch verb {
	case "JOIN":
		for _, ch := range strings.SplitN(arg(1), ",", 10) {
			if !strings.HasPrefix(ch, "#") || len(ch) > 50 || strings.Contains(ch, " ") || len(x.joined) >= x.joins {
				if !x.num(403, wire.OneLine(ch, 50)+" :No such channel") {
					return false
				}
				continue
			}
			if !slices.Contains(x.joined, ch) {
				x.joined = append(x.joined, ch)
			}
			if !x.say("%s JOIN :%s", me(), ch) || ch == x.channel && !x.num(332, ch+" :"+x.topic) || !x.num(353, "= "+ch+" :@"+x.nick) || !x.num(366, ch+" :End of NAMES list") {
				return false
			}
		}
		return true
	case "PART":
		x.joined = slices.DeleteFunc(x.joined, func(c string) bool { return c == arg(1) })
		return x.say("%s PART %s :", me(), arg(1))
	case "PRIVMSG", "NOTICE":
		if slices.Contains(x.joined, arg(1)) || verb == "NOTICE" {
			return true
		}
		return x.num(401, arg(1)+" :No such nick or channel name")
	case "LIST":
		x.num(321, "Channel :Users  Name")
		for _, c := range x.joined {
			if c != x.channel {
				x.num(322, c+" 1 :")
			}
		}
		n := 0
		if slices.Contains(x.joined, x.channel) {
			n = 1
		}
		return x.num(322, fmt.Sprintf("%s %d :%s", x.channel, n, x.topic)) && x.num(322, "&SERVER 0 :Server Messages") && x.num(323, ":End of LIST")
	case "TOPIC":
		if arg(1) == x.channel {
			return x.num(332, x.channel+" :"+x.topic)
		}
		return x.num(331, arg(1)+" :No topic is set")
	case "LUSERS":
		return x.users()
	case "MODE":
		if strings.HasPrefix(arg(1), "#") {
			return x.num(324, arg(1)+" +") && x.num(329, fmt.Sprintf("%s %d", arg(1), x.begun.Unix()))
		}
		return x.num(221, "+")
	case "WHO":
		if slices.Contains(x.joined, arg(1)) && !x.num(352, fmt.Sprintf("%s ~%s %s %s %s H@ :0 %[2]s", arg(1), x.user, x.c.Sess.Src.Addr(), x.d.Machine.FQDN(), x.nick)) {
			return false
		}
		return x.num(315, arg(1)+" :End of WHO list")
	case "MOTD":
		return x.today()
	case "OPER":
		wire.Login(x.c.Sess, arg(1), arg(2), false, "method", "OPER")
		return x.num(464, ":Invalid password")
	}
	return x.num(421, wire.OneLine(verb, 50)+" :Unknown command")
}

// welcome lets the client in when it has given both names.
func (x *ircConn) welcome() bool {
	if x.in || x.nick == "" || x.user == "" {
		return true
	}
	x.in = true
	wire.Login(x.c.Sess, x.nick, x.pass, true, "method", "IRC", "user", x.user)
	m := x.d.Seen(x.c.Sess.Src.Addr()).Machine
	host := m.FQDN()
	return x.num(1, fmt.Sprintf(":Welcome to the Internet Relay Network %s!~%s@%s", x.nick, x.user, x.c.Sess.Src.Addr())) &&
		x.num(2, fmt.Sprintf(":Your host is %s, running version %s (x86_64/pc/linux-gnu)", host, ircVersion)) &&
		x.num(3, ":This server has been started "+m.Boot.Add(70*time.Second).UTC().Format("Mon Jan 02 2006 at 15:04:05 (UTC)")) &&
		x.num(4, host+" "+ircVersion+" abBcCFiIoqrRswx abehiIklmMnoOPqQrRstvVz") &&
		x.num(5, "RFC2812 IRCD=ngIRCd CHARSET=UTF-8 CASEMAPPING=ascii PREFIX=(qaohv)~&@%+ CHANTYPES=#&+ CHANMODES=beI,k,l,imMnOPQRstVz CHANLIMIT=#&+:"+strconv.Itoa(x.joins)+" :are supported on this server") &&
		x.num(5, "CHANNELLEN=50 NICKLEN="+strconv.Itoa(x.irc.nick)+" TOPICLEN=490 AWAYLEN=127 KICKLEN=400 MODES=5 MAXLIST=beI:50 EXCEPTS=e INVEX=I PENALTY FNC :are supported on this server") &&
		x.users() && x.today()
}

// users tells how many there are, and today the message of the day.
func (x *ircConn) users() bool {
	m := x.d.Seen(x.c.Sess.Src.Addr()).Machine
	most := 3 + m.Seed.Int("irc/most", 40)
	since := time.Since(m.Boot).Seconds()
	return x.num(251, ":There are 1 users and 0 services on 1 servers") && x.num(254, strconv.Itoa(2+len(x.joined))+" :channels formed") && x.num(255, ":I have 1 users, 0 services and 0 servers") &&
		x.num(265, fmt.Sprintf("1 %d :Current local users: 1, Max: %[1]d", most)) && x.num(266, fmt.Sprintf("1 %d :Current global users: 1, Max: %[1]d", most)) &&
		x.num(250, fmt.Sprintf(":Highest connection count: %d (%d connections received)", most+m.Seed.Int("irc/more", 9), most+int(m.Story.Rate("irc/seen", 1.0/700)*m.Story.Grown("irc/seen", since))))
}

func (x *ircConn) today() bool {
	return x.num(375, ":- "+x.d.Machine.FQDN()+" message of the day") && x.num(372, ":- "+x.motd) && x.num(376, ":End of MOTD command")
}
