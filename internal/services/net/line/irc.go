package line

import (
	"context"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
)

type irc struct {
	d svc.Deps
}

// NewIRC makes the IRC service, posing as ngIRCd. It has no options. What is said in a channel is recorded and heard by
// nobody.
func NewIRC(d svc.Deps) (any, error) { return &irc{d}, wire.Options(d, "irc") }

const ircVersion = "ngircd-26.1"

type ircConn struct {
	*irc
	c          *svc.Conn
	nick, user string
	pass       string
	in         bool
	joined     []string
}

func (s *irc) Serve(ctx context.Context, c *svc.Conn) {
	x := &ircConn{irc: s, c: c}
	r := wire.NewReader(c)
	defer r.Release()
	c.SetIdle(5 * time.Minute)
	for n := 0; ctx.Err() == nil; n++ {
		l, err := r.Line(2048)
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
	_, err := io.WriteString(x.c, fmt.Sprintf(f, a...)+"\r\n")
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
		x.say("ERROR :Closing connection")
		return false
	case "NICK":
		n := arg(1)
		if n == "" || len(n) > 32 || strings.ContainsAny(n, " :@!#") {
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
			if !strings.HasPrefix(ch, "#") || len(ch) > 50 || strings.Contains(ch, " ") || len(x.joined) >= 20 {
				if !x.num(403, wire.OneLine(ch, 50)+" :No such channel") {
					return false
				}
				continue
			}
			if !slices.Contains(x.joined, ch) {
				x.joined = append(x.joined, ch)
			}
			if !x.say("%s JOIN :%s", me(), ch) || !x.num(353, "= "+ch+" :@"+x.nick) || !x.num(366, ch+" :End of NAMES list") {
				return false
			}
		}
		return true
	case "PART":
		x.joined = slices.DeleteFunc(x.joined, func(c string) bool { return c == arg(1) })
		return x.say("%s PART %s :%s", me(), arg(1), x.nick)
	case "PRIVMSG", "NOTICE":
		if slices.Contains(x.joined, arg(1)) || verb == "NOTICE" {
			return true
		}
		return x.num(401, arg(1)+" :No such nick or channel name")
	case "LIST":
		return x.num(322, "#gpu-ops 0 :"+world.Served(x.d.Machine)+" is back up") && x.num(323, ":End of LIST")
	case "MODE":
		if strings.HasPrefix(arg(1), "#") {
			return x.num(324, arg(1)+" +nt")
		}
		return x.num(221, "+i")
	case "WHO":
		return x.num(315, arg(1)+" :End of WHO list")
	case "MOTD":
		return x.num(422, ":MOTD file is missing")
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
	m := x.d.Machine
	host := m.FQDN()
	return x.num(1, fmt.Sprintf(":Welcome to the Internet Relay Network %s!~%s@%s", x.nick, x.user, x.c.Sess.Src.Addr())) &&
		x.num(2, fmt.Sprintf(":Your host is %s, running version %s (x86_64/pc/linux-gnu)", host, ircVersion)) &&
		x.num(3, ":This server has been started "+m.Boot.Add(70*time.Second).UTC().Format("Mon Jan 02 2006 at 15:04:05 (UTC)")) &&
		x.num(4, host+" "+ircVersion+" abBcCFiIoqrRswx abehiIklmMnoOPqQrRstvVz") &&
		x.num(5, "RFC2812 IRCD=ngIRCd CHARSET=UTF-8 CASEMAPPING=ascii PREFIX=(qaohv)~&@%+ CHANTYPES=# CHANLIMIT=#:20 NICKLEN=32 CHANNELLEN=50 :are supported on this server") &&
		x.num(251, ":There are 1 users and 0 services on 1 servers") && x.num(422, ":MOTD file is missing")
}
