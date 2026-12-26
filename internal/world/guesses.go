package world

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"fmt"
	"io/fs"
	"iter"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// strangers is where the logs say that attackers come from. An address in a log is an accusation, and what an intruder
// reads here must point at nobody. So these are blocks that a regional registry holds back ("reserved" in its public
// statistics: given to no one) and that no network announces, both looked up in December 2026. They read like any
// other address, unlike the ranges for documentation, and there is nobody behind them to blame, scan or hit back at.
var strangers = strings.Fields(`196.160.0.0/13 165.52.0.0/14 151.216.0.0/15 107.168.0.0/15 41.88.0.0/16 222.123.0.0/16 168.211.0.0/16 161.125.0.0/16
	160.255.0.0/16 160.184.0.0/16 155.255.0.0/16 155.11.0.0/16 146.62.0.0/16 146.58.0.0/16 137.35.0.0/16 129.23.0.0/16 117.47.0.0/16 103.128.0.0/16 102.183.0.0/16
	82.128.0.0/17 154.114.128.0/17 124.157.128.0/17 105.179.128.0/17 105.178.128.0/17 81.4.0.0/18 45.220.64.0/18 207.201.64.0/18 197.220.192.0/18 197.158.128.0/18
	165.90.128.0/18 154.117.0.0/18 149.126.192.0/18 69.1.64.0/19 23.227.0.0/19 223.25.192.0/19 213.247.0.0/19 213.150.96.0/19 212.122.224.0/19 206.72.160.0/19
	199.241.64.0/19 198.186.32.0/19 98.143.160.0/20 92.62.208.0/20 80.243.128.0/20 74.85.192.0/20 64.37.32.0/20 45.220.32.0/20 217.78.64.0/20 203.9.224.0/20
	203.14.128.0/20 199.200.32.0/20 194.56.128.0/20 164.160.160.0/20 156.0.112.0/20 129.205.80.0/20 122.248.0.0/20 204.109.0.0/21 93.189.208.0/21 89.207.0.0/21
	89.107.40.0/21 81.26.64.0/21 74.122.80.0/21 59.191.232.0/21 5.249.168.0/21 5.134.16.0/21 208.90.200.0/21 208.89.152.0/21 205.173.232.0/21 202.84.64.0/21 200.229.136.0/21`)

// Stranger picks the address of an attacker that this install has seen. Each install knows some of the blocks only.
func Stranger(m *identity.Machine, r *rand.Rand) netip.Addr {
	p := netip.MustParsePrefix(strangers[(m.Seed.Int("strangers", len(strangers))+r.IntN(24))%len(strangers)])
	b := p.Addr().As4()
	n := binary.BigEndian.Uint32(b[:]) + uint32(r.IntN(1<<(32-p.Bits()))) //nolint:gosec // a block is at most a /13
	n = n&^0xff | uint32(1+r.IntN(254))                                   //nolint:gosec // below 255
	binary.BigEndian.PutUint32(b[:], n)
	return netip.AddrFrom4(b)
}

// Guess is a stranger's failed login.
type Guess struct {
	At     time.Time
	User   string
	From   netip.Addr
	Port   int
	PID    int
	Known  bool // the machine has the user
	Hangup bool // the client left without a word
}

// The names that bots try, as often as they are tried.
var guessed = strings.Fields(`root root root root root root root root root root root root admin admin admin ubuntu ubuntu test test user user oracle postgres git guest ftpuser hadoop deploy pi
	ubnt support nginx mysql redis jenkins dev developer steam minecraft solana sol node validator elastic es ollama gpu nvidia dgx ray slurm centos debian ec2-user docker www ansible zabbix`)

// Guesses are the failed logins by strangers from since to now, oldest first: a few bots an hour that each go through a
// list. They depend only on the time, so two reads agree. There are none where the network cannot reach SSH.
func Guesses(m *identity.Machine, since, now time.Time) (out []Guess) {
	if p := exposed.Load(); p != nil && !p.has("ssh") || m.Role != "" {
		return nil
	}
	if since.Before(m.First) {
		since = m.First
	}
	known := map[string]bool{}
	for _, a := range Accounts(m) {
		known[a.Name] = true
	}
	for t := since.Add(-time.Hour).Truncate(time.Hour); !t.After(now); t = t.Add(time.Hour) { // one that began earlier may go on
		r := m.Seed.Rand(fmt.Sprint("guess/", t.Unix()))
		for range r.IntN(4) {
			at := t.Add(time.Duration(r.IntN(3600_000)) * time.Millisecond)
			from, one, step := Stranger(m, r), guessed[r.IntN(len(guessed))], 2000+r.IntN(20000)
			pid := 0
			for range 1 + r.IntN(10) {
				g := Guess{At: at.Add(time.Duration(r.IntN(900_000)) * time.Microsecond), User: one, From: from, Port: 32768 + r.IntN(28000), Hangup: r.IntN(3) == 0}
				if r.IntN(3) > 0 {
					g.User = guessed[r.IntN(len(guessed))]
				}
				g.Known, g.PID = known[g.User], max(telemetry.PIDAt(m, g.At), pid+3)
				pid = g.PID
				if !g.At.Before(since) && !g.At.After(now) {
					out = append(out, g)
				}
				at = at.Add(time.Duration(step+r.IntN(3000)) * time.Millisecond)
			}
		}
	}
	slices.SortStableFunc(out, func(a, b Guess) int { return a.At.Compare(b.At) })
	return out
}

// lines is what sshd writes about a guess.
func (g Guess) lines() (l []LogLine) {
	add := func(after time.Duration, f string, a ...any) {
		l = append(l, LogLine{At: g.At.Add(after), Unit: "ssh", Prog: "sshd", PID: g.PID, Text: fmt.Sprintf(f, a...)})
	}
	const ms = time.Millisecond
	who, end := g.User, "authenticating user "+g.User
	if !g.Known {
		who, end = "invalid user "+g.User, "invalid user "+g.User
		add(-2100*ms, "Invalid user %s from %s port %d", g.User, g.From, g.Port)
		add(-2010*ms, "pam_unix(sshd:auth): check pass; user unknown")
	}
	add(-2000*ms, "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=%s%s", g.From, pick(g.Known, "  user="+g.User, ""))
	add(0, "Failed password for %s from %s port %d ssh2", who, g.From, g.Port)
	if g.Hangup {
		add(620*ms, "Connection closed by %s %s port %d [preauth]", end, g.From, g.Port)
	} else {
		add(410*ms, "Received disconnect from %s port %d:11: Bye Bye [preauth]", g.From, g.Port)
		add(411*ms, "Disconnected from %s %s port %d [preauth]", end, g.From, g.Port)
	}
	return l
}

// The kinds of utmp record used here.
const (
	bootTime  = 2
	loginWait = 6
	loggedIn  = 7
	loggedOut = 8
	runLevel  = 1
)

// utmp is a record of utmp, wtmp or btmp.
func utmp(kind, pid int, line, id, user, host string, at time.Time) []byte {
	b := make([]byte, 384)
	le := binary.LittleEndian
	le.PutUint16(b, uint16(kind))    //nolint:gosec // one of the above
	le.PutUint32(b[4:], uint32(pid)) //nolint:gosec // below 1<<22
	copy(b[8:40], line)
	copy(b[40:44], id)
	copy(b[44:76], user)
	copy(b[76:332], host)
	le.PutUint32(b[340:], uint32(at.Unix()))            //nolint:gosec // until 2106
	le.PutUint32(b[344:], uint32(at.Nanosecond()/1000)) //nolint:gosec // below a million
	if a, err := netip.ParseAddr(host); err == nil && a.Is4() {
		x := a.As4()
		copy(b[348:], x[:])
	}
	return b
}

// BtmpBegins is when btmp was last rotated: the start of the month, as logrotate has it. wtmp never grew to the megabyte
// that it needs for that.
func BtmpBegins(m *identity.Machine, now time.Time) time.Time {
	y, mon, _ := now.UTC().Date()
	return later(time.Date(y, mon, 1, 0, 0, 3, 0, time.UTC), m.First)
}

func later(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// Failures are the entries of btmp, newest first: strangers' guesses, and the slips of people inside.
func Failures(m *identity.Machine, now time.Time) []Login {
	from := BtmpBegins(m, now)
	var l []Login
	for _, g := range Guesses(m, from, now) {
		l = append(l, Login{g.User, "ssh:notty", g.From.String(), g.At, g.At})
	}
	for _, x := range Slips(m, now) {
		if x.In.After(from) {
			l = append(l, x)
		}
	}
	slices.SortStableFunc(l, func(a, b Login) int { return b.In.Compare(a.In) })
	return l
}

// btmp, wtmp and lastlog are the files that lastb, last and lastlog read.
func btmp(m *identity.Machine, now time.Time) []byte {
	var o bytes.Buffer
	for _, x := range slices.Backward(Failures(m, now)) {
		o.Write(utmp(loginWait, telemetry.PIDAt(m, x.In), x.TTY, "", x.User, x.From, x.In))
	}
	return o.Bytes()
}

func wtmp(m *identity.Machine, now time.Time) []byte {
	type rec struct {
		at time.Time
		b  []byte
	}
	var l []rec
	add := func(kind, pid int, line, id, user, host string, at time.Time) {
		if !at.After(now) {
			l = append(l, rec{at, utmp(kind, pid, line, id, user, host, at)})
		}
	}
	boots := []time.Time{m.First}
	if m.Again() {
		add(runLevel, 0, "~", "~~", "shutdown", m.Versions.Kernel, m.Boot.Add(-RestartTook))
		boots = append(boots, m.Boot)
	}
	for _, at := range boots {
		add(bootTime, 0, "~", "~~", "reboot", m.Versions.Kernel, at)
		add(runLevel, '5', "~", "~~", "runlevel", m.Versions.Kernel, at.Add(48*time.Second))
	}
	for _, x := range History(m, now) {
		pid := telemetry.PIDAt(m, x.In)
		add(loggedIn, pid, x.TTY, strings.TrimPrefix(x.TTY, "pts/"), x.User, x.From, x.In)
		add(loggedOut, pid, x.TTY, "", "", "", x.Out)
	}
	slices.SortStableFunc(l, func(a, b rec) int { return a.at.Compare(b.at) })
	var o bytes.Buffer
	for _, x := range l {
		o.Write(x.b)
	}
	return o.Bytes()
}

func lastlog(m *identity.Machine, now time.Time) []byte {
	b := make([]byte, lastlogSize*1003)
	for _, x := range slices.Backward(History(m, now)) {
		for _, a := range Accounts(m) {
			if a.Name != x.User || a.UID > 1002 {
				continue
			}
			lastlogEntry(b[a.UID*lastlogSize:][:lastlogSize], x)
		}
	}
	return b
}

// Entry is a login of a visitor's, for the files that hold those of everybody.
type Entry struct {
	Login
	UID, PID int
	Failed   bool
}

// Records are the files in which logins are kept, with what each says once a visitor's are in it.
var Records = map[string]func(was []byte, l []Entry) []byte{
	"/var/log/wtmp": func(was []byte, l []Entry) []byte {
		return entered(was, l, func(x Entry) (out []byte) {
			if x.Failed || x.TTY == "" {
				return nil
			}
			id := strings.TrimPrefix(x.TTY, "pts/")
			if out = utmp(loggedIn, x.PID, x.TTY, id, x.User, x.From, x.In); !x.Out.IsZero() {
				out = append(out, utmp(loggedOut, x.PID, x.TTY, "", "", "", x.Out)...)
			}
			return out
		})
	},
	"/var/log/btmp": func(was []byte, l []Entry) []byte {
		return entered(was, l, func(x Entry) []byte {
			if !x.Failed {
				return nil
			}
			return utmp(loginWait, x.PID, x.TTY, "", x.User, x.From, x.In)
		})
	},
	"/run/utmp": func(was []byte, l []Entry) []byte {
		return entered(was, l, func(x Entry) []byte {
			if x.Failed || x.TTY == "" || !x.Out.IsZero() {
				return nil
			}
			return utmp(loggedIn, x.PID, x.TTY, strings.TrimPrefix(x.TTY, "pts/"), x.User, x.From, x.In)
		})
	},
	"/run/motd.dynamic": func(was []byte, l []Entry) []byte {
		n := -1 // the one it greets is not counted yet
		for _, x := range l {
			if !x.Failed && x.TTY != "" && x.Out.IsZero() {
				n++
			}
		}
		const none = "Users logged in:        "
		return bytes.Replace(was, []byte(none+"0"), []byte(none+strconv.Itoa(max(n, 0))), 1)
	},
	"/var/log/lastlog": func(was []byte, l []Entry) []byte {
		b := bytes.Clone(was)
		for _, x := range l {
			if x.Failed || x.TTY == "" || x.UID < 0 || x.UID > 5000 {
				continue
			}
			if n := (x.UID + 1) * lastlogSize; n > len(b) {
				b = append(b, make([]byte, n-len(b))...)
			}
			lastlogEntry(b[x.UID*lastlogSize:][:lastlogSize], x.Login)
		}
		return b
	},
}

// entered puts entries where they belong by their time among those that were there.
func entered(was []byte, l []Entry, f func(Entry) []byte) []byte {
	const size = 384
	b := bytes.Clone(was)
	for _, x := range l {
		b = append(b, f(x)...)
	}
	n := len(b) / size
	at := func(r []byte) int64 {
		return int64(binary.LittleEndian.Uint32(r[340:]))*1e6 + int64(binary.LittleEndian.Uint32(r[344:]))
	}
	recs := make([][]byte, n)
	for i := range recs {
		recs[i] = b[i*size:][:size]
	}
	slices.SortStableFunc(recs, func(a, b []byte) int { return cmp.Compare(at(a), at(b)) })
	return bytes.Join(recs, nil)
}

const lastlogSize = 4 + 32 + 256

func lastlogEntry(r []byte, x Login) {
	clear(r)
	binary.LittleEndian.PutUint32(r, uint32(x.In.Unix())) //nolint:gosec // until 2106
	copy(r[4:], x.TTY)
	copy(r[36:], x.From)
}

func (b *builder) records() {
	m := b.m
	last := func(l []Login) time.Time {
		if len(l) > 0 {
			return l[0].In
		}
		return m.Boot
	}
	for _, x := range []struct {
		path  string
		mode  fs.FileMode
		gen   func(*identity.Machine, time.Time) []byte
		wrote func(now time.Time) time.Time
	}{
		{"/var/log/btmp", 0o660, btmp, func(now time.Time) time.Time { return last(Failures(m, now)) }},
		{"/var/log/wtmp", 0o664, wtmp, func(now time.Time) time.Time { return later(m.Boot, History(m, now)[0].Out) }},
		{"/var/log/lastlog", 0o664, lastlog, func(now time.Time) time.Time { return History(m, now)[0].In }},
	} {
		b.t.Add(x.path, &vfs.Node{Mode: x.mode, GID: 43, MTime: m.Boot, Gen: func(now time.Time) []byte { return x.gen(m, now) }, Wrote: x.wrote, Size: vfs.Measured})
	}
	b.t.Add("/var/log/faillog", &vfs.Node{Mode: 0o644, MTime: m.Boot, Size: 32 * 1003, Rest: vfs.Zeros})
	b.t.Add("/run/utmp", &vfs.Node{Mode: 0o664, GID: 43, MTime: m.Boot, Data: b.utmpNow(m)})
}

// utmpNow is utmp as it is with nobody logged in.
func (b *builder) utmpNow(m *identity.Machine) []byte {
	u := append(utmp(bootTime, 0, "~", "~~", "reboot", m.Versions.Kernel, m.Boot), utmp(runLevel, '5', "~", "~~", "runlevel", m.Versions.Kernel, m.Boot.Add(48*time.Second))...)
	for i, tty := range []string{"tty1", "ttyS0"} {
		u = append(u, utmp(loginWait, b.pidOf("cron")+7+i, tty, tty[3:], "LOGIN", "", m.Boot.Add(41*time.Second))...)
	}
	return u
}

// asked is what strangers want of a web server and it does not have: of the bait nothing is here, for that they would get.
var asked = [][3]string{{"GET / HTTP/1.1", "200", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"}, {"GET /.vscode/settings.json HTTP/1.1", "404", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"},
	{"GET /.svn/entries HTTP/1.1", "404", "python-requests/2.32.3"}, {"GET /ads.txt HTTP/1.1", "404", "-"}, {"GET /favicon.ico HTTP/1.1", "404", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36"}, {"GET / HTTP/1.0", "200", "-"}, {"GET /boaform/admin/formLogin HTTP/1.1", "404", "Mozilla/5.0"},
	{"POST /cgi-bin/.%2e/.%2e/.%2e/.%2e/.%2e/.%2e/.%2e/.%2e/.%2e/.%2e/bin/sh HTTP/1.1", "400", "-"}, {"GET /lib/phpunit/Util/PHP/eval-stdin.php HTTP/1.1", "404", "libredtail-http"}, {"GET /hudson HTTP/1.1", "404", "Go-http-client/1.1"}, {"HEAD / HTTP/1.1", "200", "curl/8.5.0"}, {"GET /geoip/ HTTP/1.1", "404", "Mozilla/5.0 zgrab/0.x"}}

// caller is a visit of a stranger's to the web server.
type caller struct {
	from netip.Addr
	at   time.Time
	what [3]string // of asked
	more int       // for what a log says besides
}

// callers are the visits from since to now.
func callers(m *identity.Machine, since, now time.Time) iter.Seq[caller] {
	return func(yield func(caller) bool) {
		for t := since; !t.After(now); t = t.Add(time.Hour) {
			r := m.Seed.Rand(fmt.Sprint("visit/", t.Unix()))
			at := t
			for range 2 + r.IntN(7) {
				at = at.Add(time.Duration(r.IntN(700)) * time.Second)
				x := asked[r.IntN(len(asked))]
				if !at.After(now) && !yield(caller{Stranger(m, r), at, x, int(at.Unix()*7919%10_000_019) + len(x[2])}) {
					return
				}
			}
		}
	}
}

// visits is nginx's access log from since to now.
func visits(m *identity.Machine, since, now time.Time) []byte {
	var o strings.Builder
	for v := range callers(m, since, now) {
		x := v.what
		if x[1] == "200" { // as the front page answers
			x[1] = strconv.Itoa(WebFront(m))
		}
		fmt.Fprintf(&o, "%s - - [%s] \"%s\" %s %d \"-\" \"%s\"\n", v.from, v.at.Format("02/Jan/2006:15:04:05 -0700"), x[0], x[1], map[string]int{"200": 612, "403": 162, "404": 162, "400": 166}[x[1]]*pick(strings.HasPrefix(x[0], "HEAD"), 0, 1), x[2])
	}
	return []byte(o.String())
}
