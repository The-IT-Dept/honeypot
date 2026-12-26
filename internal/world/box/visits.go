package box

import (
	"crypto/sha256"
	"fmt"
	"hash/maphash"
	"net/netip"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
)

// Visit is a login that a source made itself. The machine's logs and w, who and last tell of it beside those of the
// people who work there.
type Visit struct {
	ID     int // logind's number for the session, 0 for a login that failed
	User   string
	UID    int
	From   string
	Port   uint16
	To     uint16 // the port of the machine's that it came to, 0 for the usual one
	TTY    string // "pts/0", or empty for a command
	PID    int    // of its sshd or login
	Seen   bool   // PID is that of a process
	Method string // password, publickey or keyboard-interactive; telnet for login(1)
	Key    string // "RSA SHA256:...", of a public key
	In     time.Time
	Out    time.Time // zero while it lasts
	Failed bool
	Closed bool // it is not a try, but the end of a connection that let nobody in
	Many   bool // which sshd ended, after too many tries
	Again  bool // another terminal of the login before it
}

// Open reports whether the visitor is still there.
func (v Visit) Open() bool { return !v.Failed && v.Out.IsZero() }

const maxVisits = 100 // of a source; the oldest are forgotten

// visitLocks are for what is read of a source's machine and then written: one for all would have a login wait for the
// logs of a thousand others.
var (
	visitLocks [64]sync.Mutex
	visitSeed  = maphash.MakeSeed()
)

func lock(o *vfs.Overlay) (unlock func()) {
	m := &visitLocks[maphash.Comparable(visitSeed, o)%uint64(len(visitLocks))]
	m.Lock()
	return m.Unlock
}

// Lock keeps other requests of the same source from what is read of its machine and then written, until unlock is called.
func Lock(o *vfs.Overlay) (unlock func()) { return lock(o) }

// Known reports whether the source's machine has a user of that name.
func Known(o *vfs.Overlay, name string) bool {
	b, _ := o.As(0, 0).ReadFile("/etc/passwd")
	return name != "" && strings.Contains("\n"+string(b), "\n"+name+":")
}

// Visits lists the source's logins, oldest first.
func Visits(o *vfs.Overlay) (l []Visit) {
	Load(o, "visits", &l)
	return l
}

func changeVisits(o *vfs.Overlay, f func([]Visit) []Visit) {
	defer lock(o)()
	l := f(Visits(o))
	l = l[max(0, len(l)-maxVisits):]
	Store(o, "visits", l)
	inRecords(o, l)
}

// inRecords has the files that last, lastb and utmpdump read tell of the visits.
func inRecords(o *vfs.Overlay, l []Visit) {
	var all []world.Entry
	for _, v := range l {
		if v.Closed || v.Failed && v.Method == "publickey" {
			continue
		}
		e := world.Entry{Login: world.Login{User: v.User, TTY: v.TTY, From: v.From, In: v.In, Out: v.Out}, UID: v.UID, PID: v.PID, Failed: v.Failed}
		if v.Failed {
			e.TTY = pick(v.Method == "telnet", "pts/0", "ssh:notty")
		}
		all = append(all, e)
	}
	for name, f := range world.Records {
		o.Derive(name, func(was []byte) []byte { return f(was, all) })
	}
}

// Failures are the tries of the source that lastb tells of.
func Failures(o *vfs.Overlay) []Visit {
	return slices.DeleteFunc(Visits(o), func(v Visit) bool { return !v.Failed || v.Closed || v.Method == "publickey" })
}

// Arrive records a login, or one that failed, and returns it with its number and process.
func Arrive(m *identity.Machine, o *vfs.Overlay, v Visit) Visit {
	v.In = v.In.UTC()
	fresh := v.PID == 0
	if fresh {
		v.PID = telemetry.PIDAt(m, v.In)
	}
	defer func() { authlog(m, o, v.In, false) }()
	if !v.Failed && v.UID > 0 {
		runtimeDir(o, v.UID, world.Mounts(m))
	}
	changeVisits(o, func(l []Visit) []Visit {
		if fresh {
			for _, x := range l { // each connection has a process of its own, however fast they come
				if x.PID >= v.PID && x.PID-v.PID < maxVisits*2 && x.In.After(v.In.Add(-time.Minute)) {
					v.PID = x.PID + 1
				}
			}
		}
		if v.Failed {
			return append(l, v)
		}
		v.ID = world.SessionAt(m, v.In)
		for i, x := range l {
			v.ID = max(v.ID, x.ID+1)
			if x.Failed && x.User == v.User {
				l[i].UID = v.UID // there was such a user all along
			}
		}
		return append(l, v)
	})
	return v
}

// Sit gives the login with this number the first terminal that is free, or one more if it has one.
func Sit(m *identity.Machine, o *vfs.Overlay, id int) (tty string) {
	changeVisits(o, func(l []Visit) []Visit {
		first, used := true, map[string]bool{}
		for _, x := range l {
			first = first && x.TTY == ""
			used[x.TTY] = used[x.TTY] || x.Open()
		}
		for n := 0; tty == "" || used[tty]; n++ {
			tty = "pts/" + strconv.Itoa(n)
		}
		i := slices.IndexFunc(l, func(v Visit) bool { return v.ID == id && v.Open() })
		if i < 0 {
			return l
		}
		if l[i].TTY != "" {
			v := l[i]
			v.TTY, v.Again = tty, true
			return append(l, v)
		}
		l[i].TTY = tty
		if first {
			l = slices.Insert(l, 0, before(m, l[i]))
		}
		return l
	})
	return tty
}

// Previous is what the "Last login" of the login with this number says: what last has of the user before it.
func Previous(o *vfs.Overlay, id int) (s string) {
	l := Visits(o)
	at := slices.IndexFunc(l, func(v Visit) bool { return v.ID == id })
	for _, v := range l[:max(at, 0)] {
		if v.User == l[at].User && v.TTY != "" && !v.Failed {
			s = v.In.Format(time.ANSIC) + " from " + v.From
		}
	}
	return s
}

// The Method of a login on the serial port, and of a terminal in a window, which is in utmp and which nobody logged in to.
const (
	Serial = "login"
	Window = "xterm"
)

// SitAt gives the login with this number a terminal that is not one of the network's, such as ttyS0.
func SitAt(o *vfs.Overlay, id int, tty string) {
	changeVisits(o, func(l []Visit) []Visit {
		if i := slices.IndexFunc(l, func(v Visit) bool { return v.ID == id && v.Open() }); i >= 0 {
			l[i].TTY = tty
		}
		return l
	})
}

// before is the login that the shell's "Last login" tells a source of when it comes for the first time.
func before(m *identity.Machine, v Visit) Visit {
	at := v.In.Add(-time.Duration(3*3600+m.Seed.Int("lastlogin/"+v.User, 40*3600)) * time.Second)
	a := m.PrivateIP.As4()
	a[3] = byte(20 + m.Seed.Int("lastlogin/from", 200))                                                                                                              //nolint:gosec // below 220
	return Visit{ID: world.SessionAt(m, at), User: v.User, UID: v.UID, From: netip.AddrFrom4(a).String(), Port: uint16(40000 + m.Seed.Int("lastlogin/port", 20000)), //nolint:gosec // below 60000
		TTY: "pts/0", PID: telemetry.PIDAt(m, at), Method: "publickey", Key: world.KeyOf(m, v.User),
		In: at, Out: at.Add(time.Duration(200+m.Seed.Int("lastlogin/len", 3000)) * time.Second)}
}

// Depart records the end of the login with this number.
func Depart(o *vfs.Overlay, id int, at time.Time) {
	changeVisits(o, func(l []Visit) []Visit {
		for i := range l {
			if l[i].ID == id && l[i].Open() {
				l[i].Out = at.UTC()
			}
		}
		return l
	})
}

// Settle gives the logins that are open the process that the shell shows for them, once it is running.
func Settle(o *vfs.Overlay, procs *shell.Procs) {
	changeVisits(o, func(l []Visit) []Visit {
		var all []shell.Process // looked at once, and only if a login waits for it: there may be thousands
		taken := map[int]bool{}
		for _, v := range l {
			taken[v.PID] = taken[v.PID] || v.Seen
		}
		for i, v := range l {
			if !v.Open() || v.Seen || v.Method == "telnet" {
				continue
			}
			if all == nil {
				all = procs.List()
			}
			sshd := "sshd: " + v.User + pick(v.UID == 0, "@"+pick(v.TTY == "", "notty", v.TTY), " [priv]")
			for _, x := range all {
				if x.Args == sshd && !taken[x.PID] && !x.Start.Before(v.In.Add(-time.Second)) {
					l[i].PID, l[i].Seen, taken[x.PID] = x.PID, true, true
					break
				}
			}
		}
		return l
	})
}

// History is world.History with the logins of the source that had a terminal, newest first. Those still there have no
// Out.
func History(m *identity.Machine, o *vfs.Overlay, now time.Time) []world.Login {
	out := staff(m, o, now)
	for _, v := range Visits(o) {
		if v.TTY != "" && !v.Failed {
			out = append(out, world.Login{User: v.User, TTY: v.TTY, From: v.From, In: v.In, Out: v.Out})
		}
	}
	slices.SortStableFunc(out, func(a, b world.Login) int { return b.In.Compare(a.In) })
	return out
}

// staff leaves out what would contradict the "Last login" that the source was shown.
func staff(m *identity.Machine, o *vfs.Overlay, now time.Time) []world.Login {
	first := map[string]time.Time{}
	for _, v := range Visits(o) {
		if _, ok := first[v.User]; !ok && v.TTY != "" {
			first[v.User] = v.In
		}
	}
	return slices.DeleteFunc(world.History(m, now), func(l world.Login) bool {
		at, ok := first[l.User]
		return ok && l.In.After(at)
	})
}

// Journal is world.Journal with the logins of the source and what else it caused.
// It covers at most the last two days.
func Journal(m *identity.Machine, o *vfs.Overlay, from, to time.Time) []world.LogLine {
	if lim := to.Add(-48 * time.Hour); from.Before(lim) {
		from = lim
	}
	return Journals(m, o, to)(from, to)
}

// Journals reads the journal as it is now, from any time to any other, in pieces if there is much of it.
func Journals(m *identity.Machine, o *vfs.Overlay, now time.Time) func(from, to time.Time) []world.LogLine {
	past, pid, visits := world.PastOf(m, staff(m, o, now), now), logind(m), Visits(o)
	killed, before, rest := world.Starved(o), world.OOMsBefore(o, m), noted(o, time.Time{}, now)
	for _, v := range visits {
		if !v.Again {
			rest = append(rest, v.lines(pid)...)
		}
	}
	return func(from, to time.Time) []world.LogLine {
		l := past.Lines(from, to)
		for _, x := range rest {
			if !x.At.Before(from) && !x.At.After(to) {
				l = append(l, x)
			}
		}
		l = append(l, world.OOMJournal(m, killed, before, from, to)...)
		slices.SortStableFunc(l, func(a, b world.LogLine) int { return a.At.Compare(b.At) })
		return l
	}
}

// lines is what the login wrote to the journal.
func (v Visit) lines(logind int) (l []world.LogLine) {
	unit, prog, pam := "ssh", "sshd", "sshd"
	switch v.Method {
	case "telnet":
		unit, prog, pam = "inetutils-inetd", "login", "login"
	case Serial:
		unit, prog, pam = "serial-getty@"+v.TTY, "login", "login"
	case Window:
		return nil
	}
	add := func(t time.Time, after int, unit, prog string, pid int, f string, a ...any) {
		l = append(l, world.LogLine{At: t.Add(time.Duration(after) * time.Microsecond), Unit: unit, Prog: prog, PID: pid, Text: fmt.Sprintf(f, a...)})
	}
	from := fmt.Sprintf("%s port %d", v.From, v.Port)
	switch who := pick(v.UID < 0, "invalid user "+v.User, v.User); {
	case v.Closed:
		who = pick(v.UID < 0, "", "authenticating user ") + who + " " + from
		if v.Many {
			add(v.In, 0, unit, prog, v.PID, "error: maximum authentication attempts exceeded for %s from %s ssh2 [preauth]", pick(v.UID < 0, "invalid user "+v.User, v.User), from)
			add(v.In, 61, unit, prog, v.PID, "Disconnecting %s: Too many authentication failures [preauth]", who)
			return l
		}
		if v.UID < 0 && (v.Method == "publickey" || v.Method == "") { // or a password has said so already
			add(v.In, pick(v.Method == "", -40_000, -600_000), unit, prog, v.PID, "Invalid user %s from %s", v.User, from)
		}
		add(v.In, 0, unit, prog, v.PID, "Connection closed by %s [preauth]", who)
		return l
	case v.Failed && v.Method == "publickey":
		add(v.In, 0, unit, prog, v.PID, "Failed publickey for %s from %s ssh2: %s", who, from, v.Key)
		return l
	case v.Failed:
		if v.UID < 0 && prog == "sshd" {
			add(v.In, -2_100_000, unit, prog, v.PID, "Invalid user %s from %s", v.User, from)
			add(v.In, -2_000_000, unit, prog, v.PID, "pam_unix(sshd:auth): check pass; user unknown")
		}
		add(v.In, -1_990_000, unit, prog, v.PID, "pam_unix(%s:auth): authentication failure; logname=%s uid=0 euid=0 tty=%s ruser= rhost=%s %s", pam,
			pick(prog == "login", "LOGIN", ""), pick(prog == "login", "/dev/pts/0", "ssh"), v.From, pick(v.UID < 0, "", " user="+v.User))
		if prog == "login" {
			add(v.In, 0, unit, prog, v.PID, "FAILED LOGIN (1) on '/dev/pts/0' from '%s' FOR '%s', Authentication failure", v.From, v.User)
		} else {
			add(v.In, 0, unit, prog, v.PID, "Failed password for %s from %s ssh2", who, from)
		}
		return l
	}
	if prog == "sshd" {
		add(v.In, 0, unit, prog, v.PID, "Accepted %s for %s from %s ssh2%s", pick(v.Method == "keyboard-interactive", "keyboard-interactive/pam", v.Method), v.User, from, pick(v.Key == "", "", ": "+v.Key))
	}
	add(v.In, 211, unit, prog, v.PID, "pam_unix(%s:session): session opened for user %s(uid=%d) by %s(uid=0)", pam, v.User, v.UID, pick(prog == "login", "LOGIN", v.User))
	add(v.In, 934, "systemd-logind", "systemd-logind", logind, "New session %d of user %s.", v.ID, v.User)
	if prog == "login" {
		add(v.In, 21044, unit, prog, v.PID, "%s on '%s'%s", pick(v.User == "root", "ROOT LOGIN ", "LOGIN"), v.TTY, pick(v.From == "", "", " from '"+v.From+"'"))
	}
	if v.Out.IsZero() {
		return l
	}
	if least := v.In.Add(24 * time.Millisecond); v.Out.Before(least) { // what lets somebody in takes longer than his command
		v.Out = least
	}
	if prog == "sshd" {
		add(v.Out, 0, unit, prog, v.PID, "Received disconnect from %s:11: disconnected by user", from)
		add(v.Out, 88, unit, prog, v.PID, "Disconnected from user %s %s", v.User, from)
	}
	add(v.Out, 407, unit, prog, v.PID, "pam_unix(%s:session): session closed for user %s", pam, v.User)
	add(v.Out, 4210, "systemd-logind", "systemd-logind", logind, "Session %d logged out. Waiting for processes to exit.", v.ID)
	add(v.Out, 5384, "systemd-logind", "systemd-logind", logind, "Removed session %d.", v.ID)
	return l
}

// AuthLog and Syslog are where rsyslog writes the journal, what Auth selects to the one and the rest to the other.
const (
	AuthLog = "/var/log/auth.log"
	Syslog  = "/var/log/syslog"
)

// authState is how far the source's own copy of the file goes, and what it holds if nobody else changed it.
type authState struct {
	To  time.Time
	Sum []byte
}

// Authlog brings the source's auth.log up to date. The machine's own is made when it is read and is the same for
// everybody, so a source gets a copy when it may look: with force set, or once it has one. What it did to the file, such
// as emptying or removing it, stays done, and new lines follow it as they would from rsyslog. The same goes for its
// syslog, of which it has a copy once it caused a line there.
func Authlog(d svc.Deps, o *vfs.Overlay, now time.Time, force bool) {
	authlog(d.Machine, o, now, force)
}

func authlog(m *identity.Machine, o *vfs.Overlay, now time.Time, force bool) {
	defer lock(o)()
	rsyslog(m, o, AuthLog, now, force)
	rsyslog(m, o, Syslog, now, false)
}

func rsyslog(m *identity.Machine, o *vfs.Overlay, file string, now time.Time, force bool) {
	midnight, key := now.UTC().Truncate(24*time.Hour), path.Base(file)
	var st authState
	Load(o, key, &st)
	if st.To.IsZero() && !force {
		return
	}
	f := o.As(0, 0)
	f.Now = func() time.Time { return midnight } // the machine's own is empty then, and need not be made to be replaced
	i, err := f.Lstat(file)
	if err != nil || !i.Mode.IsRegular() {
		return
	}
	if len(i.Data) > maxLogged { // logrotate would have come
		st.To = now
		Store(o, key, st)
		return
	}
	from := st.To
	if from.IsZero() {
		if from = i.MTime; i.Node == o.Original(file) || i.Gen != nil {
			from = midnight
			if f.WriteFile(file, nil, 0o640) != nil {
				return
			}
		}
	}
	f.Now = func() time.Time { return now }
	host := m.Hostname
	if b, err := f.ReadFile("/etc/hostname"); err == nil && len(b) < 100 && len(strings.Fields(string(b))) == 1 {
		host = strings.TrimSpace(string(b))
	}
	var b strings.Builder
	for _, l := range Journal(m, o, from, now) {
		if world.Auth(l) == (file == AuthLog) && (l.At.After(st.To) || st.To.IsZero()) {
			b.WriteString(l.Syslog(host))
		}
	}
	if b.Len() > 0 && f.AppendFile(file, []byte(b.String()), 0o640) != nil {
		return
	}
	st.To = now
	if i, err := f.Lstat(file); err == nil && len(i.Data) < 1<<20 {
		sum := sha256.Sum256(i.Data)
		st.Sum = sum[:]
	}
	Store(o, key, st)
}

const (
	maxNoted  = 300
	maxNote   = 1000
	maxLogged = 4 << 20
)

// Note has lines in the source's journal, and in its files of rsyslog's, that something it did has caused.
func Note(d svc.Deps, o *vfs.Overlay, lines ...world.LogLine) {
	if len(lines) == 0 {
		return
	}
	defer lock(o)()
	var l []world.LogLine
	Load(o, "unitlog", &l)
	for _, x := range lines {
		if len(x.Text) > maxNote {
			x.Text = strings.ToValidUTF8(x.Text[:maxNote], "")
		}
		l = append(l, x)
	}
	size := 0
	for i := len(l) - 1; i >= 0; i-- { // the newest that there is room for
		if size += 200 + len(strconv.Quote(l[i].Text)); size > vfs.MaxState*3/4 || len(l)-i > maxNoted {
			l = l[i+1:]
			break
		}
	}
	Store(o, "unitlog", l)
	last := lines[len(lines)-1].At
	rsyslog(d.Machine, o, AuthLog, last, false)
	rsyslog(d.Machine, o, Syslog, last, true)
}

// noted are the lines of Note's that are from from to to.
func noted(o *vfs.Overlay, from, to time.Time) (l []world.LogLine) {
	Load(o, "unitlog", &l)
	return slices.DeleteFunc(l, func(x world.LogLine) bool { return x.At.Before(from) || x.At.After(to) })
}

// WroteAuthlog reports whether data is what Authlog left in the file, and not something the source put there.
func WroteAuthlog(o *vfs.Overlay, data []byte) bool {
	var st authState
	Load(o, "auth.log", &st)
	sum := sha256.Sum256(data)
	return string(st.Sum) == string(sum[:])
}

func init() {
	shell.OnRun = func(s *shell.Sys, line string) { // by whatever service they came
		if (strings.Contains(line, "log") || strings.Contains(line, "/var")) && Of(s.Deps) == nil {
			authlog(s.Deps.Machine, s.FS.Overlay(), time.Now(), true)
		}
		if s.Sess != nil && Of(s.Deps) == nil {
			Shared(s.Deps, s.Sess.Src.Addr(), false)
		}
	}
	world.OnMerge = append(world.OnMerge, func(m *identity.Machine, to, from *vfs.Overlay) {
		theirs := Visits(from)
		if len(theirs) == 0 {
			return
		}
		changeVisits(to, func(l []Visit) []Visit {
			have := map[int]bool{}
			for _, v := range l {
				have[v.ID] = true
			}
			for i, v := range theirs {
				for v.ID > 0 && have[v.ID] {
					v.ID++
				}
				have[v.ID] = true
				theirs[i] = v
			}
			l = append(theirs, l...)
			slices.SortStableFunc(l, func(a, b Visit) int { return a.In.Compare(b.In) })
			return l
		})
		catchUp(m, to, theirs)
	})
}

// catchUp puts the lines of visits that another machine of the same party has seen in the source's own copy of the log,
// where they belong. Before its first line nothing is added: somebody has emptied it.
func catchUp(m *identity.Machine, o *vfs.Overlay, l []Visit) {
	defer lock(o)()
	var st authState
	if Load(o, "auth.log", &st); st.To.IsZero() {
		return // it has none, and gets them all when it looks
	}
	f := o.As(0, 0)
	b, err := f.ReadFile(AuthLog)
	if err != nil || len(b) == 0 || !WroteAuthlog(o, b) {
		return
	}
	lines := strings.SplitAfter(string(b), "\n")
	first := lines[0]
	for _, v := range l {
		for _, x := range v.lines(logind(m)) {
			if s := x.Syslog(m.Hostname); world.Auth(x) && s > first && !x.At.After(st.To) {
				lines = append(lines, s)
			}
		}
	}
	slices.SortStableFunc(lines, func(a, b string) int { return strings.Compare(a[:min(len(a), 32)], b[:min(len(b), 32)]) })
	out := []byte(strings.Join(lines, ""))
	if i, err := f.Lstat(AuthLog); err == nil && f.WriteFile(AuthLog, out, 0o640) == nil {
		_ = f.Chtimes(AuthLog, i.MTime)
		sum := sha256.Sum256(out)
		st.Sum = sum[:]
		Store(o, "auth.log", st)
	}
}

// logind is its process.
func logind(m *identity.Machine) int {
	for _, u := range world.Units(m) {
		if u.Name == "systemd-logind" {
			return u.PID
		}
	}
	return 0
}
