package sys

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"io"
	"maps"
	"math"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/rxsize"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

// The journal is as large as journald lets it get, so its oldest file goes whenever a new one is begun. It is made as it
// is read, a day at a time: nobody has all of it in memory, and what reads it can end between two days.
const (
	journalFile  = 11 * time.Hour // what fits into a file of 128 MB
	journalFiles = 30             // that are full
	journalPiece = 24 * time.Hour
)

// journalKept is what the visitor has left of it.
type journalKept struct {
	From int64 `json:",omitempty"` // the oldest entry
	Turn int64 `json:",omitempty"` // when they last had a new file begun
}

// journalSpan is when the oldest entry was made, and when the file that is written to was begun.
func journalSpan(p *shell.Proc, now time.Time) (from, turn time.Time) {
	m := p.Deps.Machine
	phase := time.Duration(m.Own().Int("journal/turn", int(journalFile/time.Second))) * time.Second
	turn = now.Add(-phase).Truncate(journalFile).Add(phase)
	var kept journalKept
	load(p, "journals", &kept)
	for _, t := range []time.Time{m.First, time.Unix(kept.Turn, 0)} {
		if turn.Before(t) {
			turn = t
		}
	}
	from = turn.Add(-journalFiles * journalFile)
	for _, t := range []time.Time{m.First, time.Unix(kept.From, 0)} {
		if from.Before(t) {
			from = t
		}
	}
	return from, turn
}

// archived is how many full files there are.
func archived(from, turn time.Time) int64 {
	return int64((turn.Sub(from) + journalFile - 1) / journalFile)
}

// vacuum throws files away, the oldest first.
func vacuum(p *shell.Proc, o *opts, now time.Time) int {
	from, turn := journalSpan(p, now)
	n := archived(from, turn)
	left := n
	if v := o.get("vacuum-time", ""); v != "" {
		t, ok := since("-"+v, now)
		if !ok {
			return complain(p, "Failed to parse vacuum time: %s", clip(v, 200))
		}
		left = min(left, max(0, archived(t, turn.Add(-2*time.Minute)))) // about when the last entry of each was made
	}
	if v := o.get("vacuum-size", ""); v != "" {
		size, ok := journalSize(v)
		if !ok {
			return complain(p, "Failed to parse vacuum size: %s", clip(v, 200))
		}
		left = min(left, size>>27)
	}
	if v := o.get("vacuum-files", ""); v != "" {
		files, err := strconv.ParseUint(v, 10, 32)
		if err != nil {
			return complain(p, "Failed to parse vacuum files: %s", clip(v, 200))
		}
		if files > 0 {
			left = min(left, max(0, int64(files)-1)) // the one in use is counted
		}
	}
	m := p.Deps.Machine
	dir := "/var/log/journal/" + m.MachineID
	id := journalID(m, "seqnum")
	for i := n; i > left; i-- {
		at := turn.Add(-time.Duration(i) * journalFile)
		if at.Before(from) {
			at = from
		}
		warn(p, "Deleted archived journal %s/system@%s-%016x-%016x.journal (128.0M).", dir, id, seqnum(m, at), at.UnixMicro())
	}
	warn(p, "Vacuuming done, freed %s of archived journals from %s.\nVacuuming done, freed 0B of archived journals from /run/log/journal.\nVacuuming done, freed 0B of archived journals from /var/log/journal.", journalBytes((n-left)<<27), dir)
	if left < n {
		kept := journalKept{From: turn.Add(-time.Duration(left) * journalFile).Unix(), Turn: turn.Unix()}
		store(p, "journals", kept)
	}
	return 0
}

// journalSize reads a size as systemd does: 500M, 1G.
func journalSize(s string) (int64, bool) {
	n := strings.TrimRight(s, "BKMGT")
	v, err := strconv.ParseFloat(n, 64)
	i := strings.Index("BKMGT", strings.TrimSuffix(s[len(n):]+"B", "B"))
	if unit := s[len(n):]; err != nil || math.IsNaN(v) || v < 0 || v > 1e15 || len(unit) > 1 {
		return 0, false
	} else if unit == "" || unit == "B" {
		i = 0
	}
	return int64(min(v*float64(int64(1)<<(10*i)), 1<<60)), true
}

// journalBytes is a size as systemd writes it, which cuts off what it does not show.
func journalBytes(n int64) string {
	for i, u := range []string{"G", "M", "K"} {
		if f := int64(1) << (30 - 10*i); n >= f {
			return fmt.Sprintf("%d.%d%s", n/f, n%f*10/f, u)
		}
	}
	return fmt.Sprintf("%dB", n)
}

// timeUnits are the units of time that systemd knows.
var timeUnits = map[string]time.Duration{"us": time.Microsecond, "usec": time.Microsecond, "ms": time.Millisecond, "msec": time.Millisecond,
	"": time.Second, "s": time.Second, "sec": time.Second, "second": time.Second, "seconds": time.Second, "m": time.Minute, "min": time.Minute, "minute": time.Minute, "minutes": time.Minute,
	"h": time.Hour, "hr": time.Hour, "hour": time.Hour, "hours": time.Hour, "d": 24 * time.Hour, "day": 24 * time.Hour, "days": 24 * time.Hour,
	"w": 7 * 24 * time.Hour, "week": 7 * 24 * time.Hour, "weeks": 7 * 24 * time.Hour, "M": 2629800 * time.Second, "month": 2629800 * time.Second, "months": 2629800 * time.Second,
	"y": 31557600 * time.Second, "year": 31557600 * time.Second, "years": 31557600 * time.Second}

var spanPart = regexp.MustCompile(`^\s*(\d{1,9})\s*([a-zA-Z]*)`)

// spanOf adds up "1h 30min".
func spanOf(s string) (sum time.Duration, ok bool) {
	for s = strings.TrimSpace(s); s != ""; {
		x := spanPart.FindStringSubmatch(s)
		if x == nil {
			return 0, false
		}
		n, _ := strconv.Atoi(x[1])
		unit, known := timeUnits[x[2]]
		if !known || int64(n) > int64(maxSpan/unit) || sum > maxSpan {
			return 0, false
		}
		sum, s, ok = sum+time.Duration(n)*unit, s[len(x[0]):], true
	}
	return sum, ok
}

// maxSpan is a century, which no machine has a journal of.
const maxSpan = 100 * 365 * 24 * time.Hour

// since reads the times of journalctl: "2026-12-24 03:00:00", "03:00", "today", "-1h30m", "2 days ago", "@1798300000".
func since(s string, now time.Time) (time.Time, bool) {
	now = now.UTC()
	day := now.Truncate(24 * time.Hour)
	switch s = strings.TrimSpace(s); s {
	case "now":
		return now, true
	case "today":
		return day, true
	case "yesterday":
		return day.AddDate(0, 0, -1), true
	case "tomorrow":
		return day.AddDate(0, 0, 1), true
	case "":
		return time.Time{}, false
	}
	sign, span := time.Duration(0), s
	switch ago, is := strings.CutSuffix(s, " ago"); {
	case is:
		sign, span = -1, ago
	case s[0] == '-':
		sign, span = -1, s[1:]
	case s[0] == '+':
		sign, span = 1, s[1:]
	case s[0] == '@':
		n, err := strconv.ParseFloat(s[1:], 64)
		if err != nil || math.IsNaN(n) || n < 0 || n > 4e9 {
			return time.Time{}, false
		}
		return time.UnixMicro(int64(n * 1e6)).UTC(), true
	}
	if sign != 0 {
		d, ok := spanOf(span)
		return now.Add(sign * d), ok
	}
	s = strings.TrimSuffix(strings.TrimSuffix(s, " UTC"), "Z")
	if f := strings.Fields(s); len(f) > 1 && len(f[0]) >= 3 && slices.Contains(strings.Fields("Mon Tue Wed Thu Fri Sat Sun"), f[0][:3]) {
		s = strings.Join(f[1:], " ")
	}
	for _, f := range []string{"2006-01-02 15:04:05", "2006-01-02 15:04", "2006-01-02", "2006-01-02T15:04:05", "2006-01-02T15:04:05Z07:00"} {
		if t, err := time.Parse(f, s); err == nil && t.Year() >= 1970 {
			return t, true
		}
	}
	for _, f := range []string{"15:04:05", "15:04"} {
		if t, err := time.Parse(f, s); err == nil {
			return day.Add(t.Sub(t.Truncate(24 * time.Hour))), true
		}
	}
	return time.Time{}, false
}

// journal is the machine's log with what the source did, of two days at most.
func journal(p *shell.Proc, from, to time.Time) []world.LogLine {
	box.Settle(p.FS.Overlay(), p.Procs)
	return box.Journal(p.Deps.Machine, p.FS.Overlay(), from, to)
}

func journalID(m *identity.Machine, what string) string {
	return strings.ReplaceAll(m.Own().UUID("journal/"+what), "-", "")
}

// seqnum is the number of an entry. They are counted over all its boots.
func seqnum(m *identity.Machine, at time.Time) int64 {
	return 1 + int64(at.Sub(m.First)/(100*time.Millisecond))
}

func bootID(m *identity.Machine) string {
	return strings.ReplaceAll(world.Sysctls(m)["kernel.random.boot_id"], "-", "")
}

// fullUnit is the name of the unit of a line, whose usual kind is left out.
func fullUnit(name string) string {
	switch {
	case name == "init":
		return "init.scope"
	case name == "kernel":
		return ""
	case slices.Contains(strings.Fields(".service .scope .slice .socket .timer .mount .target .path"), path.Ext(name)):
		return name
	}
	return name + ".service"
}

var namesUnit = regexp.MustCompile(`[\w@\\:.-]+\.(?:service|scope|slice|socket|timer|mount|target|path)\b`)

// aboutUnit is the unit that a line of systemd's is about.
func aboutUnit(l world.LogLine) string {
	if l.Prog != "systemd" || l.PID != 1 {
		return ""
	}
	return namesUnit.FindString(l.Text)
}

// levelIn is the level of a line, by what the programs give what they say most often.
func levelIn(l world.LogLine) int {
	switch {
	case l.Level != 0:
		return l.Level
	case strings.HasPrefix(l.Text, "error: "), strings.HasPrefix(l.Text, "Failed to start "):
		return 3
	case l.PID == 1 && (strings.Contains(l.Text, ": Failed with result '") || strings.HasSuffix(l.Text, "Start request repeated too quickly.")):
		return 4
	case strings.Contains(l.Text, "authentication failure;"), l.PID == 1 && strings.Contains(l.Text, " process exited, code="):
		return 5
	}
	return usual
}

// journalQuery is what of the journal is wanted.
type journalQuery struct {
	units, progs []string
	fields       map[string][]string // each must be one of these
	low, high    int
	re           *regexp.Regexp
	kernel       bool
}

func (q *journalQuery) keeps(l world.LogLine, field func(l world.LogLine, name string) string) bool {
	if lv := levelIn(l); q.kernel && l.Prog != "kernel" || lv < q.low || lv > q.high || len(q.progs) > 0 && !slices.Contains(q.progs, l.Prog) || q.re != nil && !q.re.MatchString(l.Text) {
		return false
	}
	if len(q.units) > 0 {
		u, a := fullUnit(l.Unit), aboutUnit(l)
		if !slices.ContainsFunc(q.units, func(want string) bool {
			ok, _ := path.Match(want, u)
			also, _ := path.Match(want, a)
			return ok || also && a != ""
		}) {
			return false
		}
	}
	for k, want := range q.fields {
		if v := field(l, k); v == "" || !slices.Contains(want, v) {
			return false
		}
	}
	return true
}

// journalFields are those of an entry, in an order that journalctl might use, whose own is that of a hash.
var journalFields = strings.Fields("_HOSTNAME _MACHINE_ID _RUNTIME_SCOPE _TRANSPORT PRIORITY SYSLOG_FACILITY SYSLOG_IDENTIFIER SYSLOG_PID _PID _UID _GID _COMM _EXE _CMDLINE _SYSTEMD_CGROUP _SYSTEMD_UNIT _SYSTEMD_SLICE UNIT _BOOT_ID MESSAGE")

// clerk knows what all entries of a machine have in common.
type clerk struct {
	m             *identity.Machine
	host          string
	boot, earlier string // the names of this boot and the one before it
	seq           string
	units         map[int]world.Unit
	owners        map[int][2]int // the user and the group of each
}

func newClerk(p *shell.Proc) *clerk {
	m := p.Deps.Machine
	c := &clerk{m: m, host: hostName(p), boot: bootID(m), seq: journalID(m, "seqnum"), units: map[int]world.Unit{}, owners: map[int][2]int{}}
	if c.earlier = c.boot; m.Again() {
		c.earlier = bootID(m.StartedAgain(m.First, m.First))
	}
	accounts := world.Accounts(m)
	for _, u := range world.Units(m) {
		c.units[u.PID] = u
		if i := slices.IndexFunc(accounts, func(a world.Account) bool { return a.Name == u.User }); i >= 0 {
			c.owners[u.PID] = [2]int{accounts[i].UID, accounts[i].GID}
		}
	}
	return c
}

func (c *clerk) bootOf(l world.LogLine) (id string, at time.Time) {
	if l.At.Before(c.m.Boot) {
		return c.earlier, c.m.First
	}
	return c.boot, c.m.Boot
}

// field is one of journalFields of an entry, or "".
func (c *clerk) field(l world.LogLine, name string) string {
	kernel := l.Prog == "kernel"
	switch name {
	case "_HOSTNAME":
		return c.host
	case "_MACHINE_ID":
		return c.m.MachineID
	case "_RUNTIME_SCOPE":
		return "system"
	case "_BOOT_ID":
		id, _ := c.bootOf(l)
		return id
	case "_TRANSPORT":
		switch {
		case kernel:
			return "kernel"
		case strings.HasPrefix(l.Prog, "systemd"):
			return "journal"
		case slices.Contains([]string{"sshd", "CRON", "cron", "login", "sudo", "su", "useradd", "userdel"}, l.Prog):
			return "syslog"
		}
		return "stdout"
	case "PRIORITY":
		return strconv.Itoa(levelIn(l))
	case "SYSLOG_FACILITY":
		switch {
		case kernel:
			return "0"
		case strings.HasPrefix(l.Text, "pam_unix("), l.Prog == "sudo", l.Prog == "su", l.Prog == "useradd", l.Prog == "userdel":
			return "10"
		case l.Prog == "CRON", l.Prog == "cron":
			return "9"
		case l.Prog == "sshd", l.Prog == "systemd-logind", l.Prog == "login":
			return "4"
		}
		return "3"
	case "SYSLOG_IDENTIFIER":
		return l.Prog
	case "MESSAGE":
		return l.Text
	}
	if kernel {
		return ""
	}
	unit := fullUnit(l.Unit)
	slice := pick(strings.HasSuffix(unit, ".scope"), "user.slice/user-0.slice", "system.slice")
	switch name {
	case "SYSLOG_PID":
		return pick(c.field(l, "_TRANSPORT") == "syslog" && !l.Mute, strconv.Itoa(l.PID), "")
	case "_PID":
		return pick(l.PID > 0, strconv.Itoa(l.PID), "")
	case "_UID", "_GID":
		return strconv.Itoa(c.owners[l.PID][pick(name == "_UID", 0, 1)])
	case "_COMM":
		return clip(strings.ToLower(l.Prog), 15)
	case "_EXE":
		if exe, _, _ := strings.Cut(c.units[l.PID].Args, " "); strings.HasPrefix(exe, "/") {
			return exe
		}
		return map[string]string{"sshd": "/usr/sbin/sshd", "CRON": "/usr/sbin/cron", "systemd": "/usr/lib/systemd/systemd", "sudo": "/usr/bin/sudo", "su": "/usr/bin/su", "login": "/usr/bin/login"}[l.Prog]
	case "_CMDLINE":
		if l.PID == 1 {
			return "/sbin/init"
		} else if l.Prog == "CRON" {
			return "/usr/sbin/CRON -f -P"
		}
		return c.units[l.PID].Args
	case "_SYSTEMD_UNIT":
		return unit
	case "_SYSTEMD_CGROUP":
		return pick(unit == "init.scope", "/init.scope", "/"+slice+"/"+unit)
	case "_SYSTEMD_SLICE":
		return pick(unit == "init.scope", "-.slice", path.Base(slice))
	case "UNIT":
		return aboutUnit(l)
	}
	return ""
}

// stamps are the fields that are no data of the entry.
func (c *clerk) stamps(l world.LogLine) [][2]string {
	id, boot := c.bootOf(l)
	n, mono, at := seqnum(c.m, l.At), l.At.Sub(boot).Microseconds(), l.At.UnixMicro()
	h := fnv.New64a()
	_, _ = io.WriteString(h, c.seq+l.Text)
	x := h.Sum64() ^ uint64(at)*0x9e3779b97f4a7c15 //nolint:gosec // a hash
	return [][2]string{{"__CURSOR", fmt.Sprintf("s=%s;i=%x;b=%s;m=%x;t=%x;x=%x", c.seq, n, id, max(0, mono), at, x)}, {"__REALTIME_TIMESTAMP", strconv.FormatInt(at, 10)},
		{"__MONOTONIC_TIMESTAMP", strconv.FormatInt(max(0, mono), 10)}, {"__SEQNUM", strconv.FormatInt(n, 10)}, {"__SEQNUM_ID", c.seq}}
}

// inJSON is s as systemd puts it into JSON.
func inJSON(s string) string {
	var b strings.Builder
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	_ = e.Encode(s)
	return strings.TrimSuffix(b.String(), "\n")
}

// entry is an entry in one of the forms that have all of it.
func (c *clerk) entry(l world.LogLine, form string) string {
	all := c.stamps(l)
	if form == "verbose" {
		all = nil
	}
	for _, k := range journalFields {
		if v := c.field(l, k); v != "" || k == "MESSAGE" {
			all = append(all, [2]string{k, v})
		}
	}
	var b strings.Builder
	switch form {
	case "json", "json-seq", "json-sse":
		b.WriteString(map[string]string{"json-seq": "\x1e", "json-sse": "data: "}[form] + "{")
		for i, x := range all {
			b.WriteString(pick(i > 0, ",", "") + inJSON(x[0]) + ":" + inJSON(x[1]))
		}
		b.WriteString(pick(form == "json-sse", "}\n\n", "}\n"))
	case "json-pretty":
		b.WriteString("{\n")
		for i, x := range all {
			b.WriteString("\t" + inJSON(x[0]) + " : " + inJSON(x[1]) + pick(i < len(all)-1, ",\n", "\n"))
		}
		b.WriteString("}\n")
	case "verbose":
		b.WriteString(l.At.UTC().Format("Mon 2006-01-02 15:04:05.000000 UTC") + " [" + c.stamps(l)[0][1] + "]\n")
		for _, x := range all {
			b.WriteString("    " + x[0] + "=" + x[1] + "\n")
		}
	default: // export
		for _, x := range all {
			b.WriteString(x[0] + "=" + strings.ReplaceAll(x[1], "\n", " ") + "\n")
		}
		b.WriteString("\n")
	}
	return b.String()
}

// journalForms are what -o takes, with the layout of the time for those of one line.
var journalForms = map[string]string{"short": "Jan 02 15:04:05", "short-precise": "Jan 02 15:04:05.000000", "short-iso": "2006-01-02T15:04:05-07:00", "short-iso-precise": "2006-01-02T15:04:05.000000-07:00",
	"short-full": "Mon 2006-01-02 15:04:05 UTC", "with-unit": "Mon 2006-01-02 15:04:05 UTC", "short-unix": "", "short-monotonic": "", "short-delta": "",
	"cat": "", "json": "", "json-pretty": "", "json-sse": "", "json-seq": "", "verbose": "", "export": ""}

func (c *clerk) line(l world.LogLine, form string, host bool) string {
	if _, text, ok := strings.Cut(l.Text, "] "); ok && l.Prog == "kernel" && l.Unit == "kernel" { // the time is only for rsyslog's files
		l.Text = text
	}
	layout := journalForms[form]
	when := l.At.UTC().Format(layout)
	switch {
	case form == "cat":
		return l.Text + "\n"
	case form == "short-unix":
		when = fmt.Sprintf("%d.%06d", l.At.Unix(), l.At.Nanosecond()/1000)
	case form == "short-monotonic", form == "short-delta":
		_, boot := c.bootOf(l)
		when = fmt.Sprintf("[%12.6f]", max(0, l.At.Sub(boot).Seconds()))
	case layout == "":
		return c.entry(l, form)
	}
	who := l.Prog
	if form == "with-unit" {
		who = cmp.Or(fullUnit(l.Unit), l.Prog)
	}
	if l.PID > 0 {
		who += "[" + strconv.Itoa(l.PID) + "]"
	}
	return when + " " + pick(host, c.host+" ", "") + who + ": " + l.Text + "\n"
}

// matches reads the operands: FIELD=VALUE, or a program.
func (q *journalQuery) matches(p *shell.Proc, args []string) (bad int) {
	for _, a := range args {
		k, v, ok := strings.Cut(a, "=")
		switch {
		case a == "+": // or: which none of the fields here has a use for, but between the values of one
			continue
		case strings.HasPrefix(a, "/"):
			if _, err := p.FS.Stat(a); err != nil {
				return complain(p, "Couldn't canonicalize path: No such file or directory")
			}
			k, v = "_EXE", a
		case !ok || k == "" || strings.Trim(k, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_") != "":
			return complain(p, "Failed to add match '%s': Invalid argument", clip(a, 200))
		}
		q.fields[k] = append(q.fields[k], v)
	}
	return 0
}

func journalctl(ctx context.Context, p *shell.Proc) int {
	args := slices.Clone(p.Args)
	boot := ""
	for i := 0; i < len(args); i++ {
		a, next := args[i], ""
		if i+1 < len(args) {
			next = args[i+1]
		}
		switch {
		case a == "-n" || a == "--lines": // takes its number only when attached or a number follows
			if _, err := strconv.ParseUint(strings.TrimPrefix(next, "+"), 10, 64); err != nil && next != "all" {
				args[i] = "-n10"
			}
		case a == "-b" || a == "--boot": // the same
			args[i], boot = "-b", "0"
			if _, err := strconv.Atoi(next); err == nil || len(next) == 32 {
				boot = next
				args = slices.Delete(args, i+1, i+2)
			}
		case strings.HasPrefix(a, "--boot="):
			args[i], boot = "-b", strings.TrimPrefix(a, "--boot=")
		case strings.HasPrefix(a, "-b") && len(a) > 2 && (a[2] == '-' || a[2] >= '0' && a[2] <= '9'):
			args[i], boot = "-b", a[2:]
		}
	}
	o, bad := getopt("u:,unit f,follow n:,lines k,dmesg b,boot S:,since U:,until p:,priority r,reverse o:,output no-pager x,catalog e,pager-end a,all q,quiet g:,grep case-sensitive? t:,identifier disk-usage rotate vacuum-time: vacuum-size: vacuum-files: flush sync list-boots no-hostname utc user system l,full no-full no-tail m,merge D:,directory F:,field N,fields version h,help", args)
	if bad != "" {
		return fail(p, 1, "%s '%s'", pick(strings.HasPrefix(bad, "--"), "unrecognized option", "invalid option --"), strings.TrimPrefix(bad, pick(strings.HasPrefix(bad, "--"), "", "-")))
	}
	m, now := p.Deps.Machine, p.Now()
	first, turn := journalSpan(p, now)
	switch {
	case o.has("version"):
		put(p, "systemd 255 (255.4-1ubuntu8.12)\n+PAM +AUDIT +SELINUX +APPARMOR +IMA +SMACK +SECCOMP +GCRYPT -GNUTLS +OPENSSL +ACL +BLKID +CURL +ELFUTILS +FIDO2 +IDN2 -IDN +IPTC +KMOD +LIBCRYPTSETUP +LIBFDISK +PCRE2 -PWQUALITY +P11KIT +QRENCODE +TPM2 +BZIP2 +LZ4 +XZ +ZLIB +ZSTD -BPF_FRAMEWORK -XKBCOMMON +UTMP +SYSVINIT default-hierarchy=unified\n")
		return 0
	case o.has("disk-usage"):
		used := min(16, 7+int64(9*now.Sub(turn)/journalFile)) << 23
		say(p, "Archived and active journals take up %s in the file system.\n", journalBytes(archived(first, turn)<<27+used))
		return 0
	case o.has("rotate", "vacuum-time", "vacuum-size", "vacuum-files", "flush", "sync"):
		if !root(p) {
			warn(p, "Failed to rotate journal: Interactive authentication required.")
			return 1
		}
		if o.has("rotate") {
			store(p, "journals", journalKept{From: first.Unix(), Turn: now.Unix()})
		}
		if o.has("vacuum-time", "vacuum-size", "vacuum-files") {
			return vacuum(p, o, now)
		}
		return 0
	}

	from, to := first, now
	c := newClerk(p)
	was := m.Again() && first.Before(m.Down) // there is something of the boot before
	if o.has("list-boots") {
		put(p, "IDX BOOT ID                          FIRST ENTRY                 LAST ENTRY\n")
		one := func(n int, id string, from, to time.Time) {
			const day = "Mon 2006-01-02 15:04:05 MST"
			say(p, "%3d %s %s %s\n", n, id, from.UTC().Format(day), to.UTC().Format(day))
		}
		start := m.Boot
		if was {
			one(-1, c.earlier, first, m.Down.Add(time.Second))
		} else if start.Before(first) {
			start = first
		}
		one(0, c.boot, start, now)
		return 0
	}
	if !root(p) && !slices.Contains(p.User.Groups, "adm") && !slices.Contains(p.User.Groups, "sudo") {
		if !o.has("q") {
			warn(p, "Hint: You are currently not seeing messages from other users and the system.\n      Users in groups 'adm', 'systemd-journal' can see all messages.\n      Pass -q to turn off this notice.")
		}
		warn(p, "No journal files were opened due to insufficient permissions.")
		return 1
	}

	if (o.has("k") || o.has("e")) && boot == "" {
		boot = "0"
	}
	switch boot {
	case "":
	case "0", "-0", "+0", c.boot:
		if from.Before(m.Boot) {
			from = m.Boot
		}
	case "-1", c.earlier, "1":
		if boot == "1" && !was { // the first there is
			break
		}
		if !was {
			return complain(p, "No journal boot entry found from the specified boot offset (-1).")
		}
		to = m.Boot.Add(-time.Second)
	default:
		if n, err := strconv.Atoi(boot); err == nil {
			return complain(p, "No journal boot entry found from the specified boot offset (%+d).", n)
		}
		return complain(p, "No journal boot entry found for the specified boot ID (%s).", clip(boot, 64))
	}
	begin, end := time.Time{}, now.Add(maxSpan)
	for k, t := range map[string]*time.Time{"S": &begin, "U": &end} {
		if o.has(k) {
			x, ok := since(o.get(k, ""), now)
			if !ok {
				return complain(p, "Failed to parse timestamp: %s", clip(o.get(k, ""), 200))
			}
			*t = x
		}
	}
	if begin.After(end) {
		return complain(p, "--since= must be before --until=.")
	}
	if from.Before(begin) {
		from = begin
	}
	if to.After(end) {
		to = end
	}

	q := &journalQuery{high: 7, progs: o.all("t"), fields: map[string][]string{}, kernel: o.has("k")}
	if v := o.get("p", ""); v != "" {
		low, high, isRange := strings.Cut(v, "..")
		if q.high = priority(low); isRange {
			q.low, q.high = min(priority(low), priority(high)), max(priority(low), priority(high))
		}
		if q.low < 0 || q.high < 0 {
			return complain(p, "Unknown log level %s", clip(v, 200))
		}
	}
	if g := o.get("g", ""); g != "" {
		var err error
		if q.re, err = rxsize.Compile(pick(strings.ToLower(g) == g, "(?i)", "") + clip(g, 1024)); err != nil {
			return complain(p, "Bad pattern \"%s\"", clip(g, 200))
		}
	}
	for _, u := range o.all("u") {
		if u = fullUnit(strings.TrimSuffix(clip(u, 256), ".service")); u == "sshd.service" {
			u = "ssh.service"
		}
		q.units = append(q.units, u)
	}
	if st := q.matches(p, o.args); st != 0 {
		return st
	}
	form := o.get("o", "short")
	if _, ok := journalForms[form]; !ok {
		return complain(p, "Unknown output format '%s'.", clip(form, 200))
	}
	n, oldest := -1, false // how many, or all
	switch v := o.get("n", ""); {
	case v == "all" || v == "" && !o.has("f", "e") || v == "" && o.has("no-tail"):
	case v == "":
		n = pick(o.has("f"), 10, 1000)
	default:
		x, err := strconv.ParseUint(strings.TrimPrefix(v, "+"), 10, 31)
		if err != nil {
			return complain(p, "Failed to parse lines '%s'.", clip(v, 200))
		}
		if n, oldest = int(x), v[0] == '+'; oldest && o.has("r", "f") {
			return complain(p, "--lines=+N is unsupported when --reverse or --follow is specified.")
		}
	}

	r := &journalReader{p: p, q: q, c: c, from: from, to: to, now: now}
	switch {
	case o.has("N"):
		return put1(p, strings.Join(journalFields, "\n")+"\n")
	case o.has("F"):
		return r.values(ctx, o.get("F", ""))
	}
	shown, last := 0, ""
	short := form != "cat" && (journalForms[form] != "" || strings.HasPrefix(form, "short"))
	show := func(l world.LogLine) bool {
		if id, _ := c.bootOf(l); id != last && short {
			if last != "" && !put(p, "-- Boot "+id+" --\n") {
				return false
			}
			last = id
		}
		shown++
		return put(p, c.line(l, form, !o.has("no-hostname")))
	}
	if !r.read(ctx, n, oldest, o.has("r"), show) {
		return 1
	}
	if shown == 0 && !o.has("q", "f") && !strings.HasPrefix(form, "json") {
		put(p, "-- No entries --\n")
	}
	for last := now; o.has("f") && p.Sleep(ctx, 5*time.Second); {
		next := p.Now()
		for _, x := range journal(p, last.Add(time.Nanosecond), next) {
			if q.keeps(x, c.field) && !show(x) {
				return 1
			}
		}
		last = next
	}
	return pick(shown == 0 && q.re != nil, 1, 0)
}

// complain says what is wrong, without the name of the program.
func complain(p *shell.Proc, f string, a ...any) int {
	warn(p, f, a...)
	return 1
}

func put1(p *shell.Proc, s string) int { return pick(put(p, s), 0, 1) }

// priority is the number of a level, or -1.
func priority(s string) int {
	i := slices.Index([]string{"emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"}, s)
	if n, err := strconv.ParseUint(s, 10, 8); err == nil && n < 8 {
		return int(n)
	}
	return pick(s == "warn", 4, pick(s == "error", 3, i))
}

// journalReader reads the journal a piece at a time.
type journalReader struct {
	p             *shell.Proc
	q             *journalQuery
	c             *clerk
	from, to, now time.Time
	lines         func(from, to time.Time) []world.LogLine
}

// piece is what is wanted of the piece i.
func (r *journalReader) piece(i int) []world.LogLine {
	p := r.p
	from := r.from.Add(time.Duration(i) * journalPiece)
	to := from.Add(journalPiece - 1)
	if to.After(r.to) {
		to = r.to
	}
	if r.lines == nil && r.q.kernel {
		m := p.Deps.Machine
		all := box.Dmesg(m, p.FS.Overlay())
		r.lines = func(from, to time.Time) (l []world.LogLine) {
			for _, x := range all {
				if at := m.Boot.Add(time.Duration(x.At * float64(time.Second))); !at.Before(from) && !at.After(to) {
					l = append(l, world.LogLine{At: at, Prog: "kernel", Text: x.Text, Level: x.Level})
				}
			}
			return l
		}
	} else if r.lines == nil {
		box.Settle(p.FS.Overlay(), p.Procs)
		r.lines = box.Journals(p.Deps.Machine, p.FS.Overlay(), r.now)
	}
	return slices.DeleteFunc(r.lines(from, to), func(x world.LogLine) bool { return !r.q.keeps(x, r.c.field) })
}

func (r *journalReader) pieces() int {
	if r.to.Before(r.from) {
		return 0
	}
	return int(r.to.Sub(r.from)/journalPiece) + 1
}

// read hands over n entries, or all if n is below 0: the last there are, or the oldest, the oldest first or in reverse.
func (r *journalReader) read(ctx context.Context, n int, oldest, reverse bool, show func(world.LogLine) bool) bool {
	all := r.pieces()
	if n == 0 {
		return true
	}
	if reverse {
		for i := all - 1; i >= 0 && n != 0 && ctx.Err() == nil; i-- {
			for _, x := range slices.Backward(r.piece(i)) {
				if n--; !show(x) {
					return false
				}
				if n == 0 {
					break
				}
			}
		}
		return ctx.Err() == nil
	}
	at, skip := 0, 0
	var ready []world.LogLine // the piece at
	if n > 0 && !oldest {
		left := n
		for at = all; at > 0 && left > 0 && ctx.Err() == nil; { // back to where they begin
			at--
			ready = r.piece(at)
			left -= len(ready)
		}
		skip = max(0, -left)
	}
	for i := at; i < all && ctx.Err() == nil; i++ {
		l := ready
		if ready = nil; i > at || l == nil {
			l = r.piece(i)
		}
		for _, x := range l[min(skip, len(l)):] {
			if !show(x) {
				return false
			}
			if n--; n == 0 {
				return true
			}
		}
		skip = 0
	}
	return ctx.Err() == nil
}

// values lists the different values that a field has.
func (r *journalReader) values(ctx context.Context, field string) int {
	if !slices.Contains(journalFields, field) {
		return 0
	}
	seen := map[string]bool{}
	for i := 0; i < r.pieces() && len(seen) < 100_000; i++ {
		if ctx.Err() != nil {
			return 1
		}
		for _, l := range r.piece(i) {
			seen[r.c.field(l, field)] = true
		}
	}
	delete(seen, "")
	return put1(r.p, strings.Join(slices.Sorted(maps.Keys(seen)), "\n")+"\n")
}
