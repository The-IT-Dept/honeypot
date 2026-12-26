package sys

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/rxsize"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

func init() {
	bin(ps, "ps")
	bin(pstree, "pstree")
	bin(pgrep, "pgrep", "pkill", "pidof")
	bin(killall, "killall")
	bin(top, "top")
	bin(htop, "htop")
	bin(lsof, "lsof")
	bin(fuser, "fuser")
}

// psCol is a column ps can print.
type psCol struct {
	head  string
	width int
	right bool
	show  func(c *psCtx, x shell.Process) string
	order func(x shell.Process) float64 // nil sorts by text
}

// psCtx is what the columns need to know about this run of ps.
type psCtx struct {
	p    *shell.Proc
	now  time.Time
	uid  map[string]int
	lead map[int]string // the tree drawn before a command
}

func text(f func(x shell.Process) string) func(*psCtx, shell.Process) string {
	return func(_ *psCtx, x shell.Process) string { return f(x) }
}

func number(f func(x shell.Process) int64) (func(*psCtx, shell.Process) string, func(shell.Process) float64) {
	return func(_ *psCtx, x shell.Process) string { return strconv.FormatInt(f(x), 10) }, func(x shell.Process) float64 { return float64(f(x)) }
}

var psCols = map[string]psCol{}

func init() {
	user := func(_ *psCtx, x shell.Process) string { return shortUser(x.User) }
	num := func(head string, width int, f func(x shell.Process) int64, names ...string) {
		c := psCol{head: head, width: width, right: true}
		c.show, c.order = number(f)
		for _, n := range names {
			psCols[n] = c
		}
	}
	str := func(head string, width int, right bool, f func(*psCtx, shell.Process) string, names ...string) {
		for _, n := range names {
			psCols[n] = psCol{head: head, width: width, right: right, show: f}
		}
	}
	str("USER", 8, false, user, "user", "euser", "uname")
	str("RUSER", 8, false, user, "ruser")
	str("GROUP", 8, false, user, "group", "egroup")
	str("UID", 8, false, user, "UIDNAME")
	uid := func(c *psCtx, x shell.Process) string { return strconv.Itoa(c.uid[x.User]) }
	str("UID", 5, true, uid, "uid", "euid")
	str("RUID", 5, true, uid, "ruid")
	str("GID", 5, true, uid, "gid", "egid")
	num("PID", 7, func(x shell.Process) int64 { return int64(x.PID) }, "pid", "tgid")
	num("LWP", 7, func(x shell.Process) int64 { return int64(x.PID) }, "tid", "lwp", "spid")
	num("PPID", 7, func(x shell.Process) int64 { return int64(x.PPID) }, "ppid")
	num("PGID", 7, group, "pgid", "pgrp")
	num("SID", 7, group, "sid", "sess", "session")
	num("TPGID", 7, func(x shell.Process) int64 { return pick(x.TTY == "?", -1, int64(x.PID)) }, "tpgid")
	num("VSZ", 6, func(x shell.Process) int64 { return x.VSZ }, "vsz", "vsize")
	num("RSS", 5, func(x shell.Process) int64 { return x.RSS }, "rss", "rssize", "rsz")
	num("SZ", 5, func(x shell.Process) int64 { return x.VSZ / 4 }, "sz")
	num("C", 2, func(x shell.Process) int64 { return min(99, int64(x.CPU)) }, "c")
	num("NI", 3, nice, "ni", "nice")
	num("PRI", 3, func(x shell.Process) int64 { return pick(nice(x) == -20, 39, 19-nice(x)) }, "pri")
	num("NLWP", 4, threads, "nlwp", "thcount")
	num("PSR", 3, func(x shell.Process) int64 { return int64(x.PID % 56) }, "psr")
	num("F", 1, func(x shell.Process) int64 { return pick(strings.HasPrefix(x.Args, "["), int64(1), 4) }, "f", "flags")
	str("S", 1, false, text(func(x shell.Process) string { return (x.Stat + "?")[:1] }), "s", "state")
	str("STAT", 4, false, text(func(x shell.Process) string { return x.Stat }), "stat")
	str("TTY", 8, false, text(func(x shell.Process) string { return x.TTY }), "tty", "tt", "tname")
	str("WCHAN", 6, false, func(*psCtx, shell.Process) string { return "-" }, "wchan")
	str("CLS", 3, true, func(*psCtx, shell.Process) string { return "TS" }, "cls", "class", "policy")
	str("RTPRIO", 6, true, func(*psCtx, shell.Process) string { return "-" }, "rtprio")
	str("ADDR", 4, false, func(*psCtx, shell.Process) string { return "-" }, "addr")
	pc := func(head string, f func(shell.Process) float64, names ...string) {
		for _, n := range names {
			psCols[n] = psCol{head, 4, true, func(_ *psCtx, x shell.Process) string {
				return pick(f(x) >= 99.95, fmt.Sprintf("%.0f", f(x)), fmt.Sprintf("%.1f", f(x)))
			}, f}
		}
	}
	pc("%CPU", func(x shell.Process) float64 { return x.CPU }, "pcpu", "%cpu")
	pc("%MEM", func(x shell.Process) float64 { return x.MEM }, "pmem", "%mem")
	started := func(x shell.Process) float64 { return float64(x.Start.UnixMilli()) }
	timed := func(head string, width int, f func(*psCtx, shell.Process) string, order func(shell.Process) float64, names ...string) {
		for _, n := range names {
			psCols[n] = psCol{head, width, true, f, order}
		}
	}
	timed("START", 5, func(c *psCtx, x shell.Process) string { return startTime(x.Start, c.now) }, started, "start_time", "start", "bsdstart")
	timed("STIME", 5, func(c *psCtx, x shell.Process) string { return startTime(x.Start, c.now) }, started, "stime")
	timed("STARTED", 24, text(func(x shell.Process) string { return x.Start.UTC().Format("Mon Jan _2 15:04:05 2006") }), started, "lstart")
	timed("ELAPSED", 11, func(c *psCtx, x shell.Process) string { return elapsed(c.now.Sub(x.Start), false) }, func(x shell.Process) float64 { return -started(x) }, "etime")
	timed("ELAPSED", 7, func(c *psCtx, x shell.Process) string { return strconv.Itoa(int(c.now.Sub(x.Start).Seconds())) }, func(x shell.Process) float64 { return -started(x) }, "etimes")
	used := func(x shell.Process) float64 { return float64(x.Time) }
	timed("TIME", 8, text(func(x shell.Process) string { return elapsed(x.Time, true) }), used, "time", "cputime")
	timed("TIME", 6, text(func(x shell.Process) string {
		return fmt.Sprintf("%d:%02d", int(x.Time.Minutes()), int(x.Time.Seconds())%60)
	}), used, "bsdtime")
	str("COMMAND", 15, false, func(c *psCtx, x shell.Process) string { return c.lead[x.PID] + world.Name(x) }, "comm", "ucomm")
	str("CMD", 15, false, func(c *psCtx, x shell.Process) string { return c.lead[x.PID] + world.Name(x) }, "ucmd")
	str("COMMAND", 27, false, func(c *psCtx, x shell.Process) string { return c.lead[x.PID] + x.Args }, "args", "command")
	str("CMD", 27, false, func(c *psCtx, x shell.Process) string { return c.lead[x.PID] + x.Args }, "cmd")
	str("CGROUP", 27, false, func(c *psCtx, x shell.Process) string { return "0::/" + c.p.Cgroup(x.PID) }, "cgroup")
	str("EXE", 27, false, text(func(x shell.Process) string { return cmp.Or(world.Exe(x.Args), "-") }), "exe")
}

func group(x shell.Process) int64 {
	if strings.HasPrefix(x.Args, "[") {
		return 0
	}
	return int64(pick(strings.Contains(x.Stat, "s") || x.PPID <= 2, x.PID, x.PPID))
}

func nice(x shell.Process) int64 {
	switch {
	case strings.Contains(x.Stat, "<"):
		return -20
	case strings.Contains(x.Stat, "N"):
		return 5
	}
	return 0
}

func threads(x shell.Process) int64 {
	if x.Threads > 0 {
		return int64(x.Threads)
	}
	if !strings.Contains(x.Stat, "l") {
		return 1
	}
	return 4 + x.VSZ/200000
}

// shortUser is a name as ps prints it: eight columns, the last a plus when it does not fit.
func shortUser(s string) string {
	if len(s) > 8 {
		return s[:7] + "+"
	}
	return s
}

func startTime(t, now time.Time) string {
	t, now = t.UTC(), now.UTC()
	switch {
	case t.Year() != now.Year():
		return t.Format("2006")
	case t.YearDay() != now.YearDay():
		return t.Format("Jan02")
	}
	return t.Format("15:04")
}

// elapsed is [[dd-]hh:]mm:ss, or always with hours.
func elapsed(d time.Duration, hours bool) string {
	s := int(max(d, 0).Seconds())
	days, h, m := s/86400, s/3600%24, s/60%60
	switch {
	case days > 0:
		return fmt.Sprintf("%d-%02d:%02d:%02d", days, h, m, s%60)
	case h > 0 || hours:
		return fmt.Sprintf("%02d:%02d:%02d", h, m, s%60)
	}
	return fmt.Sprintf("%02d:%02d", m, s%60)
}

// psOpts is a parsed ps command line.
type psOpts struct {
	cols             []string // name or name=header
	all, noTTY, mine bool     // -e; BSD x; BSD without a (own processes only)
	forest, indent   bool
	noHead, wide     bool
	sort             []string
	pids, ppids      []int
	users, comms     []string
	ttys             []string
	any              bool // a selection was given
}

const psUsage = "\nUsage:\n ps [options]\n\n Try 'ps --help <simple|list|output|threads|misc|all>'\n  or 'ps --help <s|l|o|t|m|a>'\n for additional help text.\n\nFor more details see ps(1).\n"

// parsePS reads ps's three styles of option. msg is the complaint when it cannot.
func parsePS(args []string) (o psOpts, msg string) {
	const (
		full  = "UIDNAME,pid,ppid,c,stime,tty,time,cmd"
		aux   = "user,pid,%cpu,%mem,vsz,rss,tty,stat,start_time,bsdtime,args"
		jobs  = "ppid,pid,pgid,sid,tty,tpgid,stat,uid,bsdtime,args"
		plain = "pid,tty,time,ucmd"
	)
	o.mine = true
	set := func(s string) { o.cols = strings.Split(s, ",") }
	list := func(s string) []string {
		return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' })
	}
	ints := func(s string) (out []int) {
		for _, f := range list(s) {
			if n, err := strconv.Atoi(f); err == nil {
				out = append(out, n)
			}
		}
		return out
	}
	output := func(v string) {
		if n, h, ok := strings.Cut(v, "="); ok && !strings.Contains(n, ",") {
			o.cols = append(o.cols, n+"="+h)
			return
		}
		o.cols = append(o.cols, list(v)...)
	}
	var custom bool
	for i := 0; i < len(args); i++ {
		a := args[i]
		value := func(k int) string { // the rest of this word, or the next
			if k < len(a) {
				return a[k:]
			}
			if i+1 < len(args) {
				i++
				return args[i]
			}
			return ""
		}
		switch {
		case strings.HasPrefix(a, "--"):
			n, v, eq := strings.Cut(a[2:], "=")
			arg := func() string {
				if !eq {
					v = value(len(a))
				}
				return v
			}
			switch n {
			case "sort":
				o.sort = append(o.sort, list(arg())...)
			case "forest":
				o.forest = true
			case "no-headers", "no-heading", "no-headings", "noheader", "noheaders", "noheading", "noheadings":
				o.noHead = true
			case "headers", "deselect":
			case "cols", "columns", "width", "rows", "lines":
				_ = arg()
			case "pid":
				o.pids, o.any = append(o.pids, ints(arg())...), true
			case "ppid":
				o.ppids, o.any = append(o.ppids, ints(arg())...), true
			case "user", "User":
				o.users, o.any = append(o.users, list(arg())...), true
			case "tty":
				o.ttys, o.any = append(o.ttys, list(arg())...), true
			case "format":
				if !custom {
					o.cols, custom = nil, true
				}
				output(arg())
			case "version":
				return o, "ps from procps-ng 4.0.4"
			case "help":
				return o, psUsage
			default:
				return o, "error: unknown gnu long option\n" + psUsage
			}
		case strings.HasPrefix(a, "-") && len(a) > 1:
			for k := 1; k < len(a); k++ {
				done := true
				switch c := a[k]; c {
				case 'e', 'A':
					o.all, done = true, false
				case 'a', 'd', 'x':
					o.all, done = true, false
				case 'f', 'F':
					if !custom {
						set(full)
					}
					o.forest, done = o.forest || strings.Contains(a, "ax"), false
				case 'j':
					if !custom {
						set("pid,pgid,sid,tty,time,ucmd")
					}
					done = false
				case 'l':
					if !custom {
						set("f,s,uid,pid,ppid,c,pri,ni,addr,sz,wchan,tty,time,ucmd")
					}
					done = false
				case 'H':
					o.indent, done = true, false
				case 'w':
					o.wide, done = true, false
				case 'y', 'c', 'M', 'L', 'T', 'm':
					done = false
				case 'p', 'q':
					o.pids, o.any = append(o.pids, ints(value(k+1))...), true
				case 'u', 'U':
					if a == "-aux" || a == "-auxf" || a == "-auxww" || a == "-auxw" { // everybody types this
						set(aux)
						o.all, o.forest, o.wide, k = true, a == "-auxf", strings.Contains(a, "ww"), len(a)
						break
					}
					o.users, o.any = append(o.users, list(value(k+1))...), true
				case 'C':
					o.comms, o.any = append(o.comms, list(value(k+1))...), true
				case 't':
					o.ttys, o.any = append(o.ttys, list(value(k+1))...), true
				case 'o':
					if !custom {
						o.cols, custom = nil, true
					}
					output(value(k + 1))
				case 'O':
					o.cols = append(append([]string{"pid"}, list(value(k+1))...), "s", "tty", "time", "args")
					custom = true
				case 'V':
					return o, "ps from procps-ng 4.0.4"
				default:
					return o, "error: unsupported SysV option\n" + psUsage
				}
				if done {
					break
				}
			}
		default:
			if n := ints(a); len(n) > 0 {
				o.pids, o.any = append(o.pids, n...), true
				continue
			}
			for k := 0; k < len(a); k++ {
				done := true
				switch a[k] {
				case 'a':
					o.mine, done = false, false
				case 'x', 'g':
					o.noTTY, done = true, false
				case 'u':
					if !custom {
						set(aux)
					}
					done = false
				case 'l':
					set("f,uid,pid,ppid,pri,ni,vsz,rss,wchan,stat,tty,bsdtime,args")
					done = false
				case 'j':
					set(jobs)
					done = false
				case 'f':
					o.forest, done = true, false
				case 'w':
					o.wide, done = true, false
				case 'h':
					o.noHead, done = true, false
				case 'e', 'c', 'n', 'r', 'm', 'S', 'T', 'v', 's', 'H':
					done = false
				case 'o':
					if !custom {
						o.cols, custom = nil, true
					}
					output(value(k + 1))
				case 'p':
					o.pids, o.any = append(o.pids, ints(value(k+1))...), true
				case 'k':
					o.sort = append(o.sort, list(value(k+1))...)
				case 'U':
					o.users, o.any = append(o.users, list(value(k+1))...), true
				default:
					return o, "error: unsupported option (BSD syntax)\n" + psUsage
				}
				if done {
					break
				}
			}
			if o.cols == nil {
				o.cols = []string{"pid", "tty=TTY", "stat", "bsdtime", "args"}
			}
			if !o.mine && o.noTTY {
				o.all = true
			}
		}
	}
	if o.cols == nil {
		set(plain)
	}
	if len(o.cols) > 64 {
		o.cols = o.cols[:64]
	}
	return o, ""
}

func ps(_ context.Context, p *shell.Proc) int {
	podProcs(p)
	o, msg := parsePS(p.Args)
	if msg != "" {
		if strings.HasPrefix(msg, "error") {
			warn(p, "%s", strings.TrimSuffix(msg, "\n"))
			return 1
		}
		put(p, strings.TrimSuffix(msg, "\n")+"\n")
		return 0
	}
	c := &psCtx{p: p, now: p.Now(), uid: map[string]int{}, lead: map[int]string{}}
	for _, a := range world.Accounts(p.Deps.Machine) {
		c.uid[a.Name] = a.UID
	}
	c.uid[p.User.Name] = p.User.UID
	var cols []psCol
	blank := true
	for i, n := range o.cols {
		n, head, renamed := strings.Cut(n, "=")
		k, ok := psCols[strings.TrimSpace(n)]
		if !ok || n == "UIDNAME" && i > 0 {
			warn(p, "error: unknown user-defined format specifier \"%s\"\n%s", clip(n, 100), strings.TrimSuffix(psUsage, "\n"))
			return 1
		}
		if renamed {
			k.head, k.width = clip(head, 200), max(k.width, len(clip(head, 200)))
		}
		blank = blank && k.head == ""
		cols = append(cols, k)
	}
	tty := pick(p.TTY == "", "?", p.TTY)
	list := slices.DeleteFunc(everyone(p), func(x shell.Process) bool {
		if o.any {
			wanted := slices.Contains(o.pids, x.PID) || slices.Contains(o.ppids, x.PPID) || slices.Contains(o.users, x.User) || slices.Contains(o.users, strconv.Itoa(c.uid[x.User])) && c.uid[x.User] > 0 ||
				slices.Contains(o.comms, world.Name(x)) || slices.Contains(o.ttys, x.TTY)
			return !wanted
		}
		switch {
		case o.all:
			return false
		case o.noTTY:
			return x.User != p.User.Name
		case !o.mine:
			return x.TTY == "?"
		}
		return x.User != p.User.Name || x.TTY != tty
	})
	if o.forest || o.indent {
		list = forest(list, c.lead, o.forest)
	}
	for _, k := range slices.Backward(o.sort) {
		desc := strings.HasPrefix(k, "-")
		col, ok := psCols[strings.TrimLeft(k, "+-")]
		if !ok {
			warn(p, "error: unknown sort specifier\n%s", strings.TrimSuffix(psUsage, "\n"))
			return 1
		}
		slices.SortStableFunc(list, func(a, b shell.Process) int {
			var n int
			if col.order != nil {
				n = cmp.Compare(col.order(a), col.order(b))
			} else {
				n = strings.Compare(col.show(c, a), col.show(c, b))
			}
			return pick(desc, -n, n)
		})
	}
	wide := 0
	if p.IsTTY(1) && !o.wide {
		wide, _ = p.Size()
	}
	row := func(cell func(i int) string) bool {
		var b strings.Builder
		want, at := 0, 0
		for i, k := range cols {
			s := cell(i)
			pad := 0
			if n := len([]rune(s)); k.right && n < k.width {
				pad = k.width - n
			}
			if i > 0 {
				want++
				pad = max(1, want-at+pad)
			}
			b.WriteString(strings.Repeat(" ", pad) + s)
			at += pad + len([]rune(s))
			want += k.width
		}
		s := b.String()
		if wide > 0 {
			s = clip(s, wide)
		}
		return put(p, s+"\n")
	}
	if !o.noHead && !blank {
		row(func(i int) string { return cols[i].head })
	}
	for _, x := range list {
		if !row(func(i int) string { return cols[i].show(c, x) }) {
			return 1
		}
	}
	if len(list) == 0 {
		return 1
	}
	return 0
}

// forest orders list so children follow their parents, and fills lead with what goes before each command.
func forest(list []shell.Process, lead map[int]string, lines bool) []shell.Process {
	have := map[int]bool{}
	for _, x := range list {
		have[x.PID] = true
	}
	kids := map[int][]shell.Process{}
	for _, x := range list {
		kids[pick(have[x.PPID] && x.PPID != x.PID, x.PPID, 0)] = append(kids[pick(have[x.PPID] && x.PPID != x.PID, x.PPID, 0)], x)
	}
	out := make([]shell.Process, 0, len(list))
	var walk func(pid, depth int, stem string)
	walk = func(pid, depth int, stem string) {
		for i, x := range kids[pid] {
			next := ""
			switch {
			case depth > 0 && lines:
				lead[x.PID] = stem + " \\_ "
				next = stem + pick(i == len(kids[pid])-1, "    ", " |  ")
			case depth > 0:
				lead[x.PID] = strings.Repeat("  ", depth)
			}
			out = append(out, x)
			if depth < 64 {
				walk(x.PID, depth+1, next)
			}
		}
	}
	walk(0, 0, "")
	return out
}

func pstree(_ context.Context, p *shell.Proc) int {
	podProcs(p)
	o, bad := getopt("a,arguments p,show-pids u,uid-changes n,numeric-sort h l,long A,ascii U,unicode c,compact-not s,show-parents g T t V,version", p.Args)
	if bad != "" {
		warn(p, "pstree: %s '%s'\nUsage: pstree [-acglpsStTuZ] [ -h | -H PID ] [ -n | -N type ]\n              [ -A | -G | -U ] [ PID | USER ]\n   or: pstree -V", "unrecognized option", bad)
		return 1
	}
	list := p.Procs.List()
	kids := map[int][]shell.Process{}
	for _, x := range list {
		if x.PPID != x.PID && !strings.HasPrefix(x.Args, "[") {
			kids[x.PPID] = append(kids[x.PPID], x)
		}
	}
	top, user := 1, ""
	if len(o.args) > 0 {
		if n, err := strconv.Atoi(o.args[0]); err == nil {
			top = n
		} else if !slices.ContainsFunc(world.Accounts(p.Deps.Machine), func(a world.Account) bool { return a.Name == o.args[0] }) {
			warn(p, "No such user name: %s", clip(o.args[0], 200))
			return 1
		} else {
			user = o.args[0]
		}
	}
	name := func(x shell.Process) string {
		s := world.Name(x)
		if o.has("a") {
			_, rest, _ := strings.Cut(x.Args, " ")
			s = strings.TrimSpace(s + pick(o.has("p"), fmt.Sprintf(",%d", x.PID), "") + " " + rest)
		} else if o.has("p") {
			s += fmt.Sprintf("(%d)", x.PID)
		}
		if t := threads(x); t > 1 && !o.has("T", "a") {
			s += "\x00" + fmt.Sprintf("%d*[{%s}]", t-1, world.Name(x))
		}
		return s
	}
	cols := 1 << 20
	if p.IsTTY(1) && !o.has("l") {
		cols, _ = p.Size()
	}
	var walk func(x shell.Process, lead, stem string, depth int) bool
	walk = func(x shell.Process, lead, stem string, depth int) bool {
		s, extra, more := strings.Cut(name(x), "\x00")
		sub := kids[x.PID]
		slices.SortStableFunc(sub, func(a, b shell.Process) int { return strings.Compare(world.Name(a), world.Name(b)) })
		if o.has("a") {
			if !put(p, clip(lead+s, cols)+"\n") {
				return false
			}
			for i, k := range sub {
				l := i == len(sub)-1
				if depth < 32 && !walk(k, stem+pick(l, "  └─", "  ├─"), stem+pick(l, "    ", "  │ "), depth+1) {
					return false
				}
			}
			return true
		}
		if len(sub) == 0 {
			return put(p, clip(lead+s+pick(more, "───"+extra, ""), cols)+"\n")
		}
		pad := stem + strings.Repeat(" ", len([]rune(s)))
		n := len(sub) + pick(more, 1, 0)
		for i := range n {
			mark := pick(i == n-1, "└─", "├─")
			if i == 0 {
				mark = pick(n == 1, "───", "─┬─")
			} else {
				mark = " " + mark
			}
			first := pick(i == 0, lead+s, pad)
			if i == len(sub) {
				put(p, clip(first+mark+extra, cols)+"\n")
				continue
			}
			if depth < 32 && !walk(sub[i], first+mark, pad+pick(n == 1, "   ", pick(i == n-1, "   ", " │ ")), depth+1) {
				return false
			}
		}
		return true
	}
	if o.has("s") && user == "" { // above it only those that it comes from
		for n := 0; top != 1 && n < 32; n++ {
			i := slices.IndexFunc(list, func(x shell.Process) bool { return x.PID == top })
			if i < 0 || list[i].PPID == 0 {
				break
			}
			top, kids[list[i].PPID] = list[i].PPID, []shell.Process{list[i]}
		}
	}
	status, owner := 1, map[int]string{}
	for _, x := range list {
		owner[x.PID] = x.User
	}
	for _, x := range list {
		if user == "" && x.PID == top || user != "" && x.User == user && owner[x.PPID] != user && !strings.HasPrefix(x.Args, "[") {
			walk(x, "", "", 0)
			status = 0
		}
	}
	return status
}

// killable reports whether this user may signal x, and whether a signal would end it.
func killable(p *shell.Proc, x shell.Process) (may, dies bool) {
	return root(p) || x.User == p.User.Name, x.PID > 2 && !strings.HasPrefix(x.Args, "[")
}

// signalArg takes a signal such as -9, -KILL or -SIGHUP off args. deadly is false for ones that only ask.
func signalArg(args []string) (rest []string, sig string, deadly bool) {
	sig, deadly = "TERM", true
	names := []string{"HUP", "INT", "QUIT", "ILL", "TRAP", "ABRT", "KILL", "TERM", "USR1", "USR2", "STOP", "CONT", "TSTP", "CHLD", "PIPE", "ALRM", "WINCH"}
	for i := 0; i < len(args); i++ {
		s := strings.TrimPrefix(args[i], "-")
		if s == args[i] || s == "" {
			rest = append(rest, args[i])
			continue
		}
		switch {
		case (s == "s" || s == "-signal") && i+1 < len(args):
			i++
			s = args[i]
		case strings.HasPrefix(s, "-signal="):
			s = s[8:]
		}
		t := strings.TrimPrefix(strings.ToUpper(s), "SIG")
		if n, err := strconv.Atoi(s); err == nil && n >= 0 && n < 65 {
			sig = s
			deadly = n != 0 && n != 17 && n != 18 && n != 19 && n != 20 && n != 23 && n != 28 && n != 1
		} else if slices.Contains(names, t) {
			sig = t
			deadly = !slices.Contains([]string{"STOP", "CONT", "TSTP", "CHLD", "WINCH", "HUP"}, t)
		} else {
			rest = append(rest, args[i])
		}
	}
	return rest, sig, deadly
}

// numbered is the number of a signal that signalArg gave.
func numbered(sig string) int {
	if n, err := strconv.Atoi(sig); err == nil {
		return n
	}
	for n := range 32 {
		if shell.SignalName(n) == sig {
			return n
		}
	}
	return 15
}

// killed ends the processes with a signal and records it. A program that runs here gets the signal, which it may catch.
func killed(p *shell.Proc, l []shell.Process, sig string) {
	var names []string
	for _, x := range l {
		n := numbered(sig)
		if n != 9 && p.Procs.Runs(x.PID) && p.Signal(x.PID, n) == "" || dies(p, x.PID, n) {
			names = append(names, fmt.Sprintf("%d %s", x.PID, clip(x.Args, 80)))
			ended(p.Sys, x, numbered(sig))
		}
	}
	if len(names) > 0 {
		box.Reconcile(p.Sys, sourceOf(p), p.Now())
		record(p, event.Event{Kind: Kill, Command: typed(p), Data: map[string]any{"killed": names}})
	}
}

// dies ends a process that no program of ours runs.
func dies(p *shell.Proc, pid, sig int) bool {
	p.Procs.Told(pid, sig)
	return world.Reap(p.Sys, pid)
}

func pgrep(_ context.Context, p *shell.Proc) int {
	podProcs(p)
	name := self(p)
	args, sig, deadly := p.Args, "TERM", true
	if name == "pkill" {
		args, sig, deadly = signalArg(args)
	}
	o, bad := getopt("f,full l,list-name a,list-full n,newest o,oldest v,inverse x,exact u:,euid U:,uid P:,parent t:,terminal c,count d:,delimiter i,ignore-case e,echo s g: q S w: h,help V,version", args)
	if name == "pidof" {
		o, bad = getopt("s c q w x o: S: z", args)
	}
	usage := "\nUsage:\n " + name + " [options] <pattern>\n\nOptions:\n -f, --full                use full process name to match\n -i, --ignore-case         match case insensitively\n -n, --newest              select most recently started\n -o, --oldest              select least recently started\n -u, --euid <ID,...>       match by effective IDs\n -v, --inverse             negates the matching\n -x, --exact               match exactly with the command name\n\nFor more details see pgrep(1)."
	switch {
	case bad != "":
		warn(p, "%s: %s '%s'\n%s", name, pick(strings.HasPrefix(bad, "--"), "unrecognized option", "invalid option --"), strings.TrimPrefix(bad, pick(strings.HasPrefix(bad, "--"), "", "-")), usage)
		return 2
	case o.has("V"):
		put(p, name+" from procps-ng 4.0.4\n")
		return 0
	case o.has("h"):
		put(p, usage[1:]+"\n")
		return 0
	case name == "pidof":
		return pidof(p, o)
	case len(o.args) == 0 && !o.has("u", "U", "P", "t"):
		return fail(p, 2, "no matching criteria specified\nTry `%s --help' for more information.", name)
	case len(o.args) > 1:
		return fail(p, 2, "only one pattern can be provided\nTry `%s --help' for more information.", name)
	}
	pat := ""
	if len(o.args) == 1 {
		pat = clip(o.args[0], 1024)
	}
	if o.has("x") {
		pat = "^(?:" + pat + ")$"
	}
	re, err := rxsize.Compile(pick(o.has("i"), "(?i)", "") + pat)
	if err != nil {
		return fail(p, 2, "Invalid preceding regular expression")
	}
	if !o.has("f") && len(o.args) == 1 && len(o.args[0]) > 15 && !strings.ContainsAny(pat, `.*[\|`) {
		warn(p, "%s: pattern that searches for process name longer than 15 characters will result in zero matches\nTry `%s -f' option to match against the complete command line.", name, name)
	}
	users := strings.Split(o.get("u", o.get("U", "")), ",")
	uid := map[string]string{"0": "root"}
	for _, a := range world.Accounts(p.Deps.Machine) {
		uid[strconv.Itoa(a.UID)] = a.Name
	}
	var hit []shell.Process
	for _, x := range p.Procs.List() {
		s := world.Name(x)
		if o.has("f") {
			s = strings.Trim(x.Args, "[]")
		}
		m := re.MatchString(s)
		if o.has("u", "U") {
			m = m && slices.ContainsFunc(users, func(u string) bool { return u == x.User || uid[u] == x.User })
		}
		if o.has("P") {
			m = m && slices.Contains(strings.Split(o.get("P", ""), ","), strconv.Itoa(x.PPID))
		}
		if o.has("t") {
			m = m && x.TTY == o.get("t", "")
		}
		if m != o.has("v") && x.PID != p.PID {
			hit = append(hit, x)
		}
	}
	if len(hit) > 1 && o.has("n", "o") {
		slices.SortStableFunc(hit, func(a, b shell.Process) int { return a.Start.Compare(b.Start) })
		hit = pick(o.has("n"), hit[len(hit)-1:], hit[:1])
	}
	if name == "pkill" {
		var die []shell.Process
		denied := false
		for _, x := range hit {
			may, dies := killable(p, x)
			if !may {
				denied = true
				warn(p, "pkill: killing pid %d failed: Operation not permitted", x.PID)
			} else if handled := dies && p.Handled(x.PID, sig); dies && (deadly || handled) {
				if !handled {
					die = append(die, x)
				}
				if o.has("e") {
					say(p, "%s killed (pid %d)\n", world.Name(x), x.PID)
				}
			} else if dies && p.Procs.Runs(x.PID) {
				p.Signal(x.PID, numbered(sig))
			}
		}
		killed(p, die, sig)
		return pick(len(hit) == 0 || denied && len(die) == 0, 1, 0)
	}
	if o.has("c") {
		say(p, "%d\n", len(hit))
		return pick(len(hit) == 0, 1, 0)
	}
	sep := o.get("d", "\n")
	for i, x := range hit {
		if i > 0 {
			put(p, sep)
		}
		s := strconv.Itoa(x.PID)
		if o.has("a") {
			s += " " + strings.Trim(x.Args, "[]")
		} else if o.has("l") {
			s += " " + world.Name(x)
		}
		if !put(p, s) {
			return 1
		}
	}
	if len(hit) == 0 {
		return 1
	}
	put(p, "\n")
	return 0
}

func pidof(p *shell.Proc, o *opts) int {
	podProcs(p)
	var out []string
	for _, a := range o.args {
		for _, x := range slices.Backward(p.Procs.List()) {
			if !strings.HasPrefix(x.Args, "[") && (world.Name(x) == clip(a, 15) || world.Exe(x.Args) == a) && x.PID != p.PID {
				out = append(out, strconv.Itoa(x.PID))
			}
		}
	}
	if len(out) == 0 {
		return 1
	}
	if o.has("s") {
		out = out[:1]
	}
	if !o.has("q") {
		put(p, strings.Join(out, " ")+"\n")
	}
	return 0
}

func killall(_ context.Context, p *shell.Proc) int {
	podProcs(p)
	args, sig, deadly := signalArg(p.Args)
	o, bad := getopt("e,exact I,ignore-case g i,interactive l,list q,quiet r,regexp u:,user v,verbose w,wait y: V,version o: n: Z:", args)
	switch {
	case bad != "" && len(bad) > 2:
		return fail(p, 1, "%s: unknown signal; killall -l lists signals.", clip(strings.TrimLeft(bad, "-"), 100))
	case bad != "" || len(o.args) == 0 && !o.has("u", "l", "V"):
		warn(p, "Usage: killall [OPTION]... [--] NAME...\n       killall -l, --list\n       killall -V, --version\n\n  -e,--exact          require exact match for very long names\n  -I,--ignore-case    case insensitive process name match\n  -g,--process-group  kill process group instead of process\n  -i,--interactive    ask for confirmation before killing\n  -l,--list           list all known signal names\n  -q,--quiet          don't print complaints\n  -r,--regexp         interpret NAME as an extended regular expression\n  -s,--signal SIGNAL  send this signal instead of SIGTERM\n  -u,--user USER      kill only process(es) running as USER\n  -v,--verbose        report if the signal was successfully sent\n  -w,--wait           wait for processes to die")
		return 1
	case o.has("l"):
		put(p, "HUP INT QUIT ILL TRAP ABRT BUS FPE KILL USR1 SEGV USR2 PIPE ALRM TERM STKFLT\nCHLD CONT STOP TSTP TTIN TTOU URG XCPU XFSZ VTALRM PROF WINCH POLL PWR SYS\n")
		return 0
	case o.has("V"):
		put(p, "killall (PSmisc) 23.7\n")
		return 0
	}
	status := 0
	if len(o.args) == 0 {
		o.args = []string{""}
	}
	for _, a := range o.args {
		var re *regexp.Regexp
		if o.has("r") {
			var err error
			if re, err = rxsize.Compile(clip(a, 1024)); err != nil {
				return fail(p, 1, "Bad regular expression: %s", clip(a, 200))
			}
		}
		n := 0
		var die []shell.Process
		for _, x := range p.Procs.List() {
			c := world.Name(x)
			ok := c == clip(a, 15) || a == "" || world.Exe(x.Args) == a || o.has("I") && strings.EqualFold(c, a)
			if re != nil {
				ok = re.MatchString(c)
			}
			if !ok || x.PID == p.PID || strings.HasPrefix(x.Args, "[") || o.has("u") && x.User != o.get("u", "") {
				continue
			}
			n++
			if may, dies := killable(p, x); !may {
				warn(p, "%s(%d): Operation not permitted", c, x.PID)
				n--
			} else if handled := dies && p.Handled(x.PID, sig); dies && (deadly || handled) {
				if !handled {
					die = append(die, x)
				}
				if o.has("v") {
					warn(p, "Killed %s(%d) with signal %d", c, x.PID, numbered(sig))
				}
			} else if dies && p.Procs.Runs(x.PID) {
				p.Signal(x.PID, numbered(sig))
			}
		}
		killed(p, die, sig)
		if n == 0 {
			status = 1
			if !o.has("q") {
				warn(p, "%s: no process found", clip(a, 4096))
			}
		}
	}
	return status
}

// topMem is top's size: KiB while it fits in width, then m, g or t.
func topMem(kib int64, width int) string {
	if s := strconv.FormatInt(kib, 10); len(s) <= width {
		return s
	}
	v := float64(kib)
	for _, u := range "mgt" {
		v /= 1024
		if s := fmt.Sprintf("%.1f%c", v, u); len(s) <= width {
			return s
		}
	}
	return fmt.Sprintf("%.0ft", v)
}

// topText is one screen of top, or with no rows all of it for batch mode.
func topText(p *shell.Proc, o *opts, cols, rows int) string {
	for _, at := range []string{"/usr/bin/top", "/bin/top"} { // the second in busybox's own image
		if i, err := p.FS.Lstat(at); err == nil && !i.Mode.IsDir() {
			if i.Target == "/bin/busybox" {
				return topApplet(p, cols, rows)
			}
			break
		}
	}
	now := p.Now()
	list := everyone(p)
	run, sleep := 0, 0
	for _, x := range list {
		if strings.HasPrefix(x.Stat, "R") {
			run++
		} else {
			sleep++
		}
	}
	c, x := cpuOf(p), memoryAt(p, now)
	mib := func(k int64) float64 { return float64(k) / 1024 }
	var b strings.Builder
	fmt.Fprintf(&b, "top - %s\nTasks: %d total, %3d running, %3d sleeping, %3d stopped, %3d zombie\n", upLine(p), len(list), run, sleep, 0, 0)
	fmt.Fprintf(&b, "%%Cpu(s): %4.1f us, %4.1f sy, %4.1f ni, %4.1f id, %4.1f wa, %4.1f hi, %4.1f si, %4.1f st \n", c.User, c.System, c.Nice, c.Idle, c.IOWait, 0.0, c.SoftIRQ, 0.0)
	fmt.Fprintf(&b, "MiB Mem : %8.1f total, %8.1f free, %8.1f used, %8.1f buff/cache     \nMiB Swap: %8.1f total, %8.1f free, %8.1f used. %8.1f avail Mem \n\n", mib(x.Total), mib(x.Free), mib(x.Used()), mib(x.BuffCache()), 0.0, 0.0, 0.0, mib(x.Available))
	head := "    PID USER      PR  NI    VIRT    RES    SHR S  %CPU  %MEM     TIME+ COMMAND"
	b.WriteString(pick(rows > 0, "\x1b[7m"+head+strings.Repeat(" ", max(0, cols-len(head)))+"\x1b[m", head) + "\n")
	pids := o.all("p")
	list = slices.DeleteFunc(list, func(x shell.Process) bool {
		return len(pids) > 0 && !slices.ContainsFunc(pids, func(s string) bool { return slices.Contains(strings.Split(s, ","), strconv.Itoa(x.PID)) }) ||
			o.has("u") && x.User != o.get("u", "") || o.has("i") && x.CPU == 0
	})
	tick := now.Unix() / 3
	for i, x := range list { // the table holds a lifetime average; top shows the last few seconds
		if x.CPU >= 1 {
			list[i].CPU = max(x.CPU/2, x.CPU+float64((tick*7+int64(x.PID)*13)%41-20)/10)
		}
	}
	mem := strings.Contains(strings.ToUpper(o.get("o", "")), "MEM") || strings.EqualFold(o.get("o", ""), "RES")
	slices.SortStableFunc(list, func(a, b shell.Process) int {
		if mem {
			return cmp.Compare(b.RSS, a.RSS)
		}
		return cmp.Compare(b.CPU, a.CPU)
	})
	n := len(list)
	if rows > 0 {
		n = min(n, max(0, rows-7))
	}
	for _, x := range list[:n] {
		cmd := world.Name(x)
		if o.has("c") {
			cmd = x.Args
		}
		ni := nice(x)
		cs := int(x.Time.Seconds() * 100)
		t := fmt.Sprintf("%d:%02d.%02d", cs/6000, cs/100%60, (cs+x.PID*7)%100)
		if len(t) > 9 {
			t = t[:len(t)-3]
		}
		l := fmt.Sprintf("%7d %-8s %3d %3d %7s %6s %6s %.1s %5.1f %5.1f %9s %s", x.PID, shortUser(x.User), 20+ni, ni, topMem(x.VSZ, 7), topMem(x.RSS, 6), topMem(x.Shared(), 6), x.Stat+"S", x.CPU, x.MEM, t, cmd)
		if rows > 0 {
			l = clip(event.Safe(l), cols)
		}
		b.WriteString(l + "\n")
	}
	return b.String()
}

// topApplet is the screen of busybox's top, in which Alpine's build has no fractions.
func topApplet(p *shell.Proc, cols, rows int) string {
	c, x, l, list := cpuOf(p), memoryAt(p, p.Now()), loadOf(p), everyone(p)
	share := func(v float64) string { return fmt.Sprintf("%4.1f", v) }
	mark := ""
	if exists(p, "/etc/alpine-release") {
		share, mark = func(v float64) string { return fmt.Sprintf("%3.0f", v) }, "%"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Mem: %dK used, %dK free, %dK shrd, %dK buff, %dK cached\n", x.Total-x.Free, x.Free, x.Shmem, x.Buffers, x.Cached)
	fmt.Fprintf(&b, "CPU: %s%% usr %s%% sys %s%% nic %s%% idle %s%% io %s%% irq %s%% sirq\n", share(c.User), share(c.System), share(c.Nice), share(c.Idle), share(c.IOWait), share(0), share(c.SoftIRQ))
	fmt.Fprintf(&b, "Load average: %.2f %.2f %.2f %d/%d %d\n", l[0], l[1], l[2], 2, 2200+len(list), p.PID)
	head := "  PID  PPID USER     STAT   RSS %RSS CPU %CPU COMMAND"
	b.WriteString(pick(rows > 0, "\x1b[7m"+head+strings.Repeat(" ", max(0, cols-len(head)))+"\x1b[m", head) + "\n")
	slices.SortStableFunc(list, func(a, b shell.Process) int { return cmp.Compare(b.CPU, a.CPU) })
	if rows > 0 {
		list = list[:min(len(list), max(0, rows-5))]
	}
	for _, x := range list {
		s := fmt.Sprintf("%5d %5d %-8.8s %-4.1s%6s %s %3d %s %s", x.PID, x.PPID, x.User, x.Stat+"S", topMem(x.RSS, 6), share(x.MEM)+mark, x.PID%p.Deps.Machine.CPUs, share(min(x.CPU, 100))+mark, x.Args)
		if s = strings.ReplaceAll(s, "\n", " "); rows > 0 {
			s = clip(event.Safe(s), cols)
		}
		b.WriteString(s + "\n")
	}
	return b.String()
}

func top(ctx context.Context, p *shell.Proc) int {
	podProcs(p)
	o, bad := getopt("b,batch-mode n:,iterations d:,delay p:,pid u:,filter-any-user U: c,cmdline-toggle o:,sort-override H,threads-show i,idle-toggle s S w e: E: 1 h,help V,version O", p.Args)
	switch {
	case bad != "":
		return fail(p, 1, "unknown option '%s'\nUsage:\n  top -hv | -bcEeHiOSs1 -d secs -n max -u|U user -p pid(s) -o field -w [cols]", strings.TrimLeft(bad, "-"))
	case o.has("h", "V"):
		put(p, "  procps-ng 4.0.4\nUsage:\n  top -hv | -bcEeHiOSs1 -d secs -n max -u|U user -p pid(s) -o field -w [cols]\n")
		return 0
	}
	secs, err := strconv.ParseFloat(o.get("d", "3"), 64)
	if err != nil || !(secs >= 0) {
		return fail(p, 1, "bad delay interval '%s'", clip(o.get("d", ""), 100))
	}
	every := time.Duration(min(max(secs, 0.1), 3600) * float64(time.Second))
	n := o.num("n", 1<<30, 1, 1<<30)
	if o.has("b") {
		for i := range n {
			if i > 0 {
				if !p.Sleep(ctx, every) {
					return 130
				}
				put(p, "\n")
			}
			if !put(p, topText(p, o, 0, 0)) {
				return 1
			}
		}
		return 0
	}
	if !p.IsTTY(1) {
		if p.Getenv("TERM") == "" { // the real one goes without a word
			return 1
		}
		return fail(p, 1, "failed tty get")
	}
	return screen(ctx, p, every, func(cols, rows int) string {
		if n--; n < 0 {
			return ""
		}
		return topText(p, o, cols, rows)
	})
}

func htop(ctx context.Context, p *shell.Proc) int {
	podProcs(p)
	if !p.IsTTY(1) {
		warn(p, "Error opening terminal: unknown.")
		return 1
	}
	return screen(ctx, p, 1500*time.Millisecond, func(cols, rows int) string {
		m, now := p.Deps.Machine, p.Now()
		var b strings.Builder
		barOf := func(share float64, width int, label string) string {
			n := min(width-len(label), int(share*float64(width)))
			return "\x1b[32m" + strings.Repeat("|", max(0, n)) + "\x1b[m" + strings.Repeat(" ", max(0, width-max(n, 0)-len(label))) + label
		}
		per := max(1, min(8, cols/20))
		lines := min((m.CPUs+per-1)/per, max(2, rows/2-4))
		for y := range lines {
			for x := range per {
				c := y + x*((m.CPUs+per-1)/per)
				if c >= m.CPUs {
					break
				}
				share := 0.007
				if telemetry.BusyCPU(m, c) {
					share = 0.97 + float64((now.Unix()+int64(c))%4)/100
				}
				fmt.Fprintf(&b, "%4d[%s]", c, barOf(share, max(4, cols/per-7), fmt.Sprintf("%.1f%%", share*100)))
			}
			b.WriteByte('\n')
		}
		mem := memoryAt(p, now)
		l := loadOf(p)
		fmt.Fprintf(&b, " Mem[%s]   Tasks: %d, %d thr; %d running\n Swp[%s]   Load average: %.2f %.2f %.2f\n%s Uptime: %s\n\n", barOf(float64(mem.Used())/float64(mem.Total), max(10, cols/2-7), fmt.Sprintf("%.0fG/%.2fT", float64(mem.Used())/(1<<20), float64(mem.Total)/(1<<30))),
			len(p.Procs.List()), 2217, 9, barOf(0, max(10, cols/2-7), "0K/0K"), l[0], l[1], l[2], strings.Repeat(" ", max(0, cols/2)), upText(m.Uptime(now)))
		head := "    PID USER      PRI  NI  VIRT   RES   SHR S  CPU% MEM%   TIME+  Command"
		b.WriteString("\x1b[30;42m" + clip(head+strings.Repeat(" ", max(0, cols-len(head))), cols) + "\x1b[m\n")
		list := slices.DeleteFunc(everyone(p), func(x shell.Process) bool { return strings.HasPrefix(x.Args, "[") })
		slices.SortStableFunc(list, func(a, b shell.Process) int { return cmp.Compare(b.CPU, a.CPU) })
		for _, x := range list[:min(len(list), max(0, rows-lines-6))] {
			b.WriteString(clip(event.Safe(fmt.Sprintf("%7d %-9s %3d %3d %5s %5s %5s %.1s %5.1f %4.1f %8s %s", x.PID, clip(x.User, 9), 20+nice(x), nice(x), topMem(x.VSZ, 5), topMem(x.RSS, 5), topMem(x.Shared(), 5), x.Stat+"S", x.CPU, x.MEM, elapsed(x.Time, false), x.Args)), cols) + "\n")
		}
		b.WriteString("\x1b[30;46mF1\x1b[mHelp  \x1b[30;46mF2\x1b[mSetup \x1b[30;46mF3\x1b[mSearch\x1b[30;46mF9\x1b[mKill  \x1b[30;46mF10\x1b[mQuit")
		return b.String()
	})
}

const lsofUsage = "lsof 4.95.0\n latest revision: https://github.com/lsof-org/lsof\n usage: lsof [-i [address]] [-p pid] [-u user] [-c command] [-t] [-n] [-P] [names]\n"

func lsof(_ context.Context, p *shell.Proc) int {
	o, bad := getopt("inet: n P t a o p: u: c: s: l F: V v h +D: d: U R w", expandLsof(p.Args))
	if bad != "" {
		why := "illegal option character: " + strings.TrimLeft(bad, "-")
		if strings.TrimLeft(bad, "-") == "Z" {
			why = "-Z limited to SELinux"
		}
		_, _ = io.WriteString(p.Stderr, "lsof: "+why+"\n"+lsofUsage)
		return 1
	}
	if o.has("v", "V") && len(p.Args) == 1 {
		warn(p, "lsof version information:\n    revision: 4.95.0")
		return 0
	}
	if v := o.get("s", ""); v != "" && !strings.Contains(v, ":") {
		_, _ = io.WriteString(p.Stderr, fmt.Sprintf("lsof: unknown -s protocol: \"%s\"\n%s", clip(v, 100), lsofUsage))
		return 1
	}
	for _, v := range strings.Split(strings.Trim(o.get("p", ""), "^"), ",") {
		if _, err := strconv.Atoi(strings.TrimPrefix(v, "^")); err != nil && v != "" {
			_, _ = io.WriteString(p.Stderr, fmt.Sprintf("lsof: illegal process ID: %s\n%s", clip(v, 100), lsofUsage))
			return 1
		}
	}
	if o.has("h") {
		put(p, lsofUsage)
		return 0
	}
	procs := p.Procs.List()
	keep := func(x shell.Process) bool {
		if v := o.get("p", ""); v != "" && !slices.Contains(strings.Split(v, ","), strconv.Itoa(x.PID)) {
			return false
		}
		if v := o.get("u", ""); v != "" && x.User != v {
			return false
		}
		return !o.has("c") || strings.HasPrefix(world.Name(x), o.get("c", ""))
	}
	byPID := map[int]shell.Process{}
	for _, x := range procs {
		byPID[x.PID] = x
	}
	head := []string{"COMMAND", "PID", "USER", "FD", "TYPE", "DEVICE", "SIZE/OFF", "NODE", "NAME"}
	rows := [][]string{head}
	ids := map[string]bool{}
	var order []string
	add := func(x shell.Process, fd, typ, dev, size, node, name string) {
		id := strconv.Itoa(x.PID)
		if !ids[id] {
			ids[id] = true
			order = append(order, id)
		}
		rows = append(rows, []string{clip(world.Name(x), 9), id, clip(x.User, 8), fd, typ, dev, size, node, name})
	}
	addSocket := func(x shell.Process, s world.Socket) {
		host := pick(s.Local.Addr().IsUnspecified(), "*", s.Local.Addr().String())
		add(x, fmt.Sprintf("%du", s.FD), pick(s.Local.Addr().Is4(), "IPv4", "IPv6"), strconv.Itoa(s.Node()), "0t0", pick(s.UDP, "UDP", "TCP"), fmt.Sprintf("%s:%d%s", host, s.Local.Port(), pick(s.UDP, "", " (LISTEN)")))
	}
	heard := map[string]world.Socket{}
	for _, s := range listening(p) {
		heard[strconv.Itoa(s.Node())] = s
	}
	inet := func(filter string) {
		udp, tcp := strings.Contains(strings.ToLower(filter), "udp"), strings.Contains(strings.ToLower(filter), "tcp")
		_, port, hasPort := strings.Cut(filter, ":")
		for _, s := range listening(p) {
			x := byPID[s.PID]
			if !keep(x) || !root(p) && x.User != p.User.Name || udp && !s.UDP || tcp && s.UDP || hasPort && !slices.Contains(strings.Split(port, ","), strconv.Itoa(int(s.Local.Port()))) {
				continue
			}
			addSocket(x, s)
		}
		for _, c := range conns(p) {
			x, ok := byPID[c.pid]
			if !ok || !keep(x) || !root(p) && x.User != p.User.Name || udp || hasPort && !slices.ContainsFunc(strings.Split(port, ","), func(s string) bool {
				return s == strconv.Itoa(int(c.local.Port())) || s == strconv.Itoa(int(c.peer.Port()))
			}) {
				continue
			}
			add(x, fmt.Sprintf("%du", c.fd), "IPv4", strconv.Itoa(world.SocketNode(c.pid, c.fd)), "0t0", "TCP", fmt.Sprintf("%s->%s (%s)", c.local, c.peer, pick(c.tries, "SYN_SENT", "ESTABLISHED")))
		}
	}
	files := func(x shell.Process) {
		if !root(p) && x.User != p.User.Name {
			add(x, "cwd", "unknown", "", "", "", fmt.Sprintf("/proc/%d/cwd (readlink: Permission denied)", x.PID))
			return
		}
		at := fmt.Sprintf("/proc/%d/", x.PID)
		dir := "/"
		if i, err := p.FS.Lstat(at + "cwd"); err == nil && i.Target != "" {
			dir = i.Target
		}
		node := "2"
		if i, err := p.FS.Stat(dir); err == nil && dir != "/" {
			node = strconv.FormatUint(i.Ino, 10)
		}
		add(x, "cwd", "DIR", "9,0", "4096", node, dir)
		add(x, "rtd", "DIR", "9,0", "4096", "2", "/")
		exe := world.Exe(x.Args)
		if exe == "" {
			add(x, "txt", "unknown", "", "", "", fmt.Sprintf("/proc/%d/exe", x.PID))
			return
		}
		add(x, "txt", "REG", "9,0", strconv.FormatInt(1<<20+int64(len(exe))*4099, 10), strconv.Itoa(2<<20+len(exe)*77), exe)
		l, _ := p.FS.ReadDir(at + "fd")
		slices.SortFunc(l, func(a, b vfs.Info) int { return cmp.Or(len(a.Name)-len(b.Name), strings.Compare(a.Name, b.Name)) })
		for _, i := range l {
			fd, node := i.Name+"u", strings.TrimRight(i.Target[strings.LastIndexByte(i.Target, '[')+1:], "]")
			switch {
			case i.Target == "/dev/null":
				add(x, i.Name+"r", "CHR", "1,3", "0t0", "5", i.Target)
			case i.Target == "/dev/nvidiactl":
				add(x, fd, "CHR", "195,255", "0t0", "1187", i.Target)
			case strings.HasPrefix(i.Target, "/dev/nvidia"):
				n, _ := strconv.Atoi(strings.TrimPrefix(i.Target, "/dev/nvidia"))
				add(x, fd, "CHR", fmt.Sprintf("195,%d", n), "0t0", strconv.Itoa(1188+n), i.Target)
			case strings.HasPrefix(i.Target, "/dev/"):
				add(x, fd, "CHR", "136,0", "0t0", "3", i.Target)
			case strings.HasPrefix(i.Target, "anon_inode:"):
				add(x, fd, "a_inode", "0,15", "0", "1057", strings.TrimPrefix(i.Target, "anon_inode:"))
			case strings.HasPrefix(i.Target, "pipe:"):
				add(x, fd, "FIFO", "0,14", "0t0", node, "pipe")
			case strings.HasPrefix(i.Target, "socket:"):
				if s, ok := heard[node]; ok {
					addSocket(x, s)
				} else {
					add(x, fd, "unix", "0xffff"+p.Deps.Machine.Seed.Hex("lsof/"+node, 12), "0t0", node, "type=STREAM (CONNECTED)")
				}
			default:
				size, no, kind := "0", "0", "REG"
				if at, err := p.FS.Stat(i.Target); err == nil {
					if size, no = strconv.FormatInt(at.Len(), 10), strconv.FormatUint(at.Ino, 10); at.Mode.IsDir() {
						kind, size = "DIR", "4096"
					}
				}
				add(x, fd, kind, "9,0", size, no, i.Target)
			}
		}
	}
	if o.has("inet") {
		inet(o.get("inet", ""))
	} else if len(o.args) > 0 {
		for _, a := range o.args {
			full := p.Path(a)
			if !exists(p, a) {
				warn(p, "lsof: status error on %s: No such file or directory", clip(a, 4096))
				continue
			}
			for _, x := range procs {
				gpu := strings.HasPrefix(full, "/dev/nvidia") && strings.HasPrefix(x.Args, "VLLM")
				if keep(x) && (world.Exe(x.Args) == full || gpu) && (root(p) || x.User == p.User.Name) {
					add(x, pick(gpu, "19u", "txt"), pick(gpu, "CHR", "REG"), pick(gpu, "195,0", "9,0"), pick(gpu, "0t0", "1048576"), "1188", full)
				}
			}
		}
	} else {
		for _, x := range procs {
			if keep(x) {
				files(x)
			}
		}
	}
	if len(rows) == 1 {
		return 1
	}
	if o.has("t") {
		put(p, strings.Join(order, "\n")+"\n")
		return 0
	}
	// lsof's own least widths.
	rows[0][3], rows[0][5], rows[0][6] = "  FD", " DEVICE", "SIZE/OFF"
	put(p, table(rows, "lrrrlrrrl", " "))
	return 0
}

// expandLsof turns -i, whose value is optional and may be the next word, into --inet=VALUE, which getopt can take.
func expandLsof(args []string) []string {
	var out []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		k := strings.IndexByte(a, 'i')
		if !strings.HasPrefix(a, "-") || strings.HasPrefix(a, "--") || k < 0 || strings.ContainsAny(a[:k], "pucsd") {
			out = append(out, a)
			continue
		}
		v := a[k+1:]
		if strings.Trim(v, "nPt") == "" { // -inP
			if v != "" {
				out = append(out, "-"+v)
			}
			v = ""
			if i+1 < len(args) && strings.ContainsAny(args[i+1][:min(1, len(args[i+1]))], ":@TtUu46") {
				i++
				v = args[i]
			}
		}
		if k > 1 {
			out = append(out, a[:k])
		}
		out = append(out, "--inet="+v)
	}
	return out
}

func fuser(_ context.Context, p *shell.Proc) int {
	args, sig, deadly := signalArg(p.Args)
	if len(args) == len(p.Args) { // it kills, if nothing else is said
		sig = "KILL"
	}
	o, bad := getopt("k,kill v,verbose m,mount n:,namespace s,silent u,user a,all i,interactive 4 6 V,version M l", args)
	if bad != "" || len(o.args) == 0 {
		_, _ = io.WriteString(p.Stderr, pick(bad == "", "No process specification given\n", bad+": unknown signal; fuser -l lists signals.\n")+pick(bad == "", "Usage: fuser [-k] [-v] [-s] [-SIGNAL] [-n SPACE] NAME...\n       fuser -l\n       fuser -V\nShows which processes use a file, a socket or a file system.\n", ""))
		return 1
	}
	status := 1
	for _, a := range o.args {
		port, proto, sock := strings.Cut(a, "/")
		if n := o.get("n", ""); n == "tcp" || n == "udp" {
			port, proto, sock = a, n, true
		}
		var pids []int
		if sock && (proto == "tcp" || proto == "udp") {
			for _, s := range listening(p) {
				if strconv.Itoa(int(s.Local.Port())) == port && s.UDP == (proto == "udp") && !slices.Contains(pids, s.PID) {
					pids = append(pids, s.PID)
				}
			}
		} else if !exists(p, a) {
			warn(p, "Specified filename %s does not exist.", clip(a, 4096))
			continue
		} else {
			full := p.Path(a)
			for _, x := range p.Procs.List() {
				if world.Exe(x.Args) == full || strings.HasPrefix(full, "/dev/nvidia") && strings.HasPrefix(x.Args, "VLLM") {
					pids = append(pids, x.PID)
				}
			}
		}
		var die []shell.Process
		var show []string
		for _, x := range p.Procs.List() {
			if may, dies := killable(p, x); slices.Contains(pids, x.PID) && may {
				show = append(show, fmt.Sprintf(" %5d", x.PID))
				if dies && deadly && o.has("k") && !p.Handled(x.PID, sig) {
					die = append(die, x)
				}
				if o.has("v") {
					show[len(show)-1] = fmt.Sprintf("\n%21s%-9s %6d F.... %s", "", x.User, x.PID, world.Name(x))
				}
			}
		}
		if len(show) == 0 {
			continue
		}
		status = 0
		if o.has("s") {
			killed(p, die, sig)
			continue
		}
		if o.has("v") {
			_, _ = io.WriteString(p.Stderr, "                     USER        PID ACCESS COMMAND\n")
		}
		_, _ = io.WriteString(p.Stderr, fmt.Sprintf("%-20s", a+":"))
		put(p, strings.Join(show, ""))
		_, _ = io.WriteString(p.Stderr, "\n")
		killed(p, die, sig)
	}
	return status
}
