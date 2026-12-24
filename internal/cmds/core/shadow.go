package core

import (
	"context"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
)

func init() {
	bin(chage, "chage")
	bin(chsh, "chsh")
	bin(chfn, "chfn")
	bin(newgrp, "newgrp", "sg")
	sbin(groupmod, "groupmod")
	sbin(chgpasswd, "chgpasswd")
	sbin(newusers, "newusers")
	sbin(pwck, "pwck", "grpck")
}

func chage(_ context.Context, p *shell.Proc) int {
	f, st := parse(p, "d:,lastday E:,expiredate i,iso8601 I:,inactive l,list m:,mindays M:,maxdays R:,root W:,warndays", 2)
	if f == nil {
		return st
	}
	usage := func() int {
		_, _ = io.WriteString(p.Stderr, usageText(p))
		return 2
	}
	set := map[int]string{}
	for _, o := range []struct {
		name string
		col  int
		date bool
	}{{"d", 2, true}, {"m", 3, false}, {"M", 4, false}, {"W", 5, false}, {"I", 6, false}, {"E", 7, true}} {
		if !f.has(o.name) {
			continue
		}
		v := f.get(o.name, "")
		n, err := strconv.ParseInt(v, 10, 32)
		if err != nil && o.date {
			var t time.Time
			if t, err = time.Parse("2006-01-02", v); err != nil {
				errf(p, "invalid date '%s'", v)
				return usage()
			}
			n = t.Unix() / 86400
		} else if err != nil || n < -1 {
			errf(p, "invalid numeric argument '%s'", v)
			return usage()
		}
		if v = strconv.FormatInt(n, 10); n == -1 {
			v = ""
		}
		set[o.col] = v
	}
	if len(f.args) != 1 || f.has("l") && len(set) > 0 {
		return usage()
	}
	user := f.args[0]
	if p.User.UID != 0 && (!f.has("l") || user != p.User.Name) {
		return errf(p, "Permission denied.")
	}
	if find1(colonFile(p, "/etc/passwd"), 0, user) == nil {
		return errf(p, "user '%s' does not exist in /etc/passwd", user)
	}
	if len(set) > 0 {
		if err := setAges(p, user, set); err != nil {
			return errf(p, "cannot open /etc/shadow")
		}
		return 0
	}
	if !f.has("l") { // it would ask for each in turn
		_, _ = fmt.Fprintf(p.Stdout, "Changing the aging information for %s\nEnter the new value, or press ENTER for the default\n\n\tMinimum Password Age [0]: ", user)
		_, _ = p.ReadLine()
		return errf(p, "error changing fields")
	}
	raw, err := asRoot(p).ReadFile("/etc/shadow")
	if err != nil {
		return errf(p, "cannot open /etc/shadow")
	}
	var c []string
	for _, l := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(l, user+":") {
			c = strings.Split(l, ":")
		}
	}
	num := func(i int) int64 {
		n, err := strconv.ParseInt(field(c, i), 10, 32)
		if err != nil {
			return -1
		}
		return n
	}
	date := func(day int64) string {
		if day < 0 {
			return "never"
		}
		layout := "Jan 02, 2006"
		if f.has("i") {
			layout = "2006-01-02"
		}
		return time.Unix(day*86400, 0).UTC().Format(layout)
	}
	last, most, idle := num(2), num(4), num(6)
	changed, expires, inactive := date(last), "never", "never"
	switch {
	case last == 0:
		changed = "password must be changed"
		expires, inactive = changed, changed
	case last > 0 && most >= 0 && most < 10000:
		if expires = date(last + most); idle >= 0 {
			inactive = date(last + most + idle)
		}
	}
	_, _ = fmt.Fprintf(p.Stdout, "Last password change\t\t\t\t\t: %s\nPassword expires\t\t\t\t\t: %s\nPassword inactive\t\t\t\t\t: %s\nAccount expires\t\t\t\t\t\t: %s\n"+
		"Minimum number of days between password change\t\t: %d\nMaximum number of days between password change\t\t: %d\nNumber of days of warning before password expires\t: %d\n",
		changed, expires, inactive, date(num(7)), num(3), most, num(5))
	return 0
}

// whose is the account chsh and chfn change, if the caller may.
func whose(p *shell.Proc, f *flags) (string, []string, bool) {
	user := append(f.args, p.User.Name)[0]
	r := find1(colonFile(p, "/etc/passwd"), 0, user)
	switch {
	case r == nil:
		errf(p, "user '%s' does not exist", user)
	case p.User.UID != 0 && user != p.User.Name:
		if base(p) == "chsh" {
			errf(p, "You may not change the shell for '%s'.", user)
		} else {
			errf(p, "Permission denied.")
		}
	case p.User.UID != 0:
		if _, err := ask(p, "Password: "); err != nil || !p.IsTTY(0) {
			errf(p, "PAM: Authentication failure")
			return "", nil, false
		}
		return user, r, true
	default:
		return user, r, true
	}
	return "", nil, false
}

func chsh(_ context.Context, p *shell.Proc) int {
	f, st := parse(p, "R:,root s:,shell", 2)
	if f == nil {
		return st
	}
	user, r, ok := whose(p, f)
	if !ok {
		return 1
	}
	to, given := f.get("s", ""), f.has("s")
	was := field(r, 6)
	if !given {
		_, _ = fmt.Fprintf(p.Stdout, "Changing the login shell for %s\nEnter the new value, or press ENTER for the default\n\tLogin Shell [%s]: ", user, was)
		s, err := p.ReadLine()
		if err != nil && s == "" {
			_, _ = io.WriteString(p.Stdout, "\n")
			return 1
		}
		if to = strings.TrimSpace(s); to == "" {
			return 0
		}
	}
	allowed, _ := asRoot(p).ReadFile("/etc/shells")
	switch {
	case !strings.HasPrefix(to, "/") || strings.ContainsAny(to, ":,=\n"):
		if p.User.UID != 0 || strings.ContainsAny(to, ":,=\n") {
			return errf(p, "Invalid entry: %s", to)
		}
		errf(p, "Warning: %s is an invalid shell", to)
	case !exists(p, to):
		errf(p, "Warning: %s does not exist", to)
	case !p.FS.CanExec(to):
		errf(p, "Warning: %s is not executable", to)
	case !slices.Contains(strings.Split(string(allowed), "\n"), to):
		if p.User.UID != 0 {
			return errf(p, "%s is an invalid shell", to)
		}
		errf(p, "Warning: %s is an invalid shell", to)
	}
	return changePasswd(p, user, 6, to)
}

func changePasswd(p *shell.Proc, user string, col int, to string) int {
	if err := rewrite(p, "/etc/passwd", func(l []string) []string {
		l, _ = row(l, user, func(c []string) []string {
			if col < len(c) {
				c[col] = to
			}
			return c
		})
		return l
	}); err != nil {
		return errf(p, "cannot open /etc/passwd")
	}
	account(p, base(p), user, "", map[string]any{"value": to})
	return 0
}

func chfn(_ context.Context, p *shell.Proc) int {
	f, st := parse(p, "f:,full-name h:,home-phone o:,other r:,room R:,root u,help w:,work-phone ,extrausers", 1)
	if f == nil {
		return st
	}
	if f.has("u") {
		_, _ = io.WriteString(p.Stdout, usageText(p))
		return 0
	}
	user, r, ok := whose(p, f)
	if !ok {
		return 1
	}
	info := strings.SplitN(field(r, 4), ",", 5)
	for len(info) < 5 {
		info = append(info, "")
	}
	parts := []struct{ flag, ask, bad string }{{"f", "Full Name", "name"}, {"r", "Room Number", "room number"}, {"w", "Work Phone", "work phone"}, {"h", "Home Phone", "home phone"}, {"o", "Other", ""}}
	if !f.has("f", "h", "o", "r", "w") {
		_, _ = fmt.Fprintf(p.Stdout, "Changing the user information for %s\nEnter the new value, or press ENTER for the default\n", user)
		for i, c := range parts {
			_, _ = fmt.Fprintf(p.Stdout, "\t%s [%s]: ", c.ask, info[i])
			s, err := p.ReadLine()
			if err != nil && s == "" {
				_, _ = io.WriteString(p.Stdout, "\n")
				return 1
			}
			if s = strings.TrimSpace(s); s != "" {
				info[i] = s
			}
		}
	}
	for i, c := range parts {
		if v := f.get(c.flag, info[i]); strings.ContainsAny(v, ":\n") || c.flag != "o" && strings.ContainsAny(v, ",=") {
			return errf(p, "invalid %s: '%s'", or(c.bad, "other information"), v)
		}
		info[i] = f.get(c.flag, info[i])
	}
	return changePasswd(p, user, 4, strings.Join(info[:4], ",")+strings.TrimSuffix(","+info[4], ","))
}

func groupmod(_ context.Context, p *shell.Proc) int {
	f, st := parse(p, "a,append g:,gid n:,new-name o,non-unique p:,password R:,root P:,prefix U:,users", 2)
	if f == nil {
		return st
	}
	if len(f.args) != 1 {
		_, _ = io.WriteString(p.Stderr, usageText(p))
		return 2
	}
	rows := colonFile(p, "/etc/group")
	if find1(rows, 0, f.args[0]) == nil {
		errf(p, "group '%s' does not exist", f.args[0])
		return 6
	}
	if v := f.get("g", ""); f.has("g") {
		if n, err := strconv.ParseUint(v, 10, 32); err != nil {
			errf(p, "invalid group ID '%s'", v)
			return 3
		} else if find1(rows, 2, strconv.FormatUint(n, 10)) != nil && !f.has("o") {
			errf(p, "GID '%s' already exists", v)
			return 4
		}
	}
	name := f.get("n", f.args[0])
	if name != f.args[0] {
		if !validName(name) {
			errf(p, "invalid group name '%s'", name)
			return 3
		}
		if find1(rows, 0, name) != nil {
			errf(p, "group '%s' already exists", name)
			return 9
		}
	}
	if !needRoot(p, "/etc/group") {
		return 10
	}
	for _, file := range []string{"/etc/group", "/etc/gshadow"} {
		if rewrite(p, file, func(l []string) []string {
			l, _ = row(l, f.args[0], func(c []string) []string {
				for len(c) < 4 {
					c = append(c, "")
				}
				if c[0] = name; file == "/etc/group" && f.has("g") {
					c[2] = f.get("g", "")
				}
				if file == "/etc/gshadow" && f.has("p") {
					c[1] = f.get("p", "")
				}
				if f.has("U") {
					who := f.get("U", "")
					if f.has("a") && c[3] != "" {
						who = c[3] + "," + who
					}
					c[3] = who
				}
				return c
			})
			return l
		}) != nil {
			return 10
		}
	}
	return 0
}

// newgrp starts a shell, and sg one command, with another group.
func newgrp(ctx context.Context, p *shell.Proc) int {
	args := p.Args
	if len(args) > 0 && args[0] == "-" {
		args = args[1:]
	}
	if len(args) == 0 && base(p) == "sg" {
		warn(p, "Usage: sg group [[-c] command]")
		return 1
	}
	if len(args) > 0 && strings.HasPrefix(args[0], "-") {
		warn(p, "Usage: %s", map[bool]string{true: "sg group [[-c] command]", false: "newgrp [-] [group]"}[base(p) == "sg"])
		return 1
	}
	u := p.User
	if len(args) > 0 {
		name, gid, ok := groupName(p, args[0])
		if !ok {
			return errf(p, "group '%s' does not exist", args[0])
		}
		own := u.UID == 0 || gid == u.GID || slices.Contains(u.Groups, name)
		for _, r := range colonFile(p, "/etc/group") {
			own = own || field(r, 2) == strconv.Itoa(gid) && slices.Contains(strings.Split(field(r, 3), ","), u.Name)
		}
		if !own {
			_, _ = ask(p, "Password: ")
			return errf(p, "failed to crypt password with previous salt: Invalid argument")
		}
		if !slices.Contains(u.Groups, name) {
			u.Groups = append(slices.Clone(u.Groups), name)
		}
		u.GID = gid
	} else if r := find1(colonFile(p, "/etc/passwd"), 0, u.Name); r != nil {
		u.GID, _ = strconv.Atoi(field(r, 3))
	}
	q := become(p, u, false)
	if base(p) == "sg" && len(args) > 1 {
		if args = args[1:]; args[0] == "-c" && len(args) > 1 {
			args = args[1:]
		}
		return q.Exec(ctx, "/bin/sh", "-c", args[0])
	}
	return q.Exec(ctx, or(p.Getenv("SHELL"), "/bin/sh"))
}

func chgpasswd(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "c:,crypt-method e,encrypted m,md5 R:,root s:,sha-rounds", 1)
	if f == nil {
		return st
	}
	if !needRoot(p, "/etc/group") {
		return 1
	}
	b, err := slurp(ctx, p.Stdin)
	if err != nil {
		return 1
	}
	groups := colonFile(p, "/etc/group")
	set := map[string]string{}
	bad := false
	for i, l := range strings.Split(strings.TrimSuffix(string(b), "\n"), "\n") {
		if l == "" || i > 1000 {
			break
		}
		name, pass, ok := strings.Cut(l, ":")
		if !ok {
			errf(p, "line %d: missing new password", i+1)
			bad = true
			continue
		}
		if find1(groups, 0, name) == nil {
			errf(p, "line %d: group '%s' does not exist", i+1, name)
			bad = true
			continue
		}
		if set[name] = pass; !f.has("e") {
			set[name] = shaCrypt(ctx, pass, "$6$", saltOf(16))
		}
	}
	if bad {
		return errf(p, "error detected, changes ignored")
	}
	if rewrite(p, "/etc/gshadow", func(l []string) []string {
		for name, hash := range set {
			ok := false
			if l, ok = row(l, name, func(c []string) []string {
				if len(c) > 1 {
					c[1] = hash
				}
				return c
			}); !ok {
				l = append(l, name+":"+hash+"::")
			}
		}
		return l
	}) != nil {
		return errf(p, "cannot open /etc/gshadow")
	}
	return 0
}

func newusers(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "b,badname c:,crypt-method r,system R:,root s:,sha-rounds", 1)
	if f == nil {
		return st
	}
	in := p.Stdin
	if len(f.args) > 0 {
		r, err := openFile(ctx, p, f.args[0])
		if err != nil {
			return errf(p, "%s: %s", f.args[0], errno(err))
		}
		in = r
	}
	if !needRoot(p, "/etc/passwd") {
		return 1
	}
	b, err := slurp(ctx, in)
	if err != nil {
		return 1
	}
	lines := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	bad := false
	for i, l := range lines[:min(len(lines), 200)] {
		if l != "" && strings.Count(l, ":") != 6 {
			errf(p, "line %d: invalid line", i+1)
			bad = true
		}
	}
	if bad {
		return errf(p, "error detected, changes ignored")
	}
	for i, l := range lines[:min(len(lines), 200)] {
		c := strings.Split(l, ":")
		if len(c) != 7 || ctx.Err() != nil {
			continue
		}
		if !validName(c[0]) && !f.has("b") {
			return errf(p, "line %d: invalid user name '%s': use --badname to ignore", i+1, c[0])
		}
		if find1(colonFile(p, "/etc/passwd"), 0, c[0]) == nil {
			id := c[2]
			if id == "" {
				id = strconv.Itoa(freeID(colonFile(p, "/etc/passwd"), f.has("r")))
			}
			gid := or(c[3], id)
			if _, _, ok := groupName(p, gid); !ok {
				if _, err := strconv.Atoi(gid); err != nil {
					gid = id
				}
				_ = rewrite(p, "/etc/group", func(l []string) []string { return append(l, c[0]+":x:"+gid+":") })
				_ = rewrite(p, "/etc/gshadow", func(l []string) []string { return append(l, c[0]+":*::") })
			}
			if _, n, ok := groupName(p, gid); ok {
				gid = strconv.Itoa(n)
			}
			_ = rewrite(p, "/etc/passwd", func(l []string) []string {
				return append(l, strings.Join([]string{c[0], "x", id, gid, c[4], c[5], c[6]}, ":"))
			})
			if c[5] != "" && !exists(p, c[5]) {
				uid, _ := strconv.Atoi(id)
				g, _ := strconv.Atoi(gid)
				if asRoot(p).MkdirAll(c[5], 0o755) == nil {
					_ = asRoot(p).Chown(c[5], uid, g)
				}
			}
		}
		if setPassword(p, c[0], shaCrypt(ctx, c[1], "$6$", saltOf(16))) != nil {
			return errf(p, "cannot open /etc/shadow")
		}
		account(p, "newusers", c[0], c[1], map[string]any{"line": l})
	}
	return 0
}

// pwck looks for what is wrong in the account files, and grpck in the group files. Neither changes them.
func pwck(_ context.Context, p *shell.Proc) int {
	spec, file, width := "b,badname q,quiet r,read-only R:,root s,sort", "/etc/passwd", 7
	kind := "password"
	if base(p) == "grpck" {
		spec, file, width, kind = "r,read-only R:,root s,sort S,silence-warnings", "/etc/group", 4, "group"
	}
	f, st := parse(p, spec, 1)
	if f == nil {
		return st
	}
	if p.User.UID != 0 {
		errf(p, "Permission denied.")
		if !f.has("r") {
			return errf(p, "cannot lock %s; try again later.", file)
		}
		return 1
	}
	if f.has("s") {
		return 0
	}
	if len(f.args) > 0 {
		file = f.args[0]
	}
	b, err := asRoot(p).ReadFile(loc(p, file))
	if err != nil {
		errf(p, "cannot open %s", file)
		return 3
	}
	o := stdout(p)
	defer o.flush()
	wrong, quiet := false, f.has("q")
	for _, l := range strings.Split(strings.TrimSuffix(string(b), "\n"), "\n") {
		c := strings.Split(l, ":")
		if len(c) != width {
			o.s("invalid ", kind, " file entry\ndelete line '", l, "'? No\n")
			wrong = true
			continue
		}
		if kind != "password" {
			continue
		}
		if _, _, ok := groupName(p, c[3]); !ok {
			o.s("user '", c[0], "': no group ", c[3], "\n")
			wrong = true
		}
		if !exists(p, c[5]) && c[5] != "/nonexistent" {
			o.s("user '", c[0], "': directory '", c[5], "' does not exist\n")
			wrong = true
		}
		if c[6] != "" && !exists(p, c[6]) {
			o.s("user '", c[0], "': program '", c[6], "' does not exist\n")
			wrong = true
		}
	}
	if !wrong {
		return 0
	}
	if !quiet {
		o.s(p.Name, ": no changes\n")
	}
	return 2
}
