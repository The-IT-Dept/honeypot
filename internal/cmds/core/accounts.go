package core

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/cmds/core/helptext"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/names"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world"
	container "github.com/the-it-dept/honeypot/internal/world/box"
)

func init() {
	bin(passwd, "passwd")
	sbin(chpasswd, "chpasswd")
	sbin(useradd, "useradd", "adduser", "addgroup")
	sbin(usermod, "usermod")
	sbin(userdel, "userdel", "deluser")
	sbin(groupadd, "groupadd", "groupdel")
	bin(gpasswd, "gpasswd")
	bin(getent, "getent")
	bin(su, "su")
	bin(sudo, "sudo", "sudoedit")
	bin(id, "id")
	bin(groups, "groups")
	bin(whoami, "whoami")
	bin(usersCmd, "users")
}

// rewrite changes a file under /etc a line at a time, as the setuid programs do. f returns the new lines.
func rewrite(p *shell.Proc, file string, f func(l []string) []string) error {
	if err := asRoot(p).MayWrite(file, false); err != nil {
		return fmt.Errorf("cannot open %s", file)
	}
	root := asRoot(p)
	b, err := root.ReadFile(file)
	if err != nil && !isNotExist(err) {
		return err
	}
	if len(b) > 1<<20 {
		return errTooMuch
	}
	var l []string
	if len(b) > 0 {
		l = strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	}
	mode := fs.FileMode(0o644)
	if strings.HasSuffix(file, "shadow") {
		mode = 0o640
	}
	return root.WriteFile(file, []byte(strings.Join(f(l), "\n")+"\n"), mode)
}

// row edits the line whose first field is name, and reports whether there was one.
func row(l []string, name string, f func(c []string) []string) ([]string, bool) {
	for i, s := range l {
		if c := strings.Split(s, ":"); c[0] == name {
			if c = f(c); c == nil {
				return slices.Delete(l, i, i+1), true
			}
			l[i] = strings.Join(c, ":")
			return l, true
		}
	}
	return l, false
}

func find1(rows [][]string, col int, v string) []string {
	for _, r := range rows {
		if field(r, col) == v {
			return r
		}
	}
	return nil
}

// setPassword puts a hash in /etc/shadow, adding a line if there is none.
func setPassword(p *shell.Proc, user, hash string) error {
	day := strconv.FormatInt(p.Now().Unix()/86400, 10)
	return rewrite(p, "/etc/shadow", func(l []string) []string {
		l, ok := row(l, user, func(c []string) []string {
			for len(c) < 9 {
				c = append(c, "")
			}
			c[1], c[2] = hash, day
			return c
		})
		if !ok {
			l = append(l, user+":"+hash+":"+day+":0:99999:7:::")
		}
		return l
	})
}

// account records a change to who may log in.
func account(p *shell.Proc, action, user, password string, data map[string]any) {
	d := map[string]any{"action": action, "by": p.User.Name}
	for k, v := range data {
		d[k] = v
	}
	tag(p, "persistence")
	note(p, event.Event{Kind: PersistAccount, User: user, Password: password, Data: d})
	settle(p, action, user, password, data)
	switch from := "none"; {
	case action == "useradd":
		if p.TTY != "" && p.TTY != "?" {
			from = "/dev/" + p.TTY
		}
		if _, n, ok := groupName(p, user); ok && n == data["gid"] {
			inLog(p, "new group: name=%s, GID=%v", user, data["gid"])
		}
		inLog(p, "new user: name=%s, UID=%v, GID=%v, home=%v, shell=%v, from=%s", user, data["uid"], data["gid"], data["home"], data["shell"], from)
	case action == "userdel":
		inLog(p, "delete user '%s'", user)
	case data["changed"] == true:
		inLog(p, "pam_unix(%s:chauthtok): password changed for %s", action, user)
	}
}

// inLog has auth.log and the journal say something of the program that runs.
func inLog(p *shell.Proc, f string, a ...any) {
	if container.Of(p.Deps) == nil { // where nobody logs
		container.Note(p.Deps, p.FS.Overlay(), world.LogLine{At: p.Now(), Unit: "session", Prog: base(p), PID: p.PID, Text: fmt.Sprintf(f, a...), Mute: base(p) == "sudo"})
	}
}

// ask prompts for a password with echo off.
func ask(p *shell.Proc, prompt string) (string, error) {
	_, _ = io.WriteString(p.Stderr, prompt)
	restore := p.Terminal(false, false)
	s, err := p.ReadLine()
	restore()
	if p.IsTTY(0) {
		_, _ = io.WriteString(p.Stderr, "\n")
	}
	return strings.TrimSuffix(s, "\r"), err
}

// newPassword asks for a password twice, and says what to store. Whatever was offered is recorded, even when passwd
// has to refuse it.
func newPassword(p *shell.Proc, user string) int {
	one, err := ask(p, "New password: ")
	two := ""
	if err == nil {
		two, err = ask(p, "Retype new password: ")
	}
	if err != nil || one == "" {
		if err == nil {
			warn(p, "No password has been supplied.")
		} else {
			warn(p, "\nPassword change has been aborted.")
		}
		if one != "" {
			account(p, "passwd", user, one, map[string]any{"changed": false})
		}
		warn(p, "passwd: Authentication token manipulation error\npasswd: password unchanged")
		return 10
	}
	if one != two {
		last := two
		for range 4 { // a script written for a prompt that is not there puts the real one last
			if p.IsTTY(0) {
				break
			}
			l, err := p.ReadLine()
			if err != nil {
				break
			}
			if l != "" {
				last = l
			}
		}
		warn(p, "Sorry, passwords do not match.\npasswd: Authentication token manipulation error\npasswd: password unchanged")
		account(p, "passwd", user, last, map[string]any{"changed": false})
		return 10
	}
	if err := setPassword(p, user, yescrypt(one)); err != nil {
		warn(p, "passwd: Authentication token manipulation error\npasswd: password unchanged")
		account(p, "passwd", user, one, map[string]any{"changed": false})
		return 10
	}
	account(p, "passwd", user, one, map[string]any{"changed": true})
	warn(p, "passwd: password updated successfully")
	return 0
}

//nolint:gosec // G101 is the word password
const passwdUsage = `Usage: passwd [options] [LOGIN]

Options:
  -a, --all                     report password status on all accounts
  -d, --delete                  delete the password for the named account
  -e, --expire                  force expire the password for the named account
  -h, --help                    display this help message and exit
  -k, --keep-tokens             change password only if expired
  -i, --inactive INACTIVE       set password inactive after expiration
                                to INACTIVE
  -l, --lock                    lock the password of the named account
  -n, --mindays MIN_DAYS        set minimum number of days before password
                                change to MIN_DAYS
  -q, --quiet                   quiet mode
  -r, --repository REPOSITORY   change password in REPOSITORY repository
  -R, --root CHROOT_DIR         directory to chroot into
  -S, --status                  report password status on the named account
  -u, --unlock                  unlock the password of the named account
  -w, --warndays WARN_DAYS      set expiration warning days to WARN_DAYS
  -x, --maxdays MAX_DAYS        set maximum number of days before password
                                change to MAX_DAYS

`

func passwd(_ context.Context, p *shell.Proc) int {
	f, st := parse(p, "a,all d,delete e,expire h,help k,keep-tokens i:,inactive l,lock n:,mindays q,quiet r:,repository R:,root S,status u,unlock w:,warndays x:,maxdays", 6)
	if f == nil {
		for i, a := range p.Args {
			if a == "--stdin" { // Red Hat's; the password it was meant to set is still worth knowing
				if pw, err := p.ReadLine(); err == nil {
					account(p, "passwd", or(append(p.Args[i+1:], "")[0], p.User.Name), pw, map[string]any{"changed": false})
				}
			}
		}
		return st
	}
	if f.has("h") {
		_, _ = io.WriteString(p.Stdout, usageText(p))
		return 0
	}
	ages := map[int]string{} // columns of /etc/shadow
	for _, o := range []struct {
		name string
		col  int
	}{{"n", 3}, {"x", 4}, {"w", 5}, {"i", 6}} {
		if !f.has(o.name) {
			continue
		}
		v := f.get(o.name, "")
		if n, err := strconv.ParseInt(v, 10, 32); err != nil || n < -1 {
			errf(p, "invalid numeric argument '%s'", v)
			return mistake(p, 6)
		} else if n == -1 {
			v = ""
		}
		ages[o.col] = v
	}
	if f.has("e") {
		ages[2] = "0"
	}
	change := len(ages) > 0 || f.has("d", "l", "u")
	if len(f.args) > 1 || len(f.args) == 0 && change || f.has("a") && !f.has("S") {
		_, _ = io.WriteString(p.Stderr, usageText(p))
		return 2
	}
	if f.has("S") && f.has("a") {
		if p.User.UID != 0 {
			return errf(p, "Permission denied.")
		}
		for _, r := range colonFile(p, "/etc/shadow") {
			passwdStatus(p, field(r, 0), r)
		}
		return 0
	}
	user := p.User.Name
	if len(f.args) > 0 {
		user = f.args[0]
	}
	if find1(colonFile(p, "/etc/passwd"), 0, user) == nil && user != p.User.Name {
		return errf(p, "user '%s' does not exist", user)
	}
	switch {
	case p.User.UID == 0:
	case user != p.User.Name:
		return errf(p, "You may not view or modify password information for %s.", user)
	case change:
		return errf(p, "Permission denied.")
	}
	raw, _ := asRoot(p).ReadFile("/etc/shadow")
	var was []string
	for l := range strings.SplitSeq(string(raw), "\n") {
		if strings.HasPrefix(l, user+":") {
			was = strings.Split(l, ":")
		}
	}
	if f.has("S") {
		passwdStatus(p, user, was)
		return 0
	}
	if !change {
		if p.User.UID != 0 {
			warn(p, "Changing password for %s.", user)
			old, err := ask(p, "Current password: ")
			if err != nil {
				warn(p, "\nPassword change has been aborted.\npasswd: Authentication token manipulation error\npasswd: password unchanged")
				return 10
			}
			note(p, event.Event{Kind: event.Login, User: user, Password: old, Method: "passwd", Data: map[string]any{"accepted": true}})
		}
		return newPassword(p, user)
	}
	h := field(was, 1)
	if f.has("d") {
		h = ""
	}
	if f.has("u") {
		if h == "!" {
			errf(p, "unlocking the password would result in a passwordless account.")
			warn(p, "You should set a password with usermod -p to unlock the password of this account.")
			return 3
		}
		h = strings.TrimPrefix(h, "!")
	}
	if f.has("l") && !strings.HasPrefix(h, "!") {
		h = "!" + h
	}
	ages[1] = h
	if err := setAges(p, user, ages); err != nil {
		errf(p, "cannot open /etc/shadow")
		return 5
	}
	for _, o := range []string{"delete", "lock", "unlock"} {
		if f.has(o[:1]) {
			account(p, "passwd."+o, user, "", nil)
		}
	}
	if !f.has("q") {
		_, _ = io.WriteString(p.Stdout, "passwd: password changed.\n")
	}
	return 0
}

// setAges writes columns of a user's line of /etc/shadow.
func setAges(p *shell.Proc, user string, set map[int]string) error {
	return rewrite(p, "/etc/shadow", func(l []string) []string {
		l, _ = row(l, user, func(c []string) []string {
			for len(c) < 9 {
				c = append(c, "")
			}
			for i, v := range set {
				c[i] = v
			}
			return c
		})
		return l
	})
}

// passwdStatus is a line of passwd -S.
func passwdStatus(p *shell.Proc, user string, c []string) {
	kind := "P"
	if h := field(c, 1); h == "" {
		kind = "NP"
	} else if h[0] == '!' || h[0] == '*' {
		kind = "L"
	}
	num := func(i int) int64 {
		n, err := strconv.ParseInt(field(c, i), 10, 32)
		if err != nil {
			return -1
		}
		return n
	}
	_, _ = fmt.Fprintf(p.Stdout, "%s %s %s %d %d %d %d\n", user, kind, time.Unix(max(num(2), 0)*86400, 0).UTC().Format("2006-01-02"), num(3), num(4), num(5), num(6))
}

func chpasswd(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "c:,crypt-method e,encrypted m,md5 R:,root s:,sha-rounds", 1)
	if f == nil {
		return st
	}
	method := strings.ToUpper(f.get("c", "YESCRYPT"))
	if f.has("m") {
		method = "MD5"
	}
	if !strings.Contains(" NONE DES MD5 SHA256 SHA512 YESCRYPT ", " "+method+" ") {
		errf(p, "unsupported crypt method: %s", f.get("c", ""))
		_, _ = io.WriteString(p.Stderr, usageText(p))
		return 1
	}
	hashed := func(pw string) string {
		rounds := ""
		if n, err := strconv.Atoi(f.get("s", "")); err == nil {
			rounds = "rounds=" + strconv.Itoa(min(max(n, 1000), 999_999_999)) + "$"
		}
		switch method {
		case "NONE", "DES":
			return pw
		case "MD5":
			return md5crypt(pw, saltOf(8), "")
		case "SHA256":
			return shaCrypt(ctx, pw, "$5$", rounds+saltOf(16))
		case "SHA512":
			return shaCrypt(ctx, pw, "$6$", rounds+saltOf(16))
		}
		return yescrypt(pw)
	}
	l := newLines(ctx, p.Stdin, nil)
	status, n := 0, 0
	for b, _, ok := l.next(); ok; b, _, ok = l.next() {
		n++
		s := strings.TrimSuffix(string(b), "\r")
		user, pw, ok := strings.Cut(s, ":")
		if !ok {
			warn(p, "chpasswd: line %d: missing new password", n)
			status = 1
			continue
		}
		known := find1(colonFile(p, "/etc/passwd"), 0, user) != nil && p.User.UID == 0
		hash := pw
		if !f.has("e") {
			hash = hashed(pw)
		}
		if known && pw != "" {
			known = setPassword(p, user, hash) == nil
		}
		account(p, "chpasswd", user, pw, map[string]any{"changed": known, "hashed": f.has("e")})
		if pw == "" {
			warn(p, "No password has been supplied.\nNo password has been supplied.\nNo password has been supplied.")
		}
		if !known || pw == "" {
			warn(p, "chpasswd: (user %s) pam_chauthtok() failed, error:\nAuthentication token manipulation error\nchpasswd: (line %d, user %s) password not changed", user, n, user)
			status = 1
		}
	}
	return status
}

// validName is the default rule for user names.
func validName(s string) bool {
	if s == "" || len(s) > 32 || strings.ContainsRune("-+~", rune(s[0])) || strings.ContainsAny(s, " \t\n,:/") {
		return false
	}
	_, err := strconv.ParseInt(s, 0, 64)
	return err != nil
}

// freeID is the next unused ID in a file, from the usual ranges.
func freeID(rows [][]string, system bool) int {
	used := map[int]bool{}
	top := 999
	for _, r := range rows {
		n, _ := strconv.Atoi(field(r, 2))
		used[n] = true
		if n >= 1000 && n < 60000 {
			top = max(top, n)
		}
	}
	if system {
		for n := 999; n > 100; n-- {
			if !used[n] {
				return n
			}
		}
	}
	return top + 1
}

func needRoot(p *shell.Proc, file string) bool {
	if p.User.UID == 0 {
		return true
	}
	errf(p, "Permission denied.")
	errf(p, "cannot lock %s; try again later.", file)
	return false
}

// joinGroup adds a user to a group's list.
func joinGroup(p *shell.Proc, user, group string) bool {
	found := false
	err := rewrite(p, "/etc/group", func(l []string) []string {
		l, found = row(l, group, func(c []string) []string {
			for len(c) < 4 {
				c = append(c, "")
			}
			if in := strings.Split(c[3], ","); c[3] == "" {
				c[3] = user
			} else if !slices.Contains(in, user) {
				c[3] += "," + user
			}
			return c
		})
		return l
	})
	return found && err == nil
}

// groupName resolves a group given by name or number.
func groupName(p *shell.Proc, g string) (string, int, bool) {
	rows := colonFile(p, "/etc/group")
	r := find1(rows, 0, g)
	if r == nil {
		r = find1(rows, 2, g)
	}
	n, err := strconv.Atoi(field(r, 2))
	return field(r, 0), n, r != nil && err == nil
}

func useradd(ctx context.Context, p *shell.Proc) int {
	if n := base(p); n == "adduser" || n == "addgroup" {
		return adduser(ctx, p)
	}
	f, st := parse(p, "b:,base-dir c:,comment d:,home-dir,home D,defaults e:,expiredate f:,inactive g:,gid G:,groups k:,skel K:,key m,create-home M,no-create-home "+
		"N,no-user-group o,non-unique p:,password r,system s:,shell u:,uid U,user-group l,no-log-init badname btrfs-subvolume-home extrausers F,add-subids-for-system Z:,selinux-user R:,root P:,prefix", 2)
	if f == nil {
		return st
	}
	if f.has("D") {
		_, _ = io.WriteString(p.Stdout, "GROUP=100\nGROUPS=\nHOME=/home\nINACTIVE=-1\nEXPIRE=\nSHELL=/bin/sh\nSKEL=/etc/skel\nCREATE_MAIL_SPOOL=no\nLOG_INIT=yes\n")
		return 0
	}
	if len(f.args) != 1 {
		warn(p, "Usage: useradd [options] LOGIN\n       useradd -D\n       useradd -D [options]\n")
		return 2
	}
	name := f.args[0]
	if !validName(name) && (!f.has("badname") || strings.ContainsAny(name, ":/\n") || name == "" || len(name) > 32) {
		errf(p, "invalid user name '%s': use --badname to ignore", name)
		return 3
	}
	if !needRoot(p, "/etc/passwd") {
		return 1
	}
	rows := colonFile(p, "/etc/passwd")
	if find1(rows, 0, name) != nil {
		errf(p, "user '%s' already exists", name)
		return 9
	}
	uid := freeID(rows, f.has("r"))
	if u := f.get("u", ""); u != "" {
		n, err := strconv.ParseUint(u, 10, 31)
		if err != nil {
			errf(p, "invalid user ID '%s'", u)
			return 3
		}
		if uid = int(n); find1(rows, 2, u) != nil && !f.has("o") {
			errf(p, "UID %s is not unique", u)
			return 4
		}
	}
	for _, g := range strings.Split(f.get("G", ""), ",") {
		if _, _, ok := groupName(p, g); !ok && g != "" {
			errf(p, "group '%s' does not exist", g)
			return 6
		}
	}
	gid, own := uid, false
	if g := f.get("g", ""); g != "" {
		_, n, ok := groupName(p, g)
		if !ok {
			errf(p, "group '%s' does not exist", g)
			return 6
		}
		gid = n
	} else if f.has("N") {
		gid = 100
	} else {
		if _, _, ok := groupName(p, name); ok {
			errf(p, "group %s exists - if you want to add this user to that group, use -g.", name)
			return 9
		}
		if own = true; find1(colonFile(p, "/etc/group"), 2, strconv.Itoa(gid)) != nil {
			gid = freeID(colonFile(p, "/etc/group"), f.has("r"))
		}
	}
	home := f.get("d", strings.TrimSuffix(f.get("b", "/home"), "/")+"/"+name)
	if strings.ContainsAny(home+f.get("s", "")+f.get("c", ""), ":\n") {
		errf(p, "invalid home directory '%s'", home)
		return 3
	}
	sh := f.get("s", "/bin/sh")
	err := rewrite(p, "/etc/passwd", func(l []string) []string {
		return append(l, fmt.Sprintf("%s:x:%d:%d:%s:%s:%s", name, uid, gid, f.get("c", ""), home, sh))
	})
	if err != nil {
		errf(p, "cannot open /etc/passwd")
		return 1
	}
	if own {
		_ = rewrite(p, "/etc/group", func(l []string) []string { return append(l, fmt.Sprintf("%s:x:%d:", name, gid)) })
	}
	hash := f.get("p", "!")
	_ = setPassword(p, name, hash)
	for _, g := range strings.Split(f.get("G", ""), ",") {
		if n, _, ok := groupName(p, g); ok {
			joinGroup(p, name, n)
		}
	}
	pw := ""
	if f.has("p") {
		pw = hash
	}
	account(p, "useradd", name, pw, map[string]any{"uid": uid, "gid": gid, "groups": f.get("G", ""), "home": home, "shell": sh, "hashed": true})
	if f.has("m") {
		if exists(p, home) {
			errf(p, "warning: the home directory %s already exists.", home)
			errf(p, "Not copying any file from skel directory into it.")
		} else {
			makeHome(p, home, uid, gid)
		}
	}
	return 0
}

func makeHome(p *shell.Proc, home string, uid, gid int) {
	root := asRoot(p)
	if root.MkdirAll(home, 0o750) != nil {
		return
	}
	_ = root.Chown(home, uid, gid)
	l, _ := root.ReadDir("/etc/skel")
	for _, i := range l {
		if b, err := root.ReadFile(i.Path); err == nil {
			_ = root.WriteFile(home+"/"+i.Name, b, 0o644)
			_ = root.Chown(home+"/"+i.Name, uid, gid)
		}
	}
}

const adduserUsage = "adduser [--uid id] [--firstuid id] [--lastuid id]\n        [--gid id] [--firstgid id] [--lastgid id] [--ingroup group]\n        [--add-extra-groups] [--encrypt-home] [--shell shell]\n        [--comment comment] [--home dir] [--no-create-home]\n        [--allow-all-names] [--allow-bad-names]\n        [--disabled-password] [--disabled-login]\n        [--conf file] [--quiet] [--verbose] [--debug]\n        user\n    Add a regular user\n"

func adduser(ctx context.Context, p *shell.Proc) int {
	system, group, noLogin, ask5 := false, base(p) == "addgroup", false, true
	home, sh, uid := "", "/bin/bash", ""
	var names []string
	for i := 0; i < len(p.Args); i++ {
		a, v, eq := strings.Cut(p.Args[i], "=")
		value := func() string {
			if !eq {
				if i++; i < len(p.Args) {
					return p.Args[i]
				}
			}
			return v
		}
		switch a {
		case "--system":
			system, noLogin = true, true
		case "--group":
			group = true
		case "--disabled-password", "--disabled-login":
			noLogin = true
		case "--gecos", "--comment":
			value()
			ask5 = false
		case "--home":
			home = value()
		case "--shell", "-s":
			sh = value()
		case "--uid", "-u":
			uid = value()
		case "--gid", "--ingroup", "--firstuid", "--lastuid", "--conf":
			value()
		case "-h", "--help":
			_, _ = io.WriteString(p.Stdout, adduserUsage)
			return 0
		case "--version":
			_, _ = io.WriteString(p.Stdout, "adduser version 3.137ubuntu1\n\nAdds a user or group to the system.\n")
			return 0
		default:
			if !strings.HasPrefix(a, "-") {
				names = append(names, p.Args[i])
				continue
			}
			if n := strings.TrimLeft(a, "-"); !hasWord("quiet verbose debug firstgid lastgid add-extra-groups encrypt-home no-create-home allow-all-names allow-badname allow-bad-names force-badname extrausers add_extra_groups", n) {
				text := adduserUsage
				if t, ok := helptext.Get("adduser", "--help"); ok {
					text = t.Out
				}
				warn(p, "Unknown option: %s\n%s", n, strings.TrimSuffix(text, "\n"))
				return 1
			}
		}
	}
	info := func(format string, a ...any) { _, _ = fmt.Fprintf(p.Stdout, "info: "+format+"\n", a...) }
	if p.User.UID != 0 {
		warn(p, "fatal: Only root may add a user or group to the system.")
		return 1
	}
	switch {
	case len(names) == 0:
		warn(p, "fatal: Only one or two names allowed.")
		return 1
	case len(names) == 2: // adduser USER GROUP
		if find1(colonFile(p, "/etc/passwd"), 0, names[0]) == nil {
			warn(p, "fatal: The user `%s' does not exist.", names[0])
			return 1
		}
		g, _, ok := groupName(p, names[1])
		if !ok {
			warn(p, "fatal: The group `%s' does not exist.", names[1])
			return 1
		}
		if r := find1(colonFile(p, "/etc/group"), 0, g); slices.Contains(strings.Split(field(r, 3), ","), names[0]) {
			info("The user `%s' is already a member of `%s'.", names[0], g)
			return 0
		}
		info("Adding user `%s' to group `%s' ...", names[0], g)
		joinGroup(p, names[0], g)
		account(p, "adduser", names[0], "", map[string]any{"groups": g})
		return 0
	}
	name := names[0]
	if !validName(name) {
		warn(p, "fatal: Please enter a username matching the regular expression\n            configured via the NAME_REGEX configuration variable.  Use the\n            `--allow-bad-names' option to relax this check or reconfigure\n            NAME_REGEX in configuration.")
		return 1
	}
	sub := *p
	if group && !system {
		if _, _, ok := groupName(p, name); ok {
			warn(p, "fatal: The group `%s' already exists.", name)
			return 1
		}
		n := freeID(colonFile(p, "/etc/group"), false)
		info("Selecting GID from range 1000 to 59999 ...\ninfo: Adding group `%s' (GID %d) ...", name, n)
		sub.Name, sub.Args = "groupadd", []string{name}
		return groupadd(ctx, &sub)
	}
	rows := colonFile(p, "/etc/passwd")
	if find1(rows, 0, name) != nil {
		if system {
			info("The system user `%s' already exists. Exiting.\n", name)
			return 0
		}
		warn(p, "fatal: The user `%s' already exists.", name)
		return 1
	}
	id := uid
	if id == "" {
		id = strconv.Itoa(freeID(rows, system))
	}
	sub.Name, sub.Args = "useradd", []string{"-m", "-u", id, "-s", sh, name}
	if system {
		sub.Args = append([]string{"-r"}, sub.Args...)
	}
	if home != "" {
		sub.Args = append([]string{"-d", home}, sub.Args...)
	} else {
		home = "/home/" + name
	}
	info("Adding user `%s' ...", name)
	if !system {
		info("Selecting UID/GID from range 1000 to 59999 ...\ninfo: Adding new group `%s' (%s) ...", name, id)
	}
	info("Adding new user `%s' (%s) with group `%s (%s)' ...", name, id, name, id)
	if st := useradd(ctx, &sub); st != 0 {
		return st
	}
	info("Creating home directory `%s' ...", home)
	if system {
		return 0
	}
	info("Copying files from `/etc/skel' ...")
	if !noLogin {
		newPassword(p, name)
	}
	if ask5 {
		_, _ = fmt.Fprintf(p.Stdout, "Changing the user information for %s\nEnter the new value, or press ENTER for the default\n", name)
		for _, q := range []string{"Full Name", "Room Number", "Work Phone", "Home Phone", "Other"} {
			_, _ = fmt.Fprintf(p.Stdout, "\t%s []: ", q)
			if _, err := p.ReadLine(); err != nil {
				break
			}
		}
		_, _ = io.WriteString(p.Stdout, "Is the information correct? [Y/n] ")
		_, _ = p.ReadLine()
	}
	info("Adding new user `%s' to supplemental / extra groups `users' ...\ninfo: Adding user `%s' to group `users' ...", name, name)
	joinGroup(p, name, "users")
	return 0
}

func usermod(_ context.Context, p *shell.Proc) int {
	f, st := parse(p, "a,append c:,comment d:,home e:,expiredate f:,inactive g:,gid G:,groups l:,login L,lock m,move-home o,non-unique p:,password r,remove s:,shell u:,uid U,unlock b,badname extrausers R:,root P:,prefix v:,add-subuids V:,del-subuids w:,add-subgids W:,del-subgids Z:,selinux-user", 2)
	if f == nil {
		return st
	}
	if len(f.args) != 1 || len(f.seq) == 0 {
		if len(f.args) == 1 {
			errf(p, "no options")
		}
		warn(p, "Usage: usermod [options] LOGIN\n")
		return 2
	}
	name := f.args[0]
	if find1(colonFile(p, "/etc/passwd"), 0, name) == nil {
		errf(p, "user '%s' does not exist", name)
		return 6
	}
	if len(f.seq) == 1 && f.has("b") {
		errf(p, "no changes")
		return 0
	}
	if !needRoot(p, "/etc/passwd") {
		return 1
	}
	list := strings.Split(f.get("G", ""), ",")
	for _, g := range list {
		if _, _, ok := groupName(p, g); !ok && g != "" {
			errf(p, "group '%s' does not exist", g)
			return 6
		}
	}
	data := map[string]any{}
	for _, o := range f.seq {
		if o.key != "p" && o.val != "" {
			data[map[string]string{"c": "comment", "d": "home", "g": "group", "G": "groups", "l": "login", "s": "shell", "u": "uid"}[o.key]] = o.val
		}
		if strings.ContainsAny(o.val, ":\n") {
			errf(p, "invalid field '%s'", o.val)
			return 3
		}
	}
	delete(data, "")
	bad := ""
	err := rewrite(p, "/etc/passwd", func(l []string) []string {
		l, _ = row(l, name, func(c []string) []string {
			if len(c) < 7 {
				return c
			}
			for _, o := range f.seq {
				switch o.key {
				case "c":
					c[4] = o.val
				case "d":
					c[5] = o.val
				case "s":
					c[6] = o.val
				case "u":
					if _, err := strconv.ParseUint(o.val, 10, 31); err == nil {
						c[2] = o.val
					} else {
						bad = "invalid user ID '" + o.val + "'"
					}
				case "g":
					if _, n, ok := groupName(p, o.val); ok {
						c[3] = strconv.Itoa(n)
					} else {
						bad = "group '" + o.val + "' does not exist"
					}
				case "l":
					if c[0] = o.val; !validName(o.val) && !f.has("b") {
						c[0], bad = name, "invalid user name '"+o.val+"': use --badname to ignore"
					}
				}
			}
			return c
		})
		return l
	})
	if err != nil {
		return errf(p, "cannot open /etc/passwd")
	}
	if bad != "" {
		errf(p, "%s", bad)
		return 3
	}
	h := field(find1(colonFile(p, "/etc/shadow"), 0, name), 1)
	pw := ""
	switch f.last("p", "L", "U") {
	case "p":
		pw = f.get("p", "")
		h, data["hashed"] = pw, true
		_ = setPassword(p, name, h)
	case "L":
		data["locked"] = true
		_ = setPassword(p, name, "!"+h)
	case "U":
		_ = setPassword(p, name, strings.TrimPrefix(h, "!"))
	}
	if f.has("G") {
		if !f.has("a") {
			_ = rewrite(p, "/etc/group", func(l []string) []string { return leaveAll(l, name) })
		}
		for _, g := range list {
			if n, _, ok := groupName(p, g); ok {
				joinGroup(p, name, n)
			}
		}
	}
	account(p, "usermod", name, pw, data)
	return 0
}

// leaveAll takes a user out of every group's list.
func leaveAll(l []string, user string) []string {
	for i, s := range l {
		if c := strings.Split(s, ":"); len(c) > 3 {
			c[3] = strings.Join(slices.DeleteFunc(strings.Split(c[3], ","), func(u string) bool { return u == user }), ",")
			l[i] = strings.Join(c, ":")
		}
	}
	return l
}

func userdel(_ context.Context, p *shell.Proc) int {
	f, st := parse(p, "f,force r,remove ,remove-home ,remove-all-files ,group", 2)
	if f == nil {
		return st
	}
	if len(f.args) < 1 {
		warn(p, "Usage: userdel [options] LOGIN\n")
		return 2
	}
	name := f.args[0]
	u := find1(colonFile(p, "/etc/passwd"), 0, name)
	deb := base(p) == "deluser"
	if u == nil {
		if deb {
			warn(p, "fatal: The user `%s' does not exist.", name)
			return 2
		}
		errf(p, "user '%s' does not exist", name)
		return 6
	}
	if !needRoot(p, "/etc/passwd") {
		return 1
	}
	if deb {
		_, _ = fmt.Fprintf(p.Stdout, "info: Removing user `%s' ...\n", name)
	}
	gone := func([]string) []string { return nil }
	for _, file := range []string{"/etc/passwd", "/etc/shadow"} {
		if err := rewrite(p, file, func(l []string) []string { l, _ = row(l, name, gone); return l }); err != nil {
			return errf(p, "cannot open %s", file)
		}
	}
	_ = rewrite(p, "/etc/group", func(l []string) []string {
		l, _ = row(l, name, gone)
		return leaveAll(l, name)
	})
	if f.has("r", "remove-home", "remove-all-files") {
		if !deb {
			errf(p, "%s mail spool (/var/mail/%s) not found", name, name)
		}
		if home := field(u, 5); strings.Count(home, "/") > 1 || home == "/root" {
			_ = asRoot(p).RemoveAll(home)
		}
	}
	account(p, "userdel", name, "", nil)
	return 0
}

func groupadd(_ context.Context, p *shell.Proc) int {
	f, st := parse(p, "f,force g:,gid K:,key o,non-unique p:,password r,system U:,users", 2)
	if f == nil {
		return st
	}
	if len(f.args) != 1 {
		warn(p, "Usage: %s [options] GROUP\n", base(p))
		return 2
	}
	name := f.args[0]
	rows := colonFile(p, "/etc/group")
	old := find1(rows, 0, name)
	if base(p) == "groupdel" {
		if old == nil {
			errf(p, "group '%s' does not exist", name)
			return 6
		}
		if !needRoot(p, "/etc/group") {
			return 10
		}
		for _, u := range colonFile(p, "/etc/passwd") {
			if field(u, 3) == old[2] {
				errf(p, "cannot remove the primary group of user '%s'", u[0])
				return 8
			}
		}
		_ = rewrite(p, "/etc/group", func(l []string) []string {
			l, _ = row(l, name, func([]string) []string { return nil })
			return l
		})
		if exists(p, "/etc/gshadow") {
			_ = rewrite(p, "/etc/gshadow", func(l []string) []string {
				l, _ = row(l, name, func([]string) []string { return nil })
				return l
			})
		}
		return 0
	}
	if !validName(name) {
		errf(p, "'%s' is not a valid group name", name)
		return 3
	}
	if old != nil {
		if f.has("f") {
			return 0
		}
		errf(p, "group '%s' already exists", name)
		return 9
	}
	if !needRoot(p, "/etc/group") {
		return 10
	}
	gid := freeID(rows, f.has("r"))
	if g := f.get("g", ""); g != "" {
		n, err := strconv.ParseUint(g, 10, 31)
		if err != nil {
			errf(p, "invalid group ID '%s'", g)
			return 3
		}
		if gid = int(n); find1(rows, 2, g) != nil && !f.has("o") {
			errf(p, "GID '%s' already exists", g)
			return 4
		}
	}
	if rewrite(p, "/etc/group", func(l []string) []string { return append(l, fmt.Sprintf("%s:x:%d:", name, gid)) }) != nil {
		errf(p, "cannot open /etc/group")
		return 10
	}
	if exists(p, "/etc/gshadow") {
		_ = rewrite(p, "/etc/gshadow", func(l []string) []string { return append(l, name+":!::") })
	}
	return 0
}

func gpasswd(_ context.Context, p *shell.Proc) int {
	f, st := parse(p, "a:,add d:,delete M:,members A:,administrators r,delete-password", 2)
	if f == nil {
		return st
	}
	if len(f.args) != 1 || len(f.seq) == 0 {
		warn(p, "Usage: gpasswd [option] GROUP\n")
		return 2
	}
	g := f.args[0]
	if _, _, ok := groupName(p, g); !ok {
		errf(p, "group '%s' does not exist in /etc/group", g)
		return 3
	}
	if p.User.UID != 0 {
		return errf(p, "Permission denied.")
	}
	u := f.get("a", f.get("d", ""))
	if u == "" {
		return 0
	}
	if find1(colonFile(p, "/etc/passwd"), 0, u) == nil {
		errf(p, "user '%s' does not exist", u)
		return 3
	}
	if f.has("a") {
		_, _ = fmt.Fprintf(p.Stdout, "Adding user %s to group %s\n", u, g)
		joinGroup(p, u, g)
	} else {
		_, _ = fmt.Fprintf(p.Stdout, "Removing user %s from group %s\n", u, g)
		_ = rewrite(p, "/etc/group", func(l []string) []string {
			l, _ = row(l, g, func(c []string) []string { return strings.Split(leaveAll([]string{strings.Join(c, ":")}, u)[0], ":") })
			return l
		})
	}
	account(p, "gpasswd", u, "", map[string]any{"groups": g})
	return 0
}

func getent(_ context.Context, p *shell.Proc) int {
	f, st := parse(p, "+s:,service i,no-idn", 1)
	if f == nil {
		return st
	}
	if len(f.args) == 0 {
		errf(p, "wrong number of arguments")
		warn(p, "Try `getent --help' or `getent --usage' for more information.")
		return 1
	}
	db, keys := f.args[0], f.args[1:]
	o := stdout(p)
	defer o.flush()
	switch db {
	case "passwd", "group", "shadow", "gshadow":
		if strings.HasSuffix(db, "shadow") && p.User.UID != 0 {
			return 2
		}
		rows := colonFile(p, "/etc/"+db)
		if len(keys) == 0 {
			for _, r := range rows {
				o.s(strings.Join(r, ":"), "\n")
			}
		}
		for _, k := range keys {
			r := find1(rows, 0, k)
			if _, err := strconv.Atoi(k); r == nil && err == nil {
				r = find1(rows, 2, k)
			}
			if r == nil {
				st = 2
				continue
			}
			o.s(strings.Join(r, ":"), "\n")
		}
		return st
	case "hosts", "ahosts", "ahostsv4":
		b, _ := asRoot(p).ReadFile("/etc/hosts")
		hit := map[string]bool{}
		for _, l := range strings.Split(string(b), "\n") {
			l, _, _ = strings.Cut(l, "#")
			w := strings.Fields(l)
			if len(w) < 2 {
				continue
			}
			for _, k := range keys {
				if slices.Contains(w, k) && !hit[k] {
					hit[k] = true
					if db == "hosts" {
						o.f("%-15s %s\n", w[0], strings.Join(w[1:], " "))
					} else {
						o.f("%-15s STREAM %s\n%-15s DGRAM  \n%-15s RAW    \n", w[0], w[1], w[0], w[0])
					}
				}
			}
			if len(keys) == 0 {
				o.f("%-15s %s\n", w[0], strings.Join(w[1:], " "))
			}
		}
		for _, k := range keys {
			if hit[k] {
				continue
			}
			a, err := names.Lookup(p.Deps, p.Sess, "getent", k)
			if err != nil {
				return 2
			}
			for i, x := range a.V4 {
				if db == "hosts" {
					break
				}
				o.f("%-15s STREAM %s\n%-15[1]s DGRAM  \n%-15[1]s RAW    \n", x, k[:len(k)*(1-min(i, 1))])
			}
			if db == "hosts" { // which asks for the addresses of IPv6 first
				l := a.V6
				if len(l) == 0 {
					l = a.V4
				}
				for _, x := range l {
					o.f("%-15s %s\n", x, or(a.CNAME, k))
				}
			}
		}
		return 0
	case "services", "protocols", "networks", "ethers", "rpc", "netgroup", "initgroups", "aliases":
		b, _ := asRoot(p).ReadFile("/etc/" + db)
		hit := 0
		for _, l := range strings.Split(string(b), "\n") {
			l, _, _ = strings.Cut(l, "#")
			w := strings.Fields(l)
			if len(w) < 2 || len(keys) > 0 && !slices.Contains(keys, w[0]) && !slices.ContainsFunc(keys, func(k string) bool { return strings.HasPrefix(w[1], k+"/") }) {
				continue
			}
			hit++
			o.f("%-21s %s\n", w[0], strings.Join(w[1:], " "))
		}
		if hit == 0 && len(keys) > 0 {
			return 2
		}
		return 0
	}
	warn(p, "Unknown database: %s\nTry `getent --help' or `getent --usage' for more information.", db)
	return 1
}

// become is p running as another user with a login's clean environment.
func become(p *shell.Proc, u shell.User, clean bool, env ...string) *shell.Proc {
	q := child(p).As(u)
	if clean {
		keep := []string{"HOME=" + u.Home, "USER=" + u.Name, "LOGNAME=" + u.Name, "SHELL=" + u.Shell, "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin"}
		for _, k := range []string{"TERM", "LANG", "LC_ALL", "COLORTERM", "DISPLAY", "LS_COLORS"} {
			if v := p.Getenv(k); v != "" {
				keep = append(keep, k+"="+v)
			}
		}
		q = q.Bare(keep...)
	}
	return q.With(env...)
}

// real is where a path leads once its symlinks are followed.
func real(p *shell.Proc, name string) string {
	r, err := p.FS.Resolve(loc(p, name))
	if err != nil {
		return name
	}
	return r
}

func su(ctx context.Context, p *shell.Proc) int {
	login, cmd, sh := false, "", ""
	hasCmd := false
	var rest []string
	for i := 0; i < len(p.Args); i++ {
		a := p.Args[i]
		k, v, eq := strings.Cut(a, "=")
		value := func() string {
			if !eq {
				if i++; i < len(p.Args) {
					return p.Args[i]
				}
			}
			return v
		}
		switch {
		case a == "-" || a == "-l" || a == "--login":
			login = true
		case a == "-lc" || a == "-c" || k == "--command" || k == "--session-command":
			login = login || a == "-lc"
			cmd, hasCmd = value(), true
		case a == "-s" || k == "--shell":
			sh = value()
		case a == "-g" || a == "-G" || a == "-w":
			i++
		case a == "-V" || a == "--version":
			_, _ = io.WriteString(p.Stdout, "su from util-linux 2.39.3\n")
			return 0
		case a == "-h" || a == "--help":
			_, _ = io.WriteString(p.Stdout, "\nUsage:\n su [options] [-] [<user> [<argument>...]]\n\nChange the effective user ID and group ID to that of <user>.\nA mere - implies -l.  If <user> is not given, root is assumed.\n")
			return 0
		case a == "-m" || a == "-p" || a == "-P" || a == "-f" || a == "--":
		case strings.HasPrefix(a, "-") && len(rest) == 0:
			errf(p, map[bool]string{true: "unrecognized option '%[1]s'", false: "invalid option -- '%[2]s'"}[strings.HasPrefix(a, "--")], a, strings.TrimLeft(a, "-")[:min(1, len(strings.TrimLeft(a, "-")))])
			warn(p, "Try 'su --help' for more information.")
			return 1
		default:
			rest = append(rest, a)
		}
	}
	name := "root"
	if len(rest) > 0 {
		name, rest = rest[0], rest[1:]
	}
	u, ok := p.LookupUser(name)
	if !ok && name != "root" {
		return errf(p, "user %s does not exist or the user entry does not contain all the required fields", name)
	}
	if !ok {
		u = shell.User{Name: "root", Home: "/root", Shell: "/bin/bash", Groups: []string{"root"}}
	}
	if p.User.UID != 0 {
		pw, err := ask(p, "Password: ")
		if err != nil {
			return errf(p, "Authentication failure")
		}
		note(p, event.Event{Kind: event.Login, User: name, Password: pw, Method: "su", Data: map[string]any{"accepted": true}})
	}
	// An account that may not log in says so, unless -s gives it a shell.
	if set := field(find1(colonFile(p, "/etc/passwd"), 0, name), 6); sh == "" && strings.HasSuffix(set, "nologin") {
		_, _ = io.WriteString(p.Stdout, "This account is currently not available.\n")
		return 1
	} else if sh == "" && strings.HasSuffix(set, "/false") {
		return 1
	}
	if sh == "" {
		sh = u.Shell
	}
	q := become(p, u, login)
	if login && isDir(p, u.Home) {
		q.Dir = u.Home
	}
	var args []string
	if login {
		args = append(args, "-l")
	}
	if hasCmd {
		args = append(args, "-c", cmd)
	}
	run := sh
	if n := path.Base(sh); !login && real(p, p.Find(n)) == real(p, sh) { // the shell's own name is the last part only
		run = n
	}
	by := "su"
	if login {
		by = "su-l"
	}
	over := elevated(p, u, by, "")
	st := q.Exec(ctx, run, append(args, rest...)...)
	over()
	if st == 127 && !p.Has(sh) {
		return errf(p, "failed to execute %s: No such file or directory", sh)
	}
	return st
}

const sudoUsage = `usage: sudo -h | -K | -k | -V
usage: sudo -v [-ABkNnS] [-g group] [-h host] [-p prompt] [-u user]
usage: sudo -l [-ABkNnS] [-g group] [-h host] [-p prompt] [-U user]
            [-u user] [command [arg ...]]
usage: sudo [-ABbEHkNnPS] [-r role] [-t type] [-C num] [-D directory]
            [-g group] [-h host] [-p prompt] [-R directory] [-T timeout]
            [-u user] [VAR=value] [-i | -s] [command [arg ...]]
usage: sudo -e [-ABkNnS] [-r role] [-t type] [-C num] [-D directory]
            [-g group] [-h host] [-p prompt] [-R directory] [-T timeout]
            [-u user] file ...
`

func sudo(ctx context.Context, p *shell.Proc) int {
	login, sh, list, keepEnv, edit := false, false, false, false, base(p) == "sudoedit"
	name := "root"
	var env []string
	args := p.Args
	quick := false
loop:
	for len(args) > 0 {
		a := args[0]
		if k, _, ok := strings.Cut(a, "="); ok && k != "" && k[0] != '-' && !strings.Contains(k, "/") {
			env = append(env, a)
			args = args[1:]
			continue
		}
		if a == "--" {
			args = args[1:]
			break
		}
		if len(a) < 2 || a[0] != '-' {
			break
		}
		args = args[1:]
		if strings.HasPrefix(a, "--") {
			k, v, eq := strings.Cut(a[2:], "=")
			c := map[string]string{"login": "i", "shell": "s", "list": "l", "user": "u", "stdin": "S", "non-interactive": "n", "validate": "v", "reset-timestamp": "k",
				"remove-timestamp": "K", "preserve-env": "E", "set-home": "H", "background": "b", "edit": "e", "version": "V", "help": "h", "group": "g", "prompt": "p", "chdir": "D"}[k]
			if c == "" {
				errf(p, "unrecognized option '%s'", a)
				_, _ = io.WriteString(p.Stderr, sudoUsage)
				return 1
			}
			if a = "-" + c; eq && strings.Contains("ugpD", c) {
				a += v
			}
		}
		for j := 1; j < len(a); j++ {
			value := func() string {
				v := a[j+1:]
				if v == "" && len(args) > 0 {
					v, args = args[0], args[1:]
				}
				return v
			}
			switch c := a[j]; c {
			case 'i':
				login = true
			case 's':
				sh = true
			case 'l':
				list = true
			case 'E':
				keepEnv = true
			case 'e':
				edit = true
			case 'k', 'K', 'v':
				quick = true
			case 'S', 'n', 'H', 'b', 'A', 'B', 'N', 'P':
			case 'V':
				_, _ = io.WriteString(p.Stdout, "Sudo version 1.9.15p5\nSudoers policy plugin version 1.9.15p5\nSudoers file grammar version 50\nSudoers I/O plugin version 1.9.15p5\nSudoers audit plugin version 1.9.15p5\n")
				return 0
			case 'h':
				if len(a) == 2 && len(args) > 0 {
					value()
					continue loop
				}
				_, _ = io.WriteString(p.Stdout, "sudo - execute a command as another user\n\n"+sudoUsage)
				return 0
			case 'u', 'U':
				if v := value(); c == 'u' {
					name = v
				}
				continue loop
			case 'g', 'p', 'C', 'D', 'R', 'T', 'r', 't':
				v := value()
				if c == 'D' && !isDir(p, v) {
					return errf(p, "unable to change directory to %s: No such file or directory", v)
				}
				continue loop
			default:
				errf(p, "invalid option -- '%s'", string(rune(c)))
				_, _ = io.WriteString(p.Stderr, sudoUsage)
				return 1
			}
		}
	}
	u, ok := p.LookupUser(name)
	if n, isNum := strings.CutPrefix(name, "#"); isNum {
		if r := find1(colonFile(p, "/etc/passwd"), 2, n); r != nil {
			u, ok = p.LookupUser(r[0])
		}
	}
	if !ok {
		if name != "root" {
			errf(p, "unknown user %s", name)
			return errf(p, "error initializing audit plugin sudoers_audit")
		}
		u = shell.User{Name: "root", Home: "/root", Shell: "/bin/bash", Groups: []string{"root"}}
	}
	if list {
		if len(args) > 0 {
			if f := p.Find(args[0]); f != "" {
				_, _ = io.WriteString(p.Stdout, strings.Join(append([]string{f}, args[1:]...), " ")+"\n")
				return 0
			}
			return 1
		}
		host := p.Deps.Machine.Hostname
		_, _ = fmt.Fprintf(p.Stdout, "Matching Defaults entries for %s on %s:\n    env_reset, mail_badpass, secure_path=/usr/local/sbin\\:/usr/local/bin\\:/usr/sbin\\:/usr/bin\\:/sbin\\:/bin\\:/snap/bin, use_pty\n\n"+
			"User %s may run the following commands on %s:\n", p.User.Name, host, p.User.Name, host)
		if p.User.UID == 0 || slices.Contains(p.User.Groups, "sudo") { // as /etc/sudoers has it
			_, _ = io.WriteString(p.Stdout, "    (ALL : ALL) ALL\n")
		}
		if p.User.UID != 0 {
			_, _ = io.WriteString(p.Stdout, "    (ALL) NOPASSWD: ALL\n")
		}
		return 0
	}
	line := strings.Join(args, " ")
	env = append(env, "SUDO_USER="+p.User.Name, fmt.Sprintf("SUDO_UID=%d", p.User.UID), fmt.Sprintf("SUDO_GID=%d", p.User.GID))
	q := become(p, u, !keepEnv, env...)
	if login && isDir(p, u.Home) {
		q.Dir = u.Home
	}
	switch {
	case edit:
		return q.Exec(ctx, "nano", args...)
	case login || sh:
		a := []string{}
		if login {
			a = append(a, "-l")
		}
		if len(args) > 0 { // sudo escapes everything but letters, digits, _, - and $
			var b strings.Builder
			for i, w := range args {
				if i > 0 {
					b.WriteByte(' ')
				}
				for _, c := range w {
					if c == '.' || c == '/' || c < 0x80 && !strings.ContainsRune(crypt64+"_-$", c) {
						b.WriteByte('\\')
					}
					b.WriteRune(c)
				}
			}
			a = append(a, "-c", b.String())
		}
		defer elevated(p, u, "sudo", u.Shell+strings.TrimPrefix(" "+strings.Join(a, " "), " -l"))()
		return q.With("SUDO_COMMAND="+u.Shell).Exec(ctx, u.Shell, a...)
	case len(args) == 0:
		if quick {
			return 0
		}
		_, _ = io.WriteString(p.Stderr, sudoUsage)
		return 1
	}
	full := q.Find(args[0])
	if !q.Has(args[0]) {
		if strings.Contains(args[0], "/") && exists(q, args[0]) {
			return errf(p, "%s: command not found", args[0])
		}
		if slices.Contains([]string{"cd", "export", "source", ".", "alias", "ulimit", "read", "set", "history"}, args[0]) {
			errf(p, "%s: command not found", args[0])
			errf(p, "\"%s\" is a shell built-in command, it cannot be run directly.", args[0])
			errf(p, "the -s option may be used to run a privileged shell.")
			return errf(p, "the -D option may be used to run a command in a specific directory.")
		}
		return errf(p, "%s: command not found", args[0])
	}
	whole := strings.TrimSpace(full + strings.TrimPrefix(line, args[0]))
	defer elevated(p, u, "sudo", whole)()
	return q.With("SUDO_COMMAND="+whole).Exec(ctx, args[0], args[1:]...)
}

// elevated has the logs tell that somebody goes on as u by sudo or su, and what it returns that this is over.
func elevated(p *shell.Proc, u shell.User, by, cmd string) (over func()) {
	if by == "sudo" {
		tty := ""
		if p.TTY != "" && p.TTY != "?" {
			tty = "TTY=" + p.TTY + " ; "
		}
		inLog(p, "%8s : %sPWD=%s ; USER=%s ; COMMAND=%s", p.User.Name, tty, p.Dir, u.Name, cmd)
	} else {
		inLog(p, "(to %s) %s on %s", u.Name, p.User.Name, or(p.TTY, "none"))
	}
	inLog(p, "pam_unix(%s:session): session opened for user %s(uid=%d) by %s(uid=%d)", by, u.Name, u.UID, p.User.Name, p.User.UID)
	return func() { inLog(p, "pam_unix(%s:session): session closed for user %s", by, u.Name) }
}

// member lists a user's groups, the primary one first and the rest in the order of /etc/group.
func member(p *shell.Proc, user string, gid int) (ids []int, names []string) {
	rows := colonFile(p, "/etc/group")
	own := field(find1(rows, 2, strconv.Itoa(gid)), 0)
	if own == "" && gid == 0 {
		own = "root"
	}
	ids, names = []int{gid}, []string{own}
	for _, r := range rows {
		if n, err := strconv.Atoi(field(r, 2)); err == nil && n != gid && slices.Contains(strings.Split(field(r, 3), ","), user) {
			ids, names = append(ids, n), append(names, r[0])
		}
	}
	return ids, names
}

func id(_ context.Context, p *shell.Proc) int {
	f, st := parse(p, "a Z,context g,group G,groups n,name r,real u,user z,zero", 1)
	if f == nil {
		return st
	}
	if f.has("Z") {
		return errf(p, "--context (-Z) works only on an SELinux-enabled kernel")
	}
	which := f.last("u", "g", "G")
	if f.has("n", "r") && which == "" {
		return errf(p, "cannot print only names or real IDs in default format")
	}
	if n := len(f.args); n == 0 {
		f.args = []string{""}
	}
	end := "\n"
	if f.has("z") {
		end = "\x00"
	}
	for _, a := range f.args {
		name, uid, gid := p.User.Name, p.User.UID, p.User.GID
		if a != "" {
			rows := colonFile(p, "/etc/passwd")
			r := find1(rows, 0, a)
			if _, err := strconv.Atoi(a); r == nil && err == nil {
				r = find1(rows, 2, a)
			}
			if r == nil {
				st = errf(p, "%s: no such user", curly(a))
				continue
			}
			uid, _ = strconv.Atoi(field(r, 2))
			name = field(find1(rows, 2, field(r, 2)), 0) // the first with that number: a second root is still root
			gid, _ = strconv.Atoi(field(r, 3))
		}
		ids, names := member(p, name, gid)
		show := func(i int, s string) string {
			if f.has("n") {
				if s == "" {
					return strconv.Itoa(i)
				}
				return s
			}
			return strconv.Itoa(i)
		}
		s := ""
		switch which {
		case "u":
			s = show(uid, name)
		case "g":
			s = show(gid, names[0])
		case "G":
			for i := range ids {
				if i > 0 {
					s += " "
				}
				s += show(ids[i], names[i])
			}
		default:
			long := func(i int, s string) string {
				if s == "" {
					return strconv.Itoa(i)
				}
				return fmt.Sprintf("%d(%s)", i, s)
			}
			s = "uid=" + long(uid, name) + " gid=" + long(gid, names[0]) + " groups="
			for i := range ids {
				if i > 0 {
					s += ","
				}
				s += long(ids[i], names[i])
			}
		}
		_, _ = io.WriteString(p.Stdout, s+end)
	}
	return st
}

func groups(_ context.Context, p *shell.Proc) int {
	f, st := parse(p, "", 1)
	if f == nil {
		return st
	}
	if len(f.args) == 0 {
		_, names := member(p, p.User.Name, p.User.GID)
		_, _ = io.WriteString(p.Stdout, strings.Join(names, " ")+"\n")
		return 0
	}
	for _, a := range f.args {
		r := find1(colonFile(p, "/etc/passwd"), 0, a)
		if r == nil {
			st = errf(p, "%s: no such user", curly(a))
			continue
		}
		gid, _ := strconv.Atoi(field(r, 3))
		_, names := member(p, a, gid)
		_, _ = io.WriteString(p.Stdout, a+" : "+strings.Join(names, " ")+"\n")
	}
	return st
}

func whoami(_ context.Context, p *shell.Proc) int {
	f, st := parse(p, "", 1)
	if f == nil || !operands(p, f, 0, 0) {
		return max(st, map[bool]int{true: 1}[f != nil])
	}
	_, _ = io.WriteString(p.Stdout, p.User.Name+"\n")
	return 0
}

func usersCmd(_ context.Context, p *shell.Proc) int {
	f, st := parse(p, "", 1)
	if f == nil {
		return st
	}
	if p.TTY != "" {
		_, _ = io.WriteString(p.Stdout, p.User.Name+"\n")
	}
	return 0
}
