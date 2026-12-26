package shell

import (
	"fmt"
	"net/netip"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"weak"

	"github.com/the-it-dept/honeypot/internal/event"
	parties "github.com/the-it-dept/honeypot/internal/source"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// HomeKey names the overlay in Deps.Homes that belongs to a source: its IPv4 address, or its IPv6 /64, or those of the
// source it was joined to. Every service that shows files to a source must use it, so that a file sent by SFTP is there
// in the shell.
func HomeKey(a netip.Addr) string { return parties.Key(a) }

// Account returns the user called name on the machine that source sees. A name /etc/passwd does not have is given an
// entry there, a home from /etc/skel, and membership of sudo and docker; its user ID depends only on the name.
func Account(d svc.Deps, source netip.Addr, name string) User {
	return account(d, d.Homes.For(HomeKey(source)).As(0, 0), name)
}

func account(d svc.Deps, root *vfs.FS, name string) User {
	name = userName(name)
	if u, ok := lookupUser(root, name); ok {
		return u
	}
	if name == "root" {
		return User{Name: "root", Home: "/root", Shell: "/bin/bash", Groups: []string{"root"}}
	}
	taken := map[int]bool{}
	for _, f := range table(root, "/etc/passwd", 7) {
		n, _ := strconv.Atoi(f[2])
		taken[n] = true
	}
	uid := 1001 + d.Machine.Seed.Int("uid/"+name, 400)
	for taken[uid] {
		uid++
	}
	u := User{Name: name, UID: uid, GID: uid, Home: "/home/" + name, Shell: "/bin/bash", Groups: []string{name, "sudo", "docker"}}
	made := d.Machine.Installed.Add(time.Duration(1+d.Machine.Seed.Int("made/"+name, 20*24*3600)) * time.Second)
	at := *root
	at.Now = func() time.Time { return made }
	_ = at.AppendFile("/etc/passwd", fmt.Appendf(nil, "%s:x:%d:%d:%s:%s:/bin/bash\n", name, uid, uid, ",,,", u.Home), 0o644)
	if _, err := at.Stat("/etc/group"); err == nil {
		joinGroups(&at, name, uid)
	}
	if _, err := at.Stat(u.Home); err != nil && at.MkdirAll(u.Home, 0o750) == nil {
		skel, _ := at.ReadDir("/etc/skel")
		for _, f := range skel {
			if b, err := at.ReadFile(f.Path); err == nil {
				_ = at.WriteFile(u.Home+"/"+f.Name, b, 0o644)
			}
		}
		own := []string{u.Home}
		if l, err := at.ReadDir(u.Home); err == nil {
			for _, f := range l {
				own = append(own, f.Path)
			}
		}
		for _, p := range own {
			if p == u.Home {
				_ = at.Chmod(p, 0o750) // MkdirAll is given it too, but an attacker may have made /home first
			}
			_ = at.Chown(p, uid, uid)
			_ = at.Chtimes(p, made)
		}
	}
	return u
}

// joinGroups adds name's own group and puts it in sudo and docker.
func joinGroups(root *vfs.FS, name string, gid int) {
	b, _ := root.ReadFile("/etc/group")
	lines := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	for i, l := range lines {
		if strings.HasPrefix(l, "sudo:") || strings.HasPrefix(l, "docker:") {
			if !strings.HasSuffix(l, ":") {
				l += ","
			}
			lines[i] = l + name
		}
	}
	lines = append(lines, fmt.Sprintf("%s:x:%d:", name, gid))
	_ = root.WriteFile("/etc/group", []byte(strings.Join(lines, "\n")+"\n"), 0o644)
}

// userName makes an offered name one that useradd would take, since it ends up in a path and in /etc/passwd.
func userName(s string) string {
	s = strings.Map(func(c rune) rune {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '_', c == '-', c == '.':
			return c
		}
		return '_'
	}, s)
	s = strings.TrimLeft(s, "-.")
	if len(s) > 32 {
		s = s[:32]
	}
	if s == "" {
		return "root"
	}
	return s
}

// table reads a colon-separated file, skipping rows without at least n fields.
func table(fs *vfs.FS, p string, n int) [][]string {
	b, _ := fs.ReadFile(p)
	var out [][]string
	for l := range strings.SplitSeq(string(b[:min(len(b), 1<<20)]), "\n") {
		if f := strings.Split(l, ":"); len(f) >= n {
			out = append(out, f)
		}
	}
	return out
}

// Files are those of o as u sees them, with what his other groups let him.
func Files(o *vfs.Overlay, u User) *vfs.FS {
	f := o.As(u.UID, u.GID)
	if u.UID == 0 {
		return f
	}
	for _, g := range table(o.As(0, 0), "/etc/group", 3) {
		if n, err := strconv.Atoi(g[2]); err == nil && slices.Contains(u.Groups, g[0]) {
			f.Groups = append(f.Groups, n)
		}
	}
	return f
}

func lookupUser(root *vfs.FS, name string) (User, bool) {
	for _, f := range table(root, "/etc/passwd", 7) {
		if f[0] != name {
			continue
		}
		u := User{Name: name, Home: f[5], Shell: f[6]}
		u.UID, _ = strconv.Atoi(f[2])
		u.GID, _ = strconv.Atoi(f[3])
		if strings.HasSuffix(u.Shell, "nologin") || strings.HasSuffix(u.Shell, "false") || !path.IsAbs(u.Shell) {
			u.Shell = "/bin/bash" // everybody may log in here
		}
		for _, g := range table(root, "/etc/group", 3) {
			switch {
			case g[2] == f[3]:
				u.Groups = slices.Insert(u.Groups, 0, g[0])
			case len(g) > 3 && slices.Contains(strings.Split(g[3], ","), name):
				u.Groups = append(u.Groups, g[0])
			}
		}
		if len(u.Groups) == 0 {
			u.Groups = []string{name}
		}
		return u, true
	}
	return User{}, false
}

// visitor is what one source left behind that is not a file: the processes it started or killed, and when it was here.
type visitor struct {
	used  time.Time  // under the lock of visitors
	turn  sync.Mutex // for the next two
	procs *Procs     // nil before the first login, and while nobody needs it: see Rest
	left  *Procs     // what is left of it then: the numbers
	was   weak.Pointer[Procs]
	mu    sync.Mutex
	last  map[string]string // by user: "Wed Dec 23 04:41:07 2026 from 198.51.100.7", for the next login
}

type visitorKey struct {
	homes  weak.Pointer[vfs.Homes] // or the files of a container that is gone would stay in memory
	source string
}

const maxVisitors = 512

var visitors = struct {
	sync.Mutex
	m     map[visitorKey]*visitor
	swept time.Time
}{m: map[visitorKey]*visitor{}}

// visit finds the source's visitor, or makes one. The least recent is forgotten when there are too many.
func visit(d svc.Deps, source string) (v *visitor, made bool) {
	k := visitorKey{weak.Make(d.Homes), source}
	visitors.Lock()
	v = visitors.m[k]
	if made = v == nil; made {
		if len(visitors.m) >= maxVisitors {
			var old visitorKey
			for k, e := range visitors.m {
				if o := visitors.m[old]; o == nil || e.used.Before(o.used) {
					old = k
				}
			}
			delete(visitors.m, old)
		}
		v = &visitor{}
		visitors.m[k] = v
	}
	v.used = time.Now()
	due := v.used.Sub(visitors.swept) > restAfter/4
	if due {
		visitors.swept = v.used
	}
	visitors.Unlock()
	if due {
		Rest(restAfter)
	}
	return v, made // table is not under the lock: when hundreds come at once, somebody who is known already need not wait for them
}

// table is the source's process table, which is made for the login s if need be: the machine's own, or that of a persona,
// which has base.
func (v *visitor) table(s *Sys, base []Process) *Procs {
	v.turn.Lock()
	defer v.turn.Unlock()
	if v.procs != nil {
		return v.procs
	}
	if ps := v.was.Value(); ps != nil { // a connection without a process has it still, as of SFTP
		v.procs, v.left = ps, nil
		return ps
	}
	var ps *Procs
	switch {
	case s.bare:
		ps = NewNamespace(BaseProcesses(s))
	case base == nil:
		ps = NewProcs(BaseProcesses(s))
	default:
		ps = NewProcs(slices.Clone(base))
		ps.small = true
	}
	if v.left != nil {
		ps.next, ps.clock, v.left = v.left.next, v.left.clock, nil
	}
	v.procs = ps
	return ps
}

// known is what there is of the table without a login: nil before the first.
func (v *visitor) known() *Procs {
	v.turn.Lock()
	defer v.turn.Unlock()
	if v.procs == nil {
		return v.left
	}
	return v.procs
}

// restAfter is how long nobody has to have come for Rest to be called.
const restAfter = time.Minute

// Rest lets go of the process tables of those who have not come for so long and have nothing running, nor ended anything
// that was. There is one for each scanner that has got a web page to run a command, with a thousand processes of the
// machine's in it, and the next login has the same again.
func Rest(idle time.Duration) {
	visitors.Lock()
	var l []*visitor
	for _, v := range visitors.m {
		if time.Since(v.used) >= idle {
			l = append(l, v)
		}
	}
	visitors.Unlock()
	for _, v := range l {
		if !v.turn.TryLock() { // somebody is at it
			continue
		}
		if v.procs != nil {
			if left := v.procs.rest(); left != nil {
				v.was, v.procs, v.left = weak.Make(v.procs), nil, left
			}
		}
		v.turn.Unlock()
	}
}

// login returns the "Last login" text for this login, and leaves its own for the next.
func (v *visitor) login(s *Sys, from string) string {
	v.mu.Lock()
	defer v.mu.Unlock()
	last, now := v.last[s.User.Name], s.Now()
	if v.last == nil {
		v.last = map[string]string{}
	}
	v.last[s.User.Name] = now.Format(time.ANSIC) + " from " + from
	if last == "" {
		seed := s.Deps.Machine.Seed
		ago := time.Duration(3*3600+seed.Int("lastlogin/"+s.User.Name, 40*3600)) * time.Second
		o := s.Deps.Machine.PrivateIP.As4()
		o[3] = byte(20 + seed.Int("lastlogin/from", 200))
		last = now.Add(-ago).Format(time.ANSIC) + " from " + netip.AddrFrom4(o).String()
	}
	return last
}

// marks are words in a command that say what kind of attacker this is.
var marks = []struct{ text, tag string }{
	{"xmrig", "miner"}, {"stratum+", "miner"}, {"minerd", "miner"}, {"c3pool", "miner"}, {"moneroocean", "miner"},
	{"nicehash", "miner"}, {"kdevtmpfsi", "miner"}, {"mdrfckr", "worm"}, {"redtail", "miner"}, {"/bin/busybox ", "botnet"},
	{".configrc", "worm"}, {"authorized_keys", "persistence"}, {"crontab", "persistence"}, {"/dev/tcp/", "reverse-shell"},
}

func (r *runner) mark(text string) {
	for _, m := range marks {
		if strings.Contains(text, m.text) {
			r.sys.Sess.Tag(m.tag)
		}
	}
}

func (r *runner) log(e event.Event) {
	if e.User == "" {
		e.User = r.sys.User.Name
	}
	r.sys.Sess.Log(e)
}
