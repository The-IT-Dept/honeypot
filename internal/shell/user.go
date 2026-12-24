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

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// HomeKey names the overlay in Deps.Homes that belongs to a source: its IPv4 address, or its IPv6 /64. Every service
// that shows files to a source must use it, so that a file sent by SFTP is there in the shell.
func HomeKey(a netip.Addr) string {
	a = a.Unmap()
	if a.Is6() {
		return svc.Source(a).String()
	}
	return a.String()
}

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
	procs *Procs
	used  time.Time
	mu    sync.Mutex
	last  string // "Wed Dec 23 04:41:07 2026 from 198.51.100.7", for the next login
}

type visitorKey struct {
	homes  *vfs.Homes
	source string
}

const maxVisitors = 512

var visitors = struct {
	sync.Mutex
	m map[visitorKey]*visitor
}{m: map[visitorKey]*visitor{}}

// visit finds the source's visitor, or makes one with the machine's own processes. The least recent is forgotten when
// there are too many.
func visit(d svc.Deps, source string, s *Sys) *visitor {
	k := visitorKey{d.Homes, source}
	visitors.Lock()
	defer visitors.Unlock()
	v := visitors.m[k]
	if v == nil {
		if len(visitors.m) >= maxVisitors {
			var old visitorKey
			for k, e := range visitors.m {
				if o := visitors.m[old]; o == nil || e.used.Before(o.used) {
					old = k
				}
			}
			delete(visitors.m, old)
		}
		v = &visitor{procs: NewProcs(BaseProcesses(s))}
		visitors.m[k] = v
	}
	v.used = time.Now()
	return v
}

// login returns the "Last login" text for this login, and leaves its own for the next.
func (v *visitor) login(s *Sys, from string) string {
	v.mu.Lock()
	defer v.mu.Unlock()
	last, now := v.last, s.Now()
	v.last = now.Format(time.ANSIC) + " from " + from
	if last == "" {
		seed := s.Deps.Machine.Seed
		ago := time.Duration(3*3600+seed.Int("lastlogin/"+s.User.Name, 40*3600)) * time.Second
		o := s.Deps.Machine.PrivateIP.As4()
		o[3] = byte(20 + seed.Int("lastlogin/from", 200))
		last = now.Add(-ago).Format(time.ANSIC) + " from " + netip.AddrFrom4(o).String()
	}
	return last
}

// spawn adds a process whose PID also moves with the clock, so that it differs between logins and keeps rising. stop
// is called if the attacker kills it.
func (p *Procs) spawn(s *Sys, x Process, stop func()) int {
	m := s.Deps.Machine
	perHour := 5000 + m.Seed.Int("forks", 9000)
	clock := 3000 + int(m.Uptime(s.Now()).Hours()*float64(perHour))
	p.mu.Lock()
	defer p.mu.Unlock()
	if clock > p.next {
		p.next = clock
	}
	p.next += 1 + p.next%3
	x.PID = p.next % 4194304
	if x.PID < 300 {
		x.PID += 300
	}
	if len(p.list) < 4096+maxStages {
		p.list = append(p.list, x)
	}
	if stop != nil {
		if p.stop == nil {
			p.stop = map[int]func(){}
		}
		p.stop[x.PID] = stop
	}
	return x.PID
}

// done removes a process that ended by itself.
func (p *Procs) done(pid int) {
	p.mu.Lock()
	delete(p.stop, pid)
	p.mu.Unlock()
	p.Kill(pid)
}

// rename changes a process's command line, as exec does.
func (p *Procs) rename(pid int, args string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for i := range p.list {
		if p.list[i].PID == pid {
			p.list[i].Args = args
			return
		}
	}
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
