package winshell

import (
	"crypto/sha256"
	"errors"
	"io/fs"
	"net/netip"
	"path"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// The disk is a vfs tree of its own. C:\Users is "/C:/Users" there, which is also how Windows OpenSSH's SFTP names it.
// A node's group holds its DOS attributes, and user 1 owns the files Windows keeps open.
const (
	attrReadOnly = 1
	attrHidden   = 2
	attrSystem   = 4
	inUse        = 1
)

// host is the machine as one source sees it: its disk, and what it did to accounts, services and so on.
type host struct {
	disk *vfs.Overlay
	base *vfs.FS // the disk as nobody has touched it
	used time.Time

	mu       sync.Mutex
	accounts []*account
	services []*service
	tasks    []*schedTask
	procs    []*process
	groups   map[string][]string            // a local group's members
	reg      registry                       // as the machine came with it; nobody writes to it
	registry map[string]map[string]regValue // what this source set there, by lower-case names
	regCase  map[string]string              // the keys it made, as it wrote them
	regGone  map[string]bool                // those it deleted
	nextPID  int
	shadows  bool // the shadow copies are still there
	firewall bool
	options  map[string]string // what netsh, bcdedit and Set-MpPreference changed
	seen     map[[32]byte]struct{}
	sums     map[string]string // of files too big to be held, by path
}

const (
	maxHosts     = 128
	maxAllDisks  = 128 << 20 // what the disks of all sources together may hold before the oldest is dropped
	maxListed    = 256       // accounts, services, tasks and so on that one source may add
	maxRemember  = 4096
	maxDiskBytes = 8 << 20
	maxDiskFiles = 2048
)

type machineHosts struct {
	base *vfs.Tree
	reg  registry
	used time.Time
	m    map[string]*host
}

var hosts = struct {
	sync.Mutex
	m map[*identity.Machine]*machineHosts
}{m: map[*identity.Machine]*machineHosts{}}

// hostFor finds the source's view of the machine, or makes it.
func hostFor(m *identity.Machine, src netip.Addr) *host {
	key := shell.HomeKey(src)
	now := time.Now()
	hosts.Lock()
	defer hosts.Unlock()
	all := hosts.m[m]
	if all == nil {
		if len(hosts.m) >= 8 { // only tests have more than one
			for k, v := range hosts.m {
				if now.Sub(v.used) > time.Minute || len(hosts.m) >= 64 {
					delete(hosts.m, k)
				}
			}
		}
		all = &machineHosts{base: buildDisk(m), reg: buildRegistry(m), m: map[string]*host{}}
		hosts.m[m] = all
	}
	all.used = now
	if h := all.m[key]; h != nil {
		h.used = now
		return h
	}
	for {
		var bytes int64
		oldest := ""
		for k, h := range all.m {
			bytes += h.disk.Bytes()
			if oldest == "" || h.used.Before(all.m[oldest].used) {
				oldest = k
			}
		}
		if oldest == "" || len(all.m) < maxHosts && bytes < maxAllDisks {
			break
		}
		delete(all.m, oldest)
	}
	h := &host{disk: vfs.NewOverlay(all.base, vfs.Limits{Bytes: maxDiskBytes, Nodes: maxDiskFiles}), base: vfs.NewOverlay(all.base, vfs.Limits{}).As(0, 0), used: now, shadows: true, firewall: true,
		groups: map[string][]string{}, reg: all.reg, registry: map[string]map[string]regValue{}, regCase: map[string]string{}, regGone: map[string]bool{}, options: map[string]string{}, seen: map[[32]byte]struct{}{}}
	h.accounts, h.services, h.tasks, h.procs = baseAccounts(m), baseServices(m), baseTasks(m), baseProcesses(m)
	h.nextPID = 11000 + 4*m.Seed.Int("win/pid/next", 700)
	all.m[key] = h
	return h
}

// Disk is the Windows machine's disk as the source sees it. Drives are "/C:" and "/D:". Every service that shows files
// of the Windows persona must use it, so that what is dropped through one is there in the others.
func Disk(d svc.Deps, src netip.Addr) *vfs.Overlay { return hostFor(d.Machine, src).disk }

// Home is the profile directory of the login that o describes, on the disk. It is made if the user is new.
func Home(o shell.Options) string {
	h := strings.ReplaceAll(New(o, false).user.home, `\`, "/")
	return "/" + h
}

// View is Disk with Windows' rules for names: paths in Windows form, and case that does not matter.
type View struct{ fs *vfs.FS }

// NewView opens the source's disk.
func NewView(d svc.Deps, src netip.Addr) *View { return &View{fs: Disk(d, src).As(0, 0)} }

var (
	errNoFile  = syscall.ENOENT
	errNoPath  = errors.New("path not found")
	errInUse   = errors.New("in use")
	errName    = errors.New("bad name")
	errNetwork = errors.New("no such network path")
)

// Known errors, for services that must turn them into their protocol's codes.
var (
	ErrNoPath = errNoPath
	ErrInUse  = errInUse
	ErrName   = errName
)

// shorts are the 8.3 names people do use.
var shorts = map[string]string{"progra~1": "Program Files", "progra~2": "Program Files (x86)", "progra~3": "ProgramData", "admini~1": "Administrator", "docume~1": "Documents and Settings"}

// Find turns a Windows path, which must be absolute, into the disk's own, with the case the names have there. A missing
// last name is errNoFile, a missing directory before it ErrNoPath; the path returned is then where it would be.
func (v *View) Find(p string) (string, vfs.Info, error) {
	if len(p) > 4096 {
		return "", vfs.Info{}, errName
	}
	p = strings.ReplaceAll(p, "/", `\`)
	for _, pre := range []string{`\\?\`, `\\.\`} {
		p = strings.TrimPrefix(p, pre)
	}
	if len(p) < 2 || p[1] != ':' {
		return "", vfs.Info{}, errName
	}
	cur := "/" + strings.ToUpper(p[:1]) + ":"
	i, err := v.fs.Stat(cur)
	if err != nil {
		return cur, vfs.Info{}, errNoPath
	}
	names := strings.FieldsFunc(p[2:], func(r rune) bool { return r == '\\' })
	for n, name := range names {
		if name == "." {
			continue
		}
		if name == ".." {
			if len(cur) > 3 {
				cur = path.Dir(cur)
				i, _ = v.fs.Stat(cur)
			}
			continue
		}
		name = strings.TrimRight(name, ". ")
		if long := shorts[strings.ToLower(name)]; long != "" {
			name = long
		}
		if name == "" || len(name) > 255 || strings.ContainsAny(name, "<>:\"|?*") || strings.ContainsFunc(name, func(r rune) bool { return r < ' ' }) {
			return cur, vfs.Info{}, errName
		}
		if !i.Mode.IsDir() {
			return cur, vfs.Info{}, errNoPath
		}
		next, ok := v.child(cur, name)
		if !ok {
			if n < len(names)-1 {
				return cur, vfs.Info{}, errNoPath
			}
			return cur + "/" + name, vfs.Info{}, errNoFile
		}
		cur = next.Path
		i = next
	}
	return cur, i, nil
}

func (v *View) child(dir, name string) (vfs.Info, bool) {
	if i, err := v.fs.Stat(dir + "/" + name); err == nil {
		return i, true
	}
	l, _ := v.fs.ReadDir(dir)
	for _, i := range l {
		if strings.EqualFold(i.Name, name) {
			return i, true
		}
	}
	return vfs.Info{}, false
}

// List reads a directory given in the disk's form, hiding nothing.
func (v *View) List(dir string) []vfs.Info { l, _ := v.fs.ReadDir(dir); return l }

// Read returns a file's content.
func (v *View) Read(p string) ([]byte, error) {
	f, i, err := v.Find(p)
	switch {
	case err != nil:
		return nil, err
	case i.Mode.IsDir():
		return nil, fs.ErrPermission
	case i.UID == inUse:
		return nil, errInUse
	}
	return v.fs.ReadFile(f)
}

// Write replaces a file's content, or adds to it, and returns its path on the disk.
func (v *View) Write(p string, b []byte, add bool) (string, error) {
	f, i, err := v.Find(p)
	if err != nil && !errors.Is(err, errNoFile) {
		return f, err
	}
	if err == nil && (i.Mode.IsDir() || i.GID&attrReadOnly != 0) {
		return f, fs.ErrPermission
	}
	if err == nil && i.UID == inUse {
		return f, errInUse
	}
	if add {
		return f, v.fs.AppendFile(f, b, 0o644)
	}
	return f, v.fs.WriteFile(f, b, 0o644)
}

// Mkdir makes a directory and its parents.
func (v *View) Mkdir(p string) error {
	f, i, err := v.Find(p)
	if err == nil {
		return fs.ErrExist
	}
	for n := 0; errors.Is(err, errNoPath) && n < 64; n++ {
		if len(f) == 3 && f[2] == ':' && !i.Mode.IsDir() {
			if _, e := v.fs.Stat(f); e != nil {
				return errNoPath // no such drive
			}
		}
		// Make the first name that is missing, then look again.
		next := v.missing(p, f)
		if next == "" {
			return errNoPath
		}
		if e := v.fs.Mkdir(next, 0o755); e != nil {
			return e
		}
		f, i, err = v.Find(p)
	}
	if !errors.Is(err, errNoFile) {
		return err
	}
	return v.fs.Mkdir(f, 0o755)
}

// missing names the directory to make inside have, the part of p that exists.
func (v *View) missing(p, have string) string {
	if i, err := v.fs.Stat(have); err != nil || !i.Mode.IsDir() {
		return ""
	}
	want := strings.FieldsFunc(clean(p)[2:], func(r rune) bool { return r == '\\' })
	n := strings.Count(have, "/") - 1
	if n >= len(want) {
		return ""
	}
	return have + "/" + strings.TrimRight(want[n], ". ")
}

// clean resolves the dots in an absolute Windows path and makes its slashes backslashes.
func clean(p string) string {
	if len(p) < 2 || p[1] != ':' {
		return p
	}
	var out []string
	for _, n := range strings.FieldsFunc(p[2:], func(r rune) bool { return r == '\\' || r == '/' }) {
		switch n {
		case ".":
		case "..":
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
		default:
			out = append(out, n)
		}
	}
	return strings.ToUpper(p[:1]) + `:\` + strings.Join(out, `\`)
}

// Remove deletes a file or directory; all removes what is in it too.
func (v *View) Remove(p string, all bool) error {
	f, i, err := v.Find(p)
	switch {
	case err != nil:
		return err
	case len(f) <= 3 || i.UID == inUse || i.GID&attrSystem != 0 && i.Mode.IsDir():
		return fs.ErrPermission
	case all:
		return v.fs.RemoveAll(f)
	}
	return v.fs.Remove(f)
}

// Rename moves a file or directory.
func (v *View) Rename(from, to string) error {
	a, i, err := v.Find(from)
	if err != nil {
		return err
	}
	if len(a) <= 3 || i.UID == inUse {
		return fs.ErrPermission
	}
	b, _, err := v.Find(to)
	if err != nil && !errors.Is(err, errNoFile) {
		return err
	}
	return v.fs.Rename(a, b)
}

// WinPath is how Windows shows a path on the disk: "/C:/Users" is C:\Users.
func WinPath(p string) string {
	p = strings.ReplaceAll(strings.TrimPrefix(p, "/"), "/", `\`)
	if len(p) == 2 {
		p += `\`
	}
	return p
}

// match compares a name with a pattern of * and ?, without regard to case. "*.*" matches every name.
func match(pattern, name string) bool {
	if pattern == "*.*" || pattern == "*" {
		return true
	}
	p, s := []rune(strings.ToLower(pattern)), []rune(strings.ToLower(name))
	i, j, star, mark := 0, 0, -1, 0
	for j < len(s) {
		switch {
		case i < len(p) && (p[i] == '?' || p[i] == s[j]) && p[i] != '*':
			i++
			j++
		case i < len(p) && p[i] == '*':
			star, mark = i, j
			i++
		case star >= 0:
			i = star + 1
			mark++
			j = mark
		default:
			return false
		}
	}
	for i < len(p) && (p[i] == '*' || p[i] == '?') {
		i++
	}
	if i == len(p) {
		return true
	}
	return string(p[i:]) == ".*" // "readme.*" matches "readme"
}

// Match reports whether name matches a Windows wildcard pattern.
func Match(pattern, name string) bool { return match(pattern, name) }

// fresh reports whether this source has not been seen to make this file before.
func (h *host) fresh(name string, b []byte) bool {
	k := sha256.Sum256(append([]byte(strings.ToLower(name)+"\x00"), b...))
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, had := h.seen[k]; had {
		return false
	}
	if len(h.seen) >= maxRemember {
		clear(h.seen)
	}
	h.seen[k] = struct{}{}
	return true
}
