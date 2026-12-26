package world

import (
	"bytes"
	"net/netip"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"github.com/the-it-dept/honeypot/internal/access"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/source"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

const (
	maxKeyFile = 64 << 10
	maxPlanted = 16 // of a file, which is what a user can have
)

// WatchKeys has a let in the keys that visitors put in authorized_keys on their machine, and the passwords whose hash
// they put in /etc/shadow, by whatever way. The keys the machine came with do not count, since then nobody's first key
// would do. But those whose private half every visitor can read let everybody in who took it, where their public half is.
func WatchKeys(m *identity.Machine, h *vfs.Homes, a *access.Policy) {
	base := h.For("base").As(0, 0)
	var lie, lies []string
	for _, label := range []string{"jenkins", "user/" + Staff(m)[0], "user/" + Staff(m)[2]} { // in the store of Jenkins, on the bastion, in GitLab
		_, public := SSHKey(m, label, "")
		lie = append(lie, public)
	}
	for _, dir := range append(below(base, "/home", "/.ssh"), "/root/.ssh", "/etc/ssh") {
		for _, f := range below(base, dir, "") {
			if strings.HasSuffix(f, ".pub") {
				b, _ := base.ReadFile(f)
				lie = append(lie, string(b))
			}
		}
	}
	for _, l := range lie {
		if k, _, _, _, err := gossh.ParseAuthorizedKey([]byte(l)); err == nil {
			a.Public(gossh.FingerprintSHA256(k))
			lies = append(lies, gossh.FingerprintSHA256(k))
		}
	}
	for l := range strings.Lines(read(base, "/etc/passwd")) {
		f := strings.Split(l, ":")
		if len(f) < 7 {
			continue
		}
		for l := range strings.Lines(read(base, f[5]+"/.ssh/authorized_keys")) {
			if k, _, _, _, err := gossh.ParseAuthorizedKey([]byte(l)); err == nil && slices.Contains(lies, gossh.FingerprintSHA256(k)) {
				a.Opens(f[0], gossh.FingerprintSHA256(k))
			}
		}
	}
	a.Watch(machines{m, h})
	h.OnKeys = func(key, name string, b []byte) {
		src, err := source.Parse(key)
		if err == nil && path.Dir(name) == "/etc" {
			hashes(h.For(key), name, b, func(user, hash string) { a.SetHash(src.Addr(), user, hash) })
			return
		}
		if base := path.Base(name); err != nil || base != "authorized_keys" && base != "authorized_keys2" || path.Base(path.Dir(name)) != ".ssh" {
			return
		}
		over := h.For(key)
		user := homeOf(over, path.Dir(path.Dir(name)))
		if user == "" {
			return
		}
		var had []byte
		if n := over.Original(name); n != nil {
			had = n.Data
		}
		type planted struct{ key, line string }
		var found []planted
		for l := range bytes.Lines(b[max(0, len(b)-maxKeyFile):]) {
			if l = bytes.TrimSpace(l); len(l) == 0 || bytes.Contains(had, l) {
				continue
			}
			if k, _, _, _, err := gossh.ParseAuthorizedKey(l); err == nil {
				found = append(found, planted{gossh.FingerprintSHA256(k), string(l)})
			}
		}
		for _, k := range found[max(0, len(found)-maxPlanted):] {
			a.Planted(src.Addr(), user, k.key, k.line)
		}
	}
}

func read(f *vfs.FS, name string) string { b, _ := f.ReadFile(name); return string(b) }

// hashes tells of the hashes in /etc/shadow or /etc/passwd that the machine did not come with, and that can be worked
// out. Those that passwd makes cannot, and whoever runs it says the password.
func hashes(over *vfs.Overlay, name string, b []byte, tell func(user, hash string)) {
	var had string
	if n := over.Original(name); n != nil {
		had = "\n" + string(n.Data)
	}
	n := 0
	for l := range strings.Lines(string(b[max(0, len(b)-maxKeyFile):])) {
		f := strings.SplitN(l, ":", 3)
		if len(f) < 3 || len(f[1]) < 8 || strings.Contains(had, "\n"+f[0]+":"+f[1]+":") || !access.Checks(f[1]) {
			continue
		}
		if n++; n > maxPlanted {
			return
		}
		tell(f[0], f[1])
	}
}

// OnMerge are told that a source's machine has got what another had changed on its own.
var OnMerge []func(m *identity.Machine, to, from *vfs.Overlay)

// machines does to them what the Policy decides.
type machines struct {
	m *identity.Machine
	h *vfs.Homes
}

// Merge implements access.World.
func (x machines) Merge(from, to netip.Prefix) {
	a, b := x.h.For(source.Name(to)), x.h.For(source.Name(from))
	a.Merge(b)
	for _, f := range OnMerge {
		f(x.m, a, b)
	}
}

// Plant implements access.World.
func (x machines) Plant(on netip.Prefix, user, line string, at time.Time) {
	f := x.h.For(source.Name(on)).As(0, 0)
	f.Now = func() time.Time { return at }
	for l := range strings.Lines(read(f, "/etc/passwd")) {
		c := strings.Split(l, ":")
		if len(c) < 7 || c[0] != user {
			continue
		}
		dir := c[5] + "/.ssh"
		had := read(f, dir+"/authorized_keys")
		if strings.Contains(had, line) || f.MkdirAll(dir, 0o700) != nil {
			return
		}
		if had != "" && !strings.HasSuffix(had, "\n") {
			line = "\n" + line
		}
		_ = f.AppendFile(dir+"/authorized_keys", []byte(line+"\n"), 0o600)
		if uid, err := strconv.Atoi(c[2]); err == nil && uid > 0 {
			gid, _ := strconv.Atoi(c[3])
			_ = f.Chown(dir, uid, gid)
			_ = f.Chown(dir+"/authorized_keys", uid, gid)
		}
		return
	}
}

func below(f *vfs.FS, dir, rest string) (l []string) {
	in, _ := f.ReadDir(dir)
	for _, i := range in {
		l = append(l, path.Join(dir, path.Base(i.Path))+rest)
	}
	return l
}

// homeOf is the user whose home that is.
func homeOf(over *vfs.Overlay, home string) string {
	b, _ := over.As(0, 0).ReadFile("/etc/passwd")
	for l := range strings.Lines(string(b)) {
		if f := strings.Split(l, ":"); len(f) > 6 && f[5] == home {
			return f[0]
		}
	}
	return ""
}
