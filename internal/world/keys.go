package world

import (
	"bytes"
	"path"
	"strings"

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

// WatchKeys has a let in the keys that visitors put in authorized_keys on their machine, by whatever way. The keys the
// machine came with do not count, since then nobody's first key would do. Those whose private half every visitor can read
// prove nothing about who has them.
func WatchKeys(m *identity.Machine, h *vfs.Homes, a *access.Policy) {
	base := h.For("base").As(0, 0)
	_, jenkins := SSHKey(m, "jenkins", "")
	lie := []string{jenkins}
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
		}
	}
	h.OnKeys = func(key, name string, b []byte) {
		src, err := source.Parse(key)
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
		var found []string
		for l := range bytes.Lines(b[max(0, len(b)-maxKeyFile):]) {
			if l = bytes.TrimSpace(l); len(l) == 0 || bytes.Contains(had, l) {
				continue
			}
			if k, _, _, _, err := gossh.ParseAuthorizedKey(l); err == nil {
				found = append(found, gossh.FingerprintSHA256(k))
			}
		}
		for _, k := range found[max(0, len(found)-maxPlanted):] {
			a.AddKey(src.Addr(), user, k)
		}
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
