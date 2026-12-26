package box

import (
	"fmt"
	"io/fs"
	"slices"
	"strings"

	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
)

// MountState is what a source mounted and unmounted.
type MountState struct {
	Added []world.Mount
	Gone  []string
}

var octal = strings.NewReplacer(" ", `\040`, "\t", `\011`, "\n", `\012`, `\`, `\134`)

// SetMounts keeps st and has the files of /proc that list the mounts say the same as mount does.
func SetMounts(o *vfs.Overlay, st MountState) {
	Store(o, "mounts", st)
	of := func(l string, at int) string { // the mount point of a line
		if f := strings.Fields(l); len(f) > at {
			return f[at]
		}
		return ""
	}
	for name, at := range map[string]int{"mounts": 1, "mountinfo": 4} {
		f := func(was []byte) []byte {
			var b strings.Builder
			n := 0
			for l := range strings.Lines(string(was)) {
				if n++; !slices.Contains(st.Gone, of(l, at)) {
					b.WriteString(l)
				}
			}
			for i, x := range st.Added {
				src, to := octal.Replace(x.Source), octal.Replace(x.Target)
				if at == 1 {
					fmt.Fprintf(&b, "%s %s %s %s 0 0\n", src, to, x.FS, x.Opts)
				} else {
					fmt.Fprintf(&b, "%d 29 0:%d / %s %s shared:%d - %s %s rw\n", 24+n+i, 70+i, to, x.Opts, 2+n+i, x.FS, src)
				}
			}
			return []byte(b.String())
		}
		for _, p := range []string{"self", "1"} {
			o.Derive("/proc/"+p+"/"+name, f)
		}
	}
}

// runtimeDir is what logind makes for a user who logs in; root has one already.
func runtimeDir(o *vfs.Overlay, uid int, all []world.Mount) {
	var st MountState
	Load(o, "mounts", &st)
	i := slices.IndexFunc(all, func(x world.Mount) bool { return x.Target == "/run/user/0" })
	to := fmt.Sprintf("/run/user/%d", uid)
	if uid == 0 || i < 0 || len(st.Added) > 60 || slices.ContainsFunc(st.Added, func(x world.Mount) bool { return x.Target == to }) {
		return
	}
	f := o.As(0, 0)
	if err := f.Mkdir(to, fs.ModeDir|0o700); err != nil {
		return
	}
	_ = f.Chown(to, uid, uid)
	x := all[i]
	x.Target, x.Opts = to, strings.Replace(x.Opts, "mode=700", fmt.Sprintf("mode=700,uid=%d,gid=%[1]d", uid), 1)
	st.Added = append(st.Added, x)
	SetMounts(o, st)
}
