package world

import (
	"bytes"
	"path"
	"slices"
	"strings"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// spare are the programs that the machine does not come with. The base tree has them, so that the shell knows its own
// when apt or pip has put one there, and each visitor's files begin without them.
var spare []string

// Spare adds to the programs that only an installation brings. It is called from init functions.
func Spare(paths ...string) { spare = append(spare, paths...) }

// A package may bring a program that this shell has no command for, which is still not one of the visitor's.
func init() {
	shell.Ours = func(d svc.Deps, name string, data []byte) bool {
		return d.Machine != nil && bytes.Equal(data, Binary(d.Machine, name).Data)
	}
}

// Withdraw takes programs off a visitor's files, except those that were installed since.
func Withdraw(root *vfs.FS, paths []string) {
	for _, p := range paths {
		if i, err := root.Lstat(p); err == nil && i.Node == root.Overlay().Original(p) {
			root.Hide(p)
		}
	}
}

// Install puts a program on a visitor's files as its package has it: at its usual place, or in dir when this machine
// knows none of that name. It returns the path.
func Install(m *identity.Machine, root *vfs.FS, dir, name string) string {
	p := path.Join(dir, name)
	if e, ok := shell.Lookup(name); ok && e.Path != "" {
		p = path.Join(path.Dir(Real(e.Path)), name)
		if to := path.Base(e.Path); to != name { // one more name of another program
			if _, err := root.Lstat(path.Join(path.Dir(p), to)); err != nil {
				Install(m, root, dir, to)
			}
			_ = root.Symlink(to, p)
			return p
		}
	}
	InstallAt(m, root, p, name)
	return p
}

// InstallAt puts the program called name at p.
func InstallAt(m *identity.Machine, root *vfs.FS, p, name string) {
	_ = root.MkdirAll(path.Dir(p), 0o755)
	n := root.Overlay().Original(p)
	if e, ok := shell.Lookup(name); ok && n == nil {
		n = root.Overlay().Original(Real(e.Path))
	}
	if n == nil || !n.Mode.IsRegular() || n.Gen != nil {
		n = Binary(m, name)
	}
	if err := root.WriteSized(p, n.Data, max(n.Size, int64(len(n.Data))), n.Rest, 0o755); err == nil {
		_ = root.Chmod(p, n.Mode)
		_ = root.Chtimes(p, n.MTime)
	}
}

// Postfix is what its package puts on the path.
var Postfix = []string{"/usr/sbin/postfix", "/usr/sbin/postconf", "/usr/sbin/postqueue", "/usr/sbin/postsuper", "/usr/sbin/sendmail", "/usr/sbin/postmap", "/usr/sbin/postalias", "/usr/bin/mailq", "/usr/bin/newaliases"}

// clients are the programs of the packages that come with a server.
var clients = map[string][]string{
	"postfix":           Postfix,
	"nfs-kernel-server": {"/usr/sbin/exportfs"}, //nolint:misspell // the program
	"mysql-client-8.0":  {"/usr/bin/mysql", "/usr/bin/mysqldump"}, "postgresql-client-16": {"/usr/bin/psql", "/usr/bin/pg_dump", "/usr/bin/pg_restore"}, "redis-tools": {"/usr/bin/redis-cli", "/usr/bin/redis-benchmark"},
}

// absent lists the spare programs that nothing on this machine runs.
func absent(m *identity.Machine, ports Ports) []string {
	var used []string
	if m.Role == "" { // nobody has a wallet on the others
		used = WalletsOf(m).Programs(m)
	}
	for _, x := range behind(m, ports) {
		used = append(used, path.Clean(Exe(x.args)))
		if f := strings.Fields(x.args); len(f) > 1 && strings.HasPrefix(x.args, python) {
			used = append(used, f[1])
		}
		for _, p := range x.pkgs {
			used = append(used, clients[p.Name]...)
			if p == sourceNode {
				used = append(used, "/usr/bin/npm", "/usr/bin/npx")
			}
		}
	}
	return slices.DeleteFunc(slices.Clone(spare), func(p string) bool { return slices.Contains(used, p) || fromWheels(p) })
}

// ManagedText is what Ubuntu tells those who use pip outside a virtual environment.
const ManagedText = `To install Python packages system-wide, try apt install
    python3-xyz, where xyz is the package you are trying to
    install.
    
    If you wish to install a non-Debian-packaged Python package,
    create a virtual environment using python3 -m venv path/to/venv.
    Then use path/to/venv/bin/python and path/to/venv/bin/pip. Make
    sure you have python3-full installed.
    
    If you wish to install a non-Debian packaged Python application,
    it may be easiest to use pipx install xyz, which will manage a
    virtual environment for you. Make sure you have pipx installed.
    
    See /usr/share/doc/python3.12/README.venv for more information.
`
