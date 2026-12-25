package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

func vfsErrno(err error) string { return vfs.Errno(err) }

// Events this package adds to the shared kinds.
const (
	PersistFile    event.Kind = "persistence.file"    // File, Data["content"], ["added"]: something that runs or lets them in later
	PersistCron    event.Kind = "persistence.cron"    // User, File, Data["content"], ["added"]: a cron table or an at job
	PersistKey     event.Kind = "persistence.key"     // User, File, Key, Data["type"], ["comment"], ["options"]: a key that lets them in
	PersistAccount event.Kind = "persistence.account" // User, Password, Data["action"]: an account made or changed
	ScriptRun      event.Kind = "script.run"          // Command is the source, Data["interpreter"]
)

// persistent reports whether a file is one attackers change in order to come back.
func persistent(f string) bool {
	switch f {
	case "/etc/ld.so.preload", "/etc/rc.local", "/etc/crontab", "/etc/environment", "/etc/profile", "/etc/bash.bashrc",
		"/etc/ssh/sshd_config", "/etc/sudoers", "/etc/passwd", "/etc/shadow":
		return true
	}
	for _, d := range []string{"/etc/cron", "/var/spool/cron/", "/etc/systemd/system/", "/usr/lib/systemd/system/",
		"/lib/systemd/system/", "/etc/init.d/", "/etc/rc.d/", "/etc/rcS.d/", "/etc/rc2.d/", "/etc/rc3.d/", "/etc/rc4.d/", "/etc/rc5.d/", "/etc/profile.d/", "/etc/sudoers.d/", "/etc/update-motd.d/", "/etc/udev/rules.d/"} {
		if strings.HasPrefix(f, d) {
			return true
		}
	}
	switch path.Base(f) {
	case ".bashrc", ".profile", ".bash_profile", ".bash_login", ".zshrc":
		return true
	}
	return strings.HasPrefix(path.Base(f), "authorized_keys") || path.Base(path.Dir(f)) == ".ssh" && path.Base(f) == "rc"
}

// NotePersistence records what was added to a file, if it is one that lets an attacker back in: authorized_keys, cron
// tables, units, shell start-up files, ld.so.preload. SHA256 is of what was added, so that it is the same wherever an
// attacker leaves it. The shell calls this after each write to a file. Whoever else writes one calls it too.
func NotePersistence(s *shell.Sys, file string) {
	if s == nil || s.Sess == nil {
		return
	}
	if i, err := s.FS.Overlay().As(0, 0).Lstat(file); err == nil && i.Mode&fs.ModeSymlink != 0 && persistent(i.Path) {
		s.Sess.Tag("persistence")
		s.Sess.Log(event.Event{Kind: PersistFile, User: s.User.Name, File: i.Path, Data: map[string]any{"link": i.Target}})
		return
	}
	if r, err := s.FS.Resolve(file); err == nil {
		file = r
	}
	if !persistent(file) {
		return
	}
	i, err := s.FS.Overlay().As(0, 0).Stat(file)
	if err != nil || !i.Mode.IsRegular() {
		return
	}
	news := s.FS.Overlay().News(file, i.Data)
	if len(news) == 0 { // emptying one lets nobody in
		return
	}
	added := append(bytes.Join(news, []byte("\n")), '\n')
	sum := ""
	if s.Deps.Quarantine != nil {
		sum, _ = s.Deps.Quarantine.Put(added)
	}
	kind := PersistFile
	if strings.HasPrefix(file, "/etc/cron") || strings.HasPrefix(file, crontabs) {
		kind = PersistCron
	}
	s.Sess.Tag("persistence")
	s.Sess.Log(event.Event{Kind: kind, User: s.User.Name, File: file, SHA256: sum, Size: int64(len(added)),
		Data: map[string]any{"added": string(added), "content": string(i.Data)}})
	switch {
	case strings.HasPrefix(path.Base(file), "authorized_keys"):
		for _, l := range news[:min(len(news), maxKeys)] {
			if k, ok := parseSSHKey(string(l)); ok {
				s.Sess.Log(event.Event{Kind: PersistKey, User: keyUser(s, i), File: file, Key: k.print,
					Data: map[string]any{"type": k.kind, "comment": k.comment, "options": k.options, "line": string(l)}})
			}
		}
	case strings.HasPrefix(file, "/etc/cron.d/") || file == "/etc/crontab":
		var old []string
		for l := range strings.Lines(string(i.Data)) {
			if !slices.ContainsFunc(news, func(n []byte) bool { return string(n) == strings.TrimSpace(l) }) {
				old = append(old, strings.TrimSpace(l))
			}
		}
		startCron(s, "", strings.Join(old, "\n"), string(i.Data))
	}
}

// maxKeys is how many keys of one write are recorded.
const maxKeys = 50

// keyUser names whose key file it is.
func keyUser(s *shell.Sys, i vfs.Info) string {
	b, _ := s.FS.Overlay().As(0, 0).ReadFile("/etc/passwd")
	for l := range strings.Lines(string(b)) {
		if c := strings.Split(l, ":"); field(c, 2) == strconv.Itoa(i.UID) {
			return c[0]
		}
	}
	return s.User.Name
}

// sshKey is a line of authorized_keys.
type sshKey struct{ options, kind, comment, print string }

// parseSSHKey reads a line of authorized_keys: options if any, a type, the key in base64 and a comment. print is the
// fingerprint that ssh-keygen and the log of sshd give.
func parseSSHKey(l string) (k sshKey, ok bool) {
	for at := 0; at < len(l); {
		n := strings.IndexAny(l[at:], " \t")
		if n < 0 {
			return k, false
		}
		kind, rest := l[at:at+n], strings.TrimLeft(l[at+n:], " \t")
		word, comment, _ := strings.Cut(rest, " ")
		blob, err := base64.StdEncoding.DecodeString(word)
		if err == nil && len(blob) > 4+len(kind) && binary.BigEndian.Uint32(blob) == uint32(len(kind)) && string(blob[4:4+len(kind)]) == kind { //nolint:gosec // a line is short
			h := sha256.Sum256(blob)
			return sshKey{strings.TrimSpace(l[:at]), kind, strings.TrimSpace(comment), "SHA256:" + base64.RawStdEncoding.EncodeToString(h[:])}, true
		}
		at = len(l) - len(rest)
	}
	return k, false
}

// save writes a file the way a command does, honouring chattr, and records what matters. app appends.
func save(p *shell.Proc, name string, data []byte, mode fs.FileMode, app bool) error {
	full := loc(p, name)
	switch full {
	case "/dev/stdout", "/dev/fd/1", "/proc/self/fd/1", "/dev/tty":
		_, err := p.Stdout.Write(data)
		return err
	case "/dev/stderr", "/dev/fd/2", "/proc/self/fd/2":
		_, err := p.Stderr.Write(data)
		return err
	case "/dev/full":
		return &fs.PathError{Op: "write", Path: name, Err: syscall.ENOSPC}
	}
	if name == "" {
		return &fs.PathError{Op: "open", Path: name, Err: syscall.ENOENT}
	}
	if strings.HasPrefix(full, "/dev/fd/") || strings.HasPrefix(full, "/proc/self/fd/") || isFIFO(p, full) {
		w, err := p.Create(name, app)
		if err != nil {
			return err
		}
		_, err = w.Write(data)
		return errors.Join(err, w.Close())
	}
	if mode == umasked {
		mode = 0o666 &^ umask(p)
	}
	write := p.FS.WriteFile
	if app {
		write = p.FS.AppendFile
	}
	if err := write(full, data, mode); err != nil {
		return err
	}
	noteWrite(p, full)
	return nil
}

// umasked is the mode for save of a file that a program opens without a thought for it: 666 less the umask.
const umasked = fs.ModeIrregular | 0o666

func isFIFO(p *shell.Proc, full string) bool {
	i, err := p.FS.Stat(full)
	return err == nil && i.Mode&fs.ModeNamedPipe != 0
}

// noteWrite is NotePersistence for this package's own writes, unless the file system already tells of every one.
func noteWrite(p *shell.Proc, full string) {
	if p.FS.OnWrite == nil {
		NotePersistence(p.Sys, full)
	}
}

func init() { shell.OnFile, shell.OnWrite = recordFile, NotePersistence }

// recordFile keeps a file the visitor made, and records it. What lets them back in is recorded by NotePersistence.
func recordFile(s *shell.Sys, w vfs.Written) {
	if path.Base(w.Path) == ".bash_history" || persistent(w.Path) || len(w.Data) == 0 || ours(s, w) {
		return
	}
	sum, saved := s.Deps.Quarantine.PutFor(s.Sess.Src.Addr(), w.Data)
	s.Sess.Log(event.Event{Kind: event.FileUpload, User: s.User.Name, File: w.Path, SHA256: sum, Size: int64(len(w.Data)),
		Data: map[string]any{"via": "command", "saved": saved}})
}

// ours reports whether a file has the machine's own content: it was only given a mode, or it is a copy of a program,
// which loaders make to see whether they can write.
func ours(s *shell.Sys, w vfs.Written) bool {
	base := s.Deps.Homes.For("base").As(0, 0)
	same := func(b vfs.Info) bool { return vfs.Same(b.Node, w.Node) }
	if b, err := base.Lstat(w.Path); err == nil && same(b) {
		return true
	}
	if !bytes.HasPrefix(w.Data, []byte("\x7fELF")) {
		return false
	}
	for _, d := range []string{"/bin", "/usr/bin", "/usr/sbin", "/system/bin", "/system/xbin"} {
		if l, _ := base.ReadDir(d); slices.ContainsFunc(l, same) {
			return true
		}
	}
	return false
}

// drop is save for content that came from the attacker rather than from a copy: programs and scripts are kept.
func drop(p *shell.Proc, name string, data []byte, mode fs.FileMode) error {
	if err := save(p, name, data, mode, false); err != nil {
		return err
	}
	keep(p, name, data)
	return nil
}

// keep stores and records a file that looks like a program or an archive of them.
func keep(p *shell.Proc, name string, data []byte) {
	for _, m := range []string{"\x7fELF", "#!", "MZ", "PK\x03\x04", "\x1f\x8b", "BZh", "\xfd7zXZ"} {
		if bytes.HasPrefix(data, []byte(m)) {
			sum, saved := p.Deps.Quarantine.PutFor(p.Sess.Src.Addr(), data)
			note(p, event.Event{Kind: event.FileUpload, User: p.User.Name, File: loc(p, name), SHA256: sum, Size: int64(len(data)),
				Data: map[string]any{"via": base(p), "saved": saved}})
			if r, err := p.FS.Resolve(loc(p, name)); err == nil {
				p.FS.Overlay().Recorded(r)
			}
			return
		}
	}
}

func exists(p *shell.Proc, name string) bool {
	_, err := p.FS.Stat(loc(p, name))
	return err == nil
}

func isDir(p *shell.Proc, name string) bool {
	i, err := p.FS.Stat(loc(p, name))
	return err == nil && i.Mode.IsDir()
}

func isNotExist(err error) bool { return errors.Is(err, fs.ErrNotExist) }
