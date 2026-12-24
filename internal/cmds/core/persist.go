package core

import (
	"bytes"
	"errors"
	"io/fs"
	"path"
	"strings"
	"syscall"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

func vfsErrno(err error) string { return vfs.Errno(err) }

// Events this package adds to the shared kinds.
const (
	PersistFile    event.Kind = "persistence.file"    // File, Data["content"]: something that runs or lets them in later
	PersistCron    event.Kind = "persistence.cron"    // User, File, Data["content"]: a cron table or an at job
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
		"/lib/systemd/system/", "/etc/init.d/", "/etc/profile.d/", "/etc/sudoers.d/", "/etc/update-motd.d/", "/etc/udev/rules.d/"} {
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

// NotePersistence records the new content of a file, if it is one that lets an attacker back in: authorized_keys,
// cron tables, units, shell start-up files, ld.so.preload. Every writer calls it after a write that succeeded: the
// commands here do, and so should redirections, SFTP and scp.
func NotePersistence(s *shell.Sys, file string) {
	if s == nil || s.Sess == nil {
		return
	}
	if r, err := s.FS.Resolve(file); err == nil {
		file = r
	}
	if !persistent(file) {
		return
	}
	i, err := s.FS.Stat(file)
	if err != nil || !i.Mode.IsRegular() || len(i.Data) == 0 { // emptying one lets nobody in
		return
	}
	b := i.Data
	sum := ""
	if s.Deps.Quarantine != nil {
		sum, _ = s.Deps.Quarantine.Put(b)
	}
	kind := PersistFile
	if strings.HasPrefix(file, "/etc/cron") || strings.HasPrefix(file, "/var/spool/cron/") {
		kind = PersistCron
	}
	s.Sess.Tag("persistence")
	s.Sess.Log(event.Event{Kind: kind, User: s.User.Name, File: file, SHA256: sum, Size: int64(len(b)),
		Data: map[string]any{"content": string(b)}})
}

// save writes a file the way a command does, honouring chattr, and records what matters. app appends.
func save(p *shell.Proc, name string, data []byte, mode fs.FileMode, app bool) error {
	full := p.Path(name)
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
	if a := attrsOf(p.Sys, full); a&attrImmutable != 0 || a&attrAppend != 0 && !app {
		return &fs.PathError{Op: "open", Path: name, Err: syscall.EPERM}
	}
	if sealed(p, full) && !exists(p, full) {
		return &fs.PathError{Op: "open", Path: name, Err: syscall.EPERM}
	}
	write := p.FS.WriteFile
	if app {
		write = p.FS.AppendFile
	}
	if err := write(full, data, mode); err != nil {
		return err
	}
	NotePersistence(p.Sys, full)
	return nil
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
			sum, saved := p.Deps.Quarantine.Put(data)
			note(p, event.Event{Kind: event.FileUpload, User: p.User.Name, File: p.Path(name), SHA256: sum, Size: int64(len(data)),
				Data: map[string]any{"via": base(p), "saved": saved}})
			return
		}
	}
}

func exists(p *shell.Proc, name string) bool {
	_, err := p.FS.Stat(p.Path(name))
	return err == nil
}

func isDir(p *shell.Proc, name string) bool {
	i, err := p.FS.Stat(p.Path(name))
	return err == nil && i.Mode.IsDir()
}

func isNotExist(err error) bool { return errors.Is(err, fs.ErrNotExist) }
