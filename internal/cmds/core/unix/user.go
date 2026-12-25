package unix

import (
	"io/fs"
	"strconv"
	"strings"
	"syscall"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// SetUser is setresuid(2) and setresgid(2): root may become anybody, and others only stay who they are. -1 keeps an id.
func (p *Proc) SetUser(uid, gid int) error {
	u := p.Sh.User
	if uid < 0 {
		uid = u.UID
	}
	if gid < 0 {
		gid = u.GID
	}
	if uid == u.UID && gid == u.GID {
		return nil
	}
	if u.UID != 0 {
		return syscall.EPERM
	}
	next := shell.User{Name: strconv.Itoa(uid), UID: uid, GID: gid, Home: "/"}
	b, _ := p.Sh.FS.ReadFile("/etc/passwd")
	for l := range strings.Lines(string(b)) {
		if f := strings.Split(strings.TrimSpace(l), ":"); len(f) == 7 && f[2] == strconv.Itoa(uid) {
			next.Name, next.Home, next.Shell = f[0], f[5], f[6]
			break
		}
	}
	env := p.Sh.Environ()
	q := *p.Sh.As(next)
	r := q.Bare(env...)
	r.PID = p.Sh.PID
	p.Sh = r
	return nil
}

// Mode bits as stat(2) has them.
func ModeBits(m fs.FileMode) uint32 {
	b := uint32(m.Perm())
	for _, x := range []struct {
		m fs.FileMode
		b uint32
	}{{fs.ModeSetuid, 0o4000}, {fs.ModeSetgid, 0o2000}, {fs.ModeSticky, 0o1000}} {
		if m&x.m != 0 {
			b |= x.b
		}
	}
	switch {
	case m&fs.ModeDir != 0:
		return b | 0o40000
	case m&fs.ModeSymlink != 0:
		return b | 0o120000
	case m&fs.ModeCharDevice != 0:
		return b | 0o20000
	case m&fs.ModeDevice != 0:
		return b | 0o60000
	case m&fs.ModeNamedPipe != 0:
		return b | 0o10000
	case m&fs.ModeSocket != 0:
		return b | 0o140000
	}
	return b | 0o100000
}

// FileMode is the permission part of mode bits as Go writes it.
func FileMode(b int64) fs.FileMode {
	m := fs.FileMode(b & 0o777)
	if b&0o4000 != 0 {
		m |= fs.ModeSetuid
	}
	if b&0o2000 != 0 {
		m |= fs.ModeSetgid
	}
	if b&0o1000 != 0 {
		m |= fs.ModeSticky
	}
	return m
}

// Device is the number of the file system that a path is on, and of the device that the file itself is.
func Device(i vfs.Info) (dev, rdev int64) {
	dev = 9 << 8 // as stat(1) of these machines says
	for _, x := range []struct {
		dir string
		dev int64
	}{{"/proc", 22}, {"/sys", 21}, {"/dev/shm", 26}, {"/dev", 5}, {"/run", 25}, {"/raid", 9<<8 | 1}} {
		if i.Path == x.dir || strings.HasPrefix(i.Path, x.dir+"/") {
			dev = x.dev
			break
		}
	}
	if i.Mode&(fs.ModeDevice|fs.ModeCharDevice) != 0 {
		a, b, _ := strings.Cut(i.Target, ", ")
		major, _ := strconv.ParseInt(a, 10, 32)
		minor, _ := strconv.ParseInt(strings.TrimSpace(b), 10, 32)
		rdev = MakeDev(major, minor)
	}
	return dev, rdev
}

// MakeDev is makedev(3).
func MakeDev(major, minor int64) int64 {
	return minor&0xff | (major&0xfff)<<8 | (minor&^0xff)<<12 | (major&^0xfff)<<32
}

// Err is err as a number of errno's.
func Err(err error) error { return errno(err) }
