package core

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/cmds/core/cfmt"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

func init() {
	bin(stat, "stat")
	bin(dd, "dd")
}

const statTime = "2006-01-02 15:04:05.000000000 -0700"

func stat(_ context.Context, p *shell.Proc) int {
	f, st := parse(p, "L,dereference f,file-system c:,format t,terse ,printf: ,cached:", 1)
	if f == nil {
		return st
	}
	if !operands(p, f, 1, -1) {
		return 1
	}
	format, end := f.get("c", ""), "\n"
	if f.has("printf") {
		format, end = f.get("printf", ""), ""
	}
	names := loadIDs(p)
	o := stdout(p)
	defer o.flush()
	status := 0
	for _, n := range f.args {
		get := p.FS.Lstat
		if f.has("L", "f") {
			get = p.FS.Stat
		}
		i, err := get(loc(p, n))
		if err != nil {
			o.flush()
			if f.has("f") {
				status = errf(p, "cannot read file system information for %s: %s", quote(n), errno(err))
			} else {
				status = errf(p, "cannot statx %s: %s", quote(n), errno(err))
			}
			continue
		}
		if f.has("f") {
			seed := p.Deps.Machine.Seed
			kind, total := "ext2/ext3", int64(460_000_000+seed.Int("rootfs/blocks", 8_000_000))
			if pseudo(i.Path) {
				switch kind, total = "proc", 0; {
				case i.Path == "/sys/fs/cgroup" || strings.HasPrefix(i.Path, "/sys/fs/cgroup/"):
					kind = "cgroup2fs"
				case strings.HasPrefix(i.Path, "/sys"):
					kind = "sysfs"
				}
			} else if strings.HasPrefix(i.Path, "/dev") || strings.HasPrefix(i.Path, "/run") {
				kind, total = "tmpfs", 264_000_000
			}
			if format != "" {
				_, err := strings.NewReplacer("%T", kind, "%n", n, "%s", "4096", "%S", "4096", "%b", strconv.FormatInt(total, 10), "%f", strconv.FormatInt(total*7/10, 10),
					"%a", strconv.FormatInt(total*65/100, 10), "%l", "255").WriteString(o.b, format)
				o.ok = o.ok && err == nil
				o.s(end)
				continue
			}
			o.f("  File: \"%s\"\n    ID: %s Namelen: 255     Type: %s\nBlock size: 4096       Fundamental block size: 4096\nBlocks: Total: %-10d Free: %-10d Available: %d\nInodes: Total: %-10d Free: %d\n",
				n, seed.Hex("fsid"+kind, 16), kind, total, total*7/10, total*65/100, total/4, total/4*98/100)
			continue
		}
		if f.has("t") {
			format = "%n %s %b %f %u %g %D %i %h %t %T %X %Y %Z %W %o"
		}
		if format != "" {
			if err := statFormat(o, p, format, end == "", i, n, names); err != nil {
				return errf(p, "%s", err)
			}
			o.s(end)
			continue
		}
		show := n
		if i.Mode&fs.ModeSymlink != 0 {
			show += " -> " + i.Target
		}
		dev := ""
		if i.Mode&fs.ModeDevice != 0 {
			a, b := device(i)
			dev = fmt.Sprintf("     Device type: %d,%d", a, b)
		}
		at := func(t time.Time) string { return t.In(now(p).Location()).Format(statTime) }
		birth := at(i.Born())
		if pseudo(i.Path) {
			birth = "-"
		}
		o.f("  File: %s\n  Size: %-10d\tBlocks: %-10d IO Block: %-6d %s\nDevice: %s\tInode: %-11d Links: %d%s\n", show, i.Len(), i.Blocks(), ioBlock(i), describe(i),
			statDev(i), i.Ino, p.FS.Links(i), dev)
		o.f("Access: (%04o/%s)  Uid: (%5d/%8s)   Gid: (%5d/%8s)\n", octal(i.Mode), modeString(i.Mode), i.UID, unknown(names.user(i.UID), i.UID), i.GID, unknown(names.group(i.GID), i.GID))
		o.f("Access: %s\nModify: %s\nChange: %s\n Birth: %s\n", at(i.Accessed()), at(i.MTime), at(i.Changed()), birth)
	}
	return status
}

// unknown is a user or group name for stat, which does not fall back on the number.
func unknown(name string, id int) string {
	if name == strconv.Itoa(id) {
		return "UNKNOWN"
	}
	return name
}

func ioBlock(i vfs.Info) int {
	if pseudo(i.Path) {
		return 1024
	}
	return 4096
}

func statDev(i vfs.Info) string {
	switch {
	case strings.HasPrefix(i.Path, "/proc"):
		return "0,22"
	case strings.HasPrefix(i.Path, "/sys"):
		return "0,21"
	case strings.HasPrefix(i.Path, "/dev/shm"):
		return "0,26"
	case strings.HasPrefix(i.Path, "/dev"):
		return "0,5"
	case strings.HasPrefix(i.Path, "/run"):
		return "0,25"
	case strings.HasPrefix(i.Path, "/raid"):
		return "9,1"
	}
	return "9,0"
}

// hexDigits is how many of the first n bytes of s are hexadecimal digits.
func hexDigits(s string, n int) int {
	s = s[:min(n, len(s))]
	return len(s) - len(strings.TrimLeft(s, "0123456789abcdefABCDEF"))
}

// padded is a number in the width of a conversion, filled with zeros if it asks for them.
func padded(spec cfmt.Spec, v string) string {
	if !strings.Contains(spec.Flags, "0") || strings.Contains(spec.Flags, "-") {
		spec.Prec = -1
		return spec.Str(v)
	}
	sign := ""
	if strings.HasPrefix(v, "-") {
		sign, v = "-", v[1:]
	}
	return sign + strings.Repeat("0", max(0, spec.Width-len(sign)-len(v))) + v
}

// seconds is a time since 1970 to prec places, rounded down.
func seconds(t time.Time, prec int) string {
	sec, nsec, sign := t.Unix(), int64(t.Nanosecond()), ""
	if prec <= 0 {
		return strconv.FormatInt(sec, 10)
	}
	unit := int64(1)
	for range max(0, 9-prec) {
		unit *= 10
	}
	nsec -= nsec % unit
	if sec < 0 {
		if sign, sec = "-", -sec; nsec > 0 {
			sec, nsec = sec-1, 1e9-nsec
		}
	}
	return fmt.Sprintf("%s%d.%s%s", sign, sec, fmt.Sprintf("%09d", nsec)[:min(prec, 9)], strings.Repeat("0", max(0, prec-9)))
}

// statFormat writes as it goes, as the real one does: a format of names is many times longer when it is written out.
func statFormat(o *out, p *shell.Proc, f string, escapes bool, i vfs.Info, name string, names *ids) error {
	major, minor := 0, 0
	if i.Mode&fs.ModeDevice != 0 {
		major, minor = device(i)
	}
	for n := 0; n < len(f) && o.ok; n++ {
		if escapes && f[n] == '\\' && n+1 < len(f) {
			c, k := trChar(f[n:])
			if f[n+1] == 'e' {
				c, k = 27, 2
			} else if m := hexDigits(f[n+2:], 2); f[n+1] == 'x' && m > 0 {
				v, _ := strconv.ParseUint(f[n+2:n+2+m], 16, 8)
				c, k = byte(v), 2+m
			}
			o.w([]byte{c})
			n += k - 1
			continue
		}
		if f[n] != '%' || n+1 == len(f) {
			o.s(f[n : n+1])
			continue
		}
		k := n + 1 // cfmt would take the h of %h for C's short
		for k < len(f) && strings.IndexByte("-+ #0123456789.'", f[k]) >= 0 {
			k++
		}
		if k == len(f) {
			o.s("%")
			continue
		}
		if f[k] == '%' && k > n+1 {
			return errors.New(curly(f[n:k+1]) + ": invalid directive")
		}
		spec, _ := cfmt.Parse(f[n+1:k] + "s")
		spec.Verb = f[k]
		n = k
		at := i.MTime
		switch spec.Verb {
		case 'x', 'X':
			at = i.Accessed()
		case 'z', 'Z':
			at = i.Changed()
		case 'w', 'W':
			if at = i.Born(); pseudo(i.Path) {
				at = time.Unix(0, 0)
			}
		}
		at = at.In(now(p).Location())
		v := ""
		switch spec.Verb {
		case '%':
			v = "%"
		case 'a':
			v = strconv.FormatUint(uint64(octal(i.Mode)), 8)
		case 'A':
			v = modeString(i.Mode)
		case 'b':
			v = strconv.FormatInt(i.Blocks(), 10)
		case 'B':
			v = "512"
		case 'C':
			v = "?"
		case 'd':
			v = strconv.Itoa(2304)
		case 'D':
			v = "900"
		case 'f':
			kind := map[byte]uint32{'d': 0o040000, 'l': 0o120000, 'c': 0o020000, 'b': 0o060000, 'p': 0o010000, 's': 0o140000, '-': 0o100000}[modeString(i.Mode)[0]]
			v = strconv.FormatUint(uint64(kind|octal(i.Mode)), 16)
		case 'F':
			v = describe(i)
		case 'g':
			v = strconv.Itoa(i.GID)
		case 'G':
			v = unknown(names.group(i.GID), i.GID)
		case 'h':
			v = strconv.Itoa(p.FS.Links(i))
		case 'i':
			v = strconv.FormatUint(i.Ino, 10)
		case 'm':
			v = "/"
		case 'n':
			v = name
		case 'N':
			if v = quote(name); i.Mode&fs.ModeSymlink != 0 {
				v += " -> " + quote(i.Target)
			}
		case 'o':
			v = strconv.Itoa(ioBlock(i))
		case 's':
			v = strconv.FormatInt(i.Len(), 10)
		case 't':
			v = strconv.FormatInt(int64(major), 16)
		case 'T':
			v = strconv.FormatInt(int64(minor), 16)
		case 'u':
			v = strconv.Itoa(i.UID)
		case 'U':
			v = unknown(names.user(i.UID), i.UID)
		case 'w', 'x', 'y', 'z':
			if v = at.Format(statTime); spec.Verb == 'w' && pseudo(i.Path) {
				v = "-"
			}
		case 'W', 'X', 'Y', 'Z':
			prec := spec.Prec
			if f[k-1] == '.' {
				prec = 9
			}
			o.s(padded(spec, seconds(at, prec)))
			continue
		default:
			v = "?"
		}
		if strings.IndexByte("abBdDfghiostTu", spec.Verb) < 0 {
			o.s(spec.Str(v))
			continue
		}
		v = strings.Repeat("0", max(0, spec.Prec-len(v))) + v
		if strings.Contains(spec.Flags, "#") {
			switch spec.Verb {
			case 'a':
				v = "0" + v
			case 'f', 't', 'T', 'D':
				v = "0x" + v
			}
		}
		o.s(padded(spec, v))
	}
	return nil
}

type busyKey struct{}

// isBusybox reports whether the command runs as a busybox applet, whose messages differ.
func isBusybox(ctx context.Context) bool { return ctx.Value(busyKey{}) != nil }

// quit ends a stream when ctx does.
type quit struct {
	ctx context.Context
	r   io.Reader
}

func (q *quit) Read(b []byte) (int, error) {
	if q.ctx.Err() != nil {
		return 0, io.EOF
	}
	return q.r.Read(b)
}
