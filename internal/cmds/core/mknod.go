package core

import (
	"context"
	"io/fs"
	"strconv"

	"github.com/the-it-dept/honeypot/internal/shell"
)

func init() {
	bin(mkfifo, "mkfifo")
	bin(mknod, "mknod")
}

// nodeMode is what -m asks for, or what a new special file has without it.
func nodeMode(p *shell.Proc, f *flags) (mode fs.FileMode, exact, ok bool) {
	mode = 0o666 &^ umask(p)
	v := f.get("m", "")
	if v == "" {
		return mode, false, true
	}
	m, ok := parseMode(v, 0o666, false, umask(p))
	if !ok {
		errf(p, "invalid mode")
		return 0, true, false
	}
	if m > 0o777 {
		errf(p, "mode must specify only file permission bits")
		return 0, true, false
	}
	return fromOctal(m), true, true
}

func mkfifo(_ context.Context, p *shell.Proc) int {
	f, st := parse(p, "m:,mode Z ,context?", 1)
	if f == nil {
		return st
	}
	if !operands(p, f, 1, -1) {
		return 1
	}
	mode, exact, ok := nodeMode(p, f)
	if !ok {
		return 1
	}
	status := 0
	for _, n := range f.args {
		if err := p.FS.Mknod(loc(p, n), fs.ModeNamedPipe|mode, 0, 0); err != nil {
			status = errf(p, "cannot create fifo %s: %s", quote(n), errno(err))
		} else if exact {
			_ = p.FS.Chmod(loc(p, n), mode)
		}
	}
	return status
}

func mknod(_ context.Context, p *shell.Proc) int {
	f, st := parse(p, "m:,mode Z ,context?", 1)
	if f == nil {
		return st
	}
	mode, exact, ok := nodeMode(p, f)
	if !ok {
		return 1
	}
	a := f.args
	want := 4
	if len(a) > 1 && a[1] == "p" {
		want = 2
	}
	switch {
	case len(a) == 0:
		errf(p, "missing operand")
		return mistake(p, 1)
	case len(a) < want:
		if errf(p, "missing operand after %s", curly(a[len(a)-1])); len(a) == 2 {
			warn(p, "Special files require major and minor device numbers.")
		}
		return mistake(p, 1)
	case len(a) > want:
		if errf(p, "extra operand %s", curly(a[want])); want == 2 && len(a) == 4 {
			warn(p, "Fifos do not have major and minor device numbers.")
		}
		return mistake(p, 1)
	}
	major, minor := 0, 0
	kind := fs.ModeNamedPipe
	switch a[1] {
	case "p":
	case "b", "c", "u":
		if kind = fs.ModeDevice; a[1] != "b" {
			kind |= fs.ModeCharDevice
		}
		for i, to := range []*int{&major, &minor} {
			n, err := strconv.ParseUint(a[2+i], 0, 12+8*i)
			if err != nil {
				return errf(p, "invalid %s device number %s", []string{"major", "minor"}[i], curly(a[2+i]))
			}
			*to = int(n) //nolint:gosec // 20 bits at most
		}
	default:
		errf(p, "invalid device type %s", curly(a[1]))
		return mistake(p, 1)
	}
	if err := p.FS.Mknod(loc(p, a[0]), kind|mode, major, minor); err != nil {
		return errf(p, "%s: %s", quoteName(a[0]), errno(err))
	}
	if exact {
		_ = p.FS.Chmod(loc(p, a[0]), mode)
	}
	return 0
}
