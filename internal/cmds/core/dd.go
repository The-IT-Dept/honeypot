package core

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/the-it-dept/honeypot/internal/cmds/core/cfmt"
	"github.com/the-it-dept/honeypot/internal/shell"
)

var (
	ddConv  = strings.Fields("ascii ebcdic ibm block unblock lcase ucase sparse swab sync excl nocreat notrunc noerror fdatasync fsync")
	ddFlag  = strings.Fields("append binary cio direct directory dsync noatime nocache noctty nofollow nolinks nonblock sync text fullblock count_bytes skip_bytes seek_bytes")
	ddLevel = strings.Fields("none noxfer progress")
	// ddApart are the conversions that exclude one another.
	ddApart = [][]string{{"ascii", "ebcdic", "ibm"}, {"block", "unblock"}, {"lcase", "ucase"}, {"excl", "nocreat"}}
)

// ddNumber reads a size: 4k, 2x1M, or 100B where bytes are meant even for a count of blocks.
func ddNumber(v string) (n int64, exact, big, ok bool) {
	n = 1
	parts := strings.Split(v, "x")
	for i, x := range parts {
		if i == len(parts)-1 && len(x) > 1 && x[len(x)-1] == 'B' && x[len(x)-2] >= '0' && x[len(x)-2] <= '9' {
			x, exact = x[:len(x)-1], true
		}
		m, good := size(x)
		if !good {
			return 0, false, false, false
		}
		if m == math.MaxInt64 || m > 0 && n > math.MaxInt64/m {
			big = true
			continue
		}
		n *= m
	}
	return n, exact, big, true
}

// ddOut applies the conversions and keeps count of what goes out.
type ddOut struct {
	w         io.Writer
	conv      map[string]bool
	cbs       int64
	col       int64 // of the current line, for block and unblock
	space     int64 // spaces held back by unblock
	odd       int   // the byte swab carries over, or -1
	n         int64
	truncated int64
	err       error
}

func (d *ddOut) put(b []byte) {
	if d.err == nil && len(b) > 0 {
		var n int
		n, d.err = d.w.Write(b)
		d.n += int64(n)
	}
}

// fill writes n times the byte c.
func (d *ddOut) fill(c byte, n int64) {
	b := make([]byte, max(0, min(n, 32<<10)))
	for i := range b {
		b[i] = c
	}
	for ; n > 0 && d.err == nil; n -= int64(len(b)) {
		b = b[:min(int64(len(b)), n)]
		d.put(b)
	}
}

func (d *ddOut) write(b []byte) {
	if d.conv["swab"] {
		if d.odd >= 0 {
			b = append([]byte{byte(d.odd)}, b...)
			d.odd = -1
		} else {
			b = slices.Clone(b)
		}
		if len(b)%2 == 1 {
			d.odd = int(b[len(b)-1])
			b = b[:len(b)-1]
		}
		for i := 0; i+1 < len(b); i += 2 {
			b[i], b[i+1] = b[i+1], b[i]
		}
	}
	d.pass(b)
}

func (d *ddOut) pass(b []byte) {
	up, low := d.conv["ucase"], d.conv["lcase"]
	if up || low {
		b = slices.Clone(b)
		for i, c := range b {
			if up && c >= 'a' && c <= 'z' || low && c >= 'A' && c <= 'Z' {
				b[i] ^= 0x20
			}
		}
	}
	switch {
	case d.cbs > 0 && d.conv["block"]:
		var o []byte
		for _, c := range b {
			if c == '\n' {
				d.put(o)
				o = o[:0]
				d.fill(' ', d.cbs-d.col)
				d.col = 0
				continue
			}
			if d.col++; d.col <= d.cbs {
				o = append(o, c)
			} else if d.col == d.cbs+1 {
				d.truncated++
			}
		}
		d.put(o)
	case d.cbs > 0 && d.conv["unblock"]:
		for _, c := range b {
			if d.col == d.cbs {
				d.put([]byte{'\n'})
				d.col, d.space = 0, 0
			}
			if d.col++; c == ' ' {
				d.space++
				continue
			}
			d.fill(' ', d.space)
			d.space = 0
			d.put([]byte{c})
		}
	default:
		d.put(b)
	}
}

func (d *ddOut) end() {
	if d.odd >= 0 {
		d.pass([]byte{byte(d.odd)})
	}
	if d.col > 0 && d.cbs > 0 {
		if d.conv["block"] {
			d.fill(' ', d.cbs-d.col)
		} else {
			d.put([]byte{'\n'})
		}
	}
}

// dd copies in blocks and says how many.
func dd(ctx context.Context, p *shell.Proc) int {
	if len(p.Args) > 0 && (p.Args[0] == "--help" || p.Args[0] == "--version") {
		_, st := parse(p, "", 1)
		return st
	}
	try := func(format string, a ...any) int {
		errf(p, format, a...)
		warn(p, "Try '%s --help' for more information.", p.Name)
		return 1
	}
	in, out := "", ""
	hasIn, hasOut, same := false, false, false
	num := map[string]int64{"ibs": 512, "obs": 512, "count": -1}
	inBytes := map[string]bool{}
	level := ""
	conv, iflag, oflag := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, a := range p.Args {
		if a == "--" {
			continue
		}
		k, v, ok := strings.Cut(a, "=")
		if len(a) > 1 && a[0] == '-' {
			if strings.HasPrefix(a, "--") {
				return try("unrecognized option '%s'", a)
			}
			return try("invalid option -- '%c'", a[1])
		}
		list := func(what string, known []string, set map[string]bool) int {
			for _, x := range strings.Split(v, ",") {
				if !slices.Contains(known, x) {
					return try("invalid %s: %s", what, curly(x))
				}
				set[x] = true
			}
			return 0
		}
		st := 0
		switch {
		case !ok:
			return try("unrecognized operand '%s'", a)
		case k == "if":
			in, hasIn = v, true
		case k == "of":
			out, hasOut = v, true
		case k == "status":
			if level = v; !slices.Contains(ddLevel, v) {
				return try("invalid status level: %s", curly(v))
			}
		case k == "conv":
			st = list("conversion", ddConv, conv)
		case k == "iflag":
			st = list("input flag", ddFlag, iflag)
		case k == "oflag":
			st = list("output flag", ddFlag, oflag)
		case slices.Contains(strings.Fields("bs ibs obs cbs count skip iseek seek oseek"), k):
			if strings.HasPrefix(v, "0x") {
				warn(p, "%s: warning: ‘0x’ is a zero multiplier; use ‘00x’ if that is intended", p.Name)
			}
			n, exact, big, good := ddNumber(v)
			switch {
			case !good || n == 0 && strings.HasSuffix(k, "bs"):
				return errf(p, "invalid number: '%s'", v)
			case big:
				return errf(p, "invalid number: '%s': Value too large for defined data type", v)
			}
			k = strings.Replace(k, "seek", "skip", map[bool]int{true: 1}[k == "iseek"])
			k = strings.TrimPrefix(strings.TrimPrefix(k, "o"), "i")
			switch k {
			case "bs":
				switch a[0] {
				case 'i':
					num["ibs"] = n
				case 'o':
					num["obs"] = n
				default:
					num["bs"] = n
				}
			default:
				num[k], inBytes[k] = n, exact
			}
		default:
			return try("unrecognized operand '%s'", a)
		}
		if st != 0 {
			return st
		}
	}
	for _, l := range ddApart {
		var on []string
		for _, x := range l {
			if conv[x] {
				on = append(on, x)
			}
		}
		if len(on) > 1 && (l[0] != "block" || num["cbs"] != 0) {
			return errf(p, "cannot combine %s and %s", on[0], on[1])
		}
	}
	if n := num["bs"]; n > 0 {
		num["ibs"], num["obs"] = n, n
		same = !conv["sync"] && !conv["block"] && !conv["unblock"] && !conv["swab"] && !conv["ucase"] && !conv["lcase"]
	}
	ibs, obs := num["ibs"], num["obs"]
	times := func(n, bs int64, exact bool) int64 {
		if exact || n <= 0 {
			return n
		}
		return min(n, math.MaxInt64/bs) * bs
	}
	limit := times(num["count"], ibs, inBytes["count"] || iflag["count_bytes"])
	skip := times(num["skip"], ibs, inBytes["skip"] || iflag["skip_bytes"])
	seek := times(num["seek"], obs, inBytes["seek"] || oflag["seek_bytes"])
	if (ibs > 1<<31 || obs > 1<<31) && limit != 0 {
		return errf(p, "memory exhausted by input buffer of size %d bytes (%s)", ibs, human(ibs)+"iB")
	}

	start := time.Now()
	busy := isBusybox(ctx)
	report := func(inFull, inPart, outFull, outPart, truncated, n int64, took float64) {
		if level == "none" {
			return
		}
		warn(p, "%d+%d records in\n%d+%d records out", inFull, inPart, outFull, outPart)
		if truncated == 1 {
			warn(p, "1 truncated record")
		} else if truncated > 0 {
			warn(p, "%d truncated records", truncated)
		}
		if level != "noxfer" && !busy { // Ubuntu's busybox leaves this line out
			warn(p, "%s", ddStats(n, took))
		}
	}
	fail := func(what, name string, err error) int {
		if busy && what == "failed to open" {
			return errf(p, "can't open '%s': %s", name, errno(err))
		}
		return errf(p, "%s %s: %s", what, quote(name), errno(err))
	}

	// The input is opened first, then the output, which is emptied at that moment.
	r, src := p.Stdin, ""
	var readErr error
	if hasIn {
		src = loc(p, in)
		if i, err := p.FS.Lstat(src); err == nil && iflag["nofollow"] && i.Mode&fs.ModeSymlink != 0 {
			return fail("failed to open", in, syscall.ELOOP)
		}
		if in == "" {
			return fail("failed to open", in, syscall.ENOENT)
		}
		if isDir(p, in) {
			r, readErr = strings.NewReader(""), syscall.EISDIR
		} else {
			f, err := openFile(ctx, p, in)
			if err != nil {
				return fail("failed to open", in, err)
			}
			r = f
		}
	}
	outName := loc(p, out)
	sink := hasOut && outName != "/dev/stdout"
	keepOld := conv["notrunc"]
	if sink {
		i, err := p.FS.Stat(outName)
		switch {
		case out == "":
			err = syscall.ENOENT
		case err == nil && conv["excl"]:
			err = syscall.EEXIST
		case err == nil && i.Mode.IsDir():
			err = syscall.EISDIR
		case isNotExist(err) && !conv["nocreat"]:
			err = nil
		}
		if err != nil {
			return fail("failed to open", out, err)
		}
		if i.Node != nil && i.Mode.IsRegular() && src == outName && !keepOld {
			r = strings.NewReader("")
		}
	}

	// Filling a file or /dev/null from an endless device is a disk or memory test: it takes the time it should,
	// without moving the bytes.
	if sink && (src == "/dev/zero" || src == "/dev/urandom" || src == "/dev/random") && seek == 0 && !keepOld && !oflag["append"] {
		return ddEndless(ctx, p, src, outName, out, limit, level == "progress", func(n int64, took float64) {
			part := func(bs int64) int64 { return min(1, n%bs) }
			report(n/ibs, part(ibs), n/obs, part(obs), 0, n, took)
		})
	}

	r = &quit{ctx, r}
	if skip > 0 {
		if n := passOver(r, skip); n < skip && readErr == nil {
			name := quote("standard input")
			if hasIn {
				name = quoteName(in)
			}
			errf(p, "%s: cannot skip to specified offset", name)
		}
	}
	if d, ok := bigFile(r); ok && sink && len(conv) == b2i(conv["notrunc"])+b2i(conv["fsync"])+b2i(conv["fdatasync"])+b2i(conv["sparse"]) && readErr == nil {
		n := d.left()
		if limit >= 0 {
			n = min(n, limit)
		}
		if st, done := ddPieces(ctx, p, d, n, seek, outName, out, conv["notrunc"], oflag["append"], func(n int64, took float64) {
			part := func(bs int64) int64 { return min(1, n%bs) }
			report(n/ibs, part(ibs), n/obs, part(obs), 0, n, took)
		}, fail); done {
			return st
		}
	}
	var file bytes.Buffer
	w := &ddOut{w: p.Stdout, conv: conv, cbs: num["cbs"], odd: -1}
	if sink {
		w.w = &bounded{ctx, &file}
	}
	if outName == "/dev/null" { // reading a disk or a large file to see how fast it is
		w.w = io.Discard
	}
	// Small blocks are read many at a time; a block larger than the buffer in several pieces.
	const room = 256 << 10
	buf := make([]byte, room)
	if ibs < room {
		buf = buf[:room/ibs*ibs]
	}
	var full, part int64
	whole, want := hasIn || iflag["fullblock"], max(ibs, int64(len(buf)))
	for left := limit; left != 0 && w.err == nil && ctx.Err() == nil; {
		var got int64
		ended := false
		for got == 0 || got < want && whole || got < ibs && got%int64(len(buf)) == 0 {
			b := buf
			if got < want {
				b = b[:min(int64(len(b)), want-got)]
			}
			if limit > 0 {
				b = b[:min(int64(len(b)), left)]
			}
			if len(b) == 0 {
				break
			}
			n, err := r.Read(b)
			got += int64(n)
			if limit > 0 {
				left -= int64(n)
			}
			w.write(b[:n])
			if ended = err != nil; ended {
				if err != io.EOF && readErr == nil && !errors.Is(err, context.Canceled) {
					readErr = err
				}
				break
			}
		}
		full += got / ibs
		if n := got % ibs; n > 0 {
			part++
			if conv["sync"] {
				w.fill(map[bool]byte{true: ' '}[conv["block"] || conv["unblock"]], ibs-n)
			}
			if limit > 0 && !inBytes["count"] && !iflag["count_bytes"] {
				left -= ibs - n // a short block counts as one
				left = max(left, 0)
			}
		}
		if ended {
			break
		}
	}
	w.end()
	status := 0
	if readErr != nil {
		status = errf(p, "error reading %s: %s", quote(or(in, "standard input")), errno(readErr))
	}
	if w.err != nil {
		if ctx.Err() == nil {
			errf(p, "error writing %s: %s", quote(or(out, "standard output")), errno(w.err))
		}
		return 1
	}
	if sink {
		if err := ddStore(p, out, file.Bytes(), seek, conv["notrunc"], oflag["append"]); err != nil {
			if errors.Is(err, syscall.ENOSPC) || errors.Is(err, errTooMuch) {
				return fail("error writing", out, err)
			}
			return fail("failed to open", out, err)
		}
	}
	outFull, outPart := w.n/obs, min(1, w.n%obs)
	if same {
		outFull, outPart = full, part
	}
	report(full, part, outFull, outPart, w.truncated, w.n, time.Since(start).Seconds())
	return status
}

// ddStore puts what was copied in its place in the output file.
func ddStore(p *shell.Proc, out string, b []byte, seek int64, notrunc, appendTo bool) error {
	name := loc(p, out)
	if strings.HasPrefix(name, "/dev/") {
		return drop(p, out, b, umasked)
	}
	if len(b) == 0 && !appendTo {
		if i, err := p.FS.Stat(name); notrunc && err == nil && i.Len() >= seek {
			return nil
		}
		return p.FS.Truncate(name, seek, false, 0o666&^umask(p))
	}
	old, err := p.FS.ReadFile(name)
	if err != nil || !notrunc && seek == 0 {
		old = nil
	}
	at := seek
	if appendTo {
		at = int64(len(old))
	}
	if at > maxSlurp-int64(len(b)) {
		return syscall.ENOSPC
	}
	end := at + int64(len(b))
	data := make([]byte, max(end, int64(len(old))))
	copy(data, old)
	copy(data[at:], b)
	if !notrunc {
		data = data[:end]
	}
	return drop(p, out, data, umasked)
}

// ddPieces copies n bytes of a big file into another, or to nowhere, without moving them, in the time that takes.
func ddPieces(ctx context.Context, p *shell.Proc, d *diskFile, n, seek int64, name, out string, notrunc, appendTo bool, report func(int64, float64), fail func(what, name string, err error) int) (status int, done bool) {
	if n <= tooBig {
		return 0, false
	}
	rate := 2.3e9
	if name == "/dev/null" {
		rate = 6.1e9
	} else if strings.HasPrefix(name, "/dev/") {
		return 0, false
	}
	b, ok := d.piece(n)
	if !ok {
		return 0, false
	}
	took := float64(n)/rate + 80e-6
	if !p.Sleep(ctx, time.Duration(took*float64(time.Second))) {
		return 130, true
	}
	if name != "/dev/null" {
		old := int64(0)
		if i, err := p.FS.Stat(name); err == nil {
			old = i.Len()
		}
		switch {
		case appendTo, seek > 0 && seek == old:
			appendTo = true
		case seek > 0 || notrunc && old > n:
			return fail("error writing", out, syscall.ENOSPC), true
		}
		if err := p.FS.WriteBody(name, b, appendTo, 0o666&^umask(p)); err != nil {
			return fail("error writing", out, err), true
		}
	}
	report(n, took)
	return 0, true
}

func ddEndless(ctx context.Context, p *shell.Proc, src, name, out string, limit int64, progress bool, report func(int64, float64)) int {
	const disk = 1_600_000_000_000
	total := int64(math.MaxInt64)
	if limit >= 0 {
		total = limit
	}
	rate := 2.1e9
	if src != "/dev/zero" {
		rate = 4.1e8
	} else if name == "/dev/null" {
		rate = 1.9e10
	}
	rate *= 0.9 + float64(p.Now().UnixNano()%1000)/5000
	if name != "/dev/null" {
		b := make([]byte, min(total, 4<<20))
		if src != "/dev/zero" {
			_, _ = noise().Read(b)
		}
		err := save(p, out, b, umasked, false)
		if err == nil && total > int64(len(b)) && !strings.HasPrefix(name, "/dev/") {
			err = p.FS.Truncate(name, min(total, disk), false, 0o666&^umask(p))
		}
		if err != nil {
			return errf(p, "failed to open %s: %s", quote(out), errno(err))
		}
	}
	end := min(float64(total), disk)
	if name == "/dev/null" {
		end = float64(total)
	}
	wait := time.Duration(min(end/rate, 1e9)*float64(time.Second)) + 80*time.Microsecond
	for done := time.Duration(0); done < wait; {
		step := min(wait-done, time.Minute)
		if progress {
			step = min(step, time.Second)
		}
		if !p.Sleep(ctx, step) { // interrupted, it still says how far it came
			report(int64((done+step/2).Seconds()*rate), (done + step/2).Seconds())
			return 130
		}
		if done += step; progress && done < wait {
			s := done.Seconds()
			_, _ = io.WriteString(p.Stderr, "\r"+strings.TrimSuffix(ddStats(int64(s*rate), s), "\n"))
		}
	}
	if progress && wait > time.Second {
		_, _ = io.WriteString(p.Stderr, "\n")
	}
	if total > disk && name != "/dev/null" {
		errf(p, "error writing %s: No space left on device", quote(out))
		report(disk, disk/rate)
		return 1
	}
	report(total, float64(total)/rate+80e-6)
	return 0
}

// ddStats is dd's last line. GNU: "1048576 bytes (1.0 MB, 1.0 MiB) copied, 0.00052 s, 2.0 GB/s".
func ddStats(n int64, took float64) string {
	took = max(took, 1e-6)
	rate := float64(n) / took
	unit := func(f, k float64, suffix string, tenths float64) string {
		u := 0
		for f >= k && u < 6 {
			f /= k
			u++
		}
		if u == 0 {
			return fmt.Sprintf("%.0f B", f)
		}
		p := "kMGTPE"[u-1 : u]
		if suffix != "B" {
			p = strings.ToUpper(p)
		}
		if f < tenths {
			return fmt.Sprintf("%.1f %s%s", f, p, suffix)
		}
		return fmt.Sprintf("%.0f %s%s", f, p, suffix)
	}
	s := fmt.Sprintf("%d bytes", n)
	if n == 1 {
		s = "1 byte"
	}
	if n >= 1000 {
		s += " (" + unit(float64(n), 1000, "B", 9.95)
		if n >= 1024 {
			s += ", " + unit(float64(n), 1024, "iB", 9.95)
		} else {
			s += fmt.Sprintf(", %d B", n)
		}
		s += ")"
	}
	speed := unit(rate, 1000, "B", 99.95)
	if rate < 999.5 {
		speed = fmt.Sprintf("%.1f kB", rate/1000)
	}
	return s + " copied, " + cfmt.Spec{Prec: 6, Verb: 'g'}.Float(took) + " s, " + speed + "/s"
}
