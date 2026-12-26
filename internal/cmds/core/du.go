package core

import (
	"context"
	"io/fs"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/cmds/core/cfmt"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
	container "github.com/the-it-dept/honeypot/internal/world/box"
)

func init() { bin(du, "du") }

// blockSize is the unit sizes are shown in. A base of 1000 or 1024 is for sizes with the unit that suits them.
type blockSize struct {
	unit   int64
	suffix string
	base   int64
}

// parseBlock reads the argument of --block-size: 4096, M, 1K, MB, human-readable or si.
func parseBlock(s string) (b blockSize, ok bool) {
	s = strings.TrimPrefix(s, "'")
	switch {
	case s != "" && strings.HasPrefix("human-readable", s):
		return blockSize{base: 1024}, true
	case s == "si":
		return blockSize{base: 1000}, true
	}
	n, ok := size(s)
	if !ok || n < 1 {
		return b, false
	}
	b.unit = n
	if s[0] < '0' || s[0] > '9' { // a unit without a number is shown
		if b.suffix = s; s == "KB" {
			b.suffix = "kB"
		}
	}
	return b, true
}

// show is n bytes in the unit, always rounded up.
func (b blockSize) show(n int64) string {
	switch b.base {
	case 0:
		return strconv.FormatInt(n/b.unit+min(1, n%b.unit), 10) + b.suffix
	case 1024:
		return human(n)
	}
	if n < 1000 {
		return strconv.FormatInt(n, 10)
	}
	f, u := float64(n), -1
	for ; f >= 1000 && u < 5; u++ {
		f /= 1000
	}
	if t := int64(math.Ceil(f*10 - 1e-9)); t < 100 {
		return strconv.FormatInt(t/10, 10) + "." + strconv.FormatInt(t%10, 10) + "kMGTPE"[u:u+1]
	}
	if c := int64(math.Ceil(f - 1e-9)); c < 1000 || u == 5 {
		return strconv.FormatInt(c, 10) + "kMGTPE"[u:u+1]
	}
	return "1.0" + "kMGTPE"[u+1:u+2]
}

// timeStyle is the strftime format of --time-style.
func timeStyle(p *shell.Proc, f *flags, def string) (string, bool) {
	v := f.get("time-style", def)
	if s, ok := strings.CutPrefix(v, "+"); ok {
		return s, true
	}
	v, ok := argMatch(p, "time style", v, [][]string{{"full-iso"}, {"long-iso"}, {"iso"}})
	return map[string]string{"full-iso": "%Y-%m-%d %H:%M:%S.%N %z", "long-iso": "%Y-%m-%d %H:%M", "iso": "%Y-%m-%d"}[v], ok
}

func du(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "a,all b,bytes c,total h,human-readable k m s,summarize S,separate-dirs x,one-file-system d:,max-depth L,dereference D,dereference-args H P,no-dereference l,count-links 0,null B:,block-size "+
		",si ,apparent-size ,exclude: X:,exclude-from t:,threshold ,time? ,time-style: ,files0-from: ,inodes", 1)
	if f == nil {
		return st
	}
	unit := blockSize{unit: 1024}
	for _, k := range []string{"DU_BLOCK_SIZE", "BLOCK_SIZE", "BLOCKSIZE"} {
		if v := p.Getenv(k); v != "" {
			if b, ok := parseBlock(v); ok {
				unit = b
			}
			break
		}
	}
	if p.Getenv("POSIXLY_CORRECT") != "" {
		unit = blockSize{unit: 512}
	}
	depth, bad := 1<<30, false
	threshold, least := int64(0), true
	exclude := f.all("exclude")
	for _, x := range f.seq {
		switch x.key {
		case "b":
			unit = blockSize{unit: 1}
		case "k":
			unit = blockSize{unit: 1024}
		case "m":
			unit = blockSize{unit: 1 << 20}
		case "h":
			unit = blockSize{base: 1024}
		case "si":
			unit = blockSize{base: 1000}
		case "B":
			b, ok := parseBlock(x.val)
			if !ok {
				long := slices.ContainsFunc(p.Args, func(a string) bool { return strings.HasPrefix(a, "--b") })
				return errf(p, "invalid %s argument %s", map[bool]string{true: "--block-size", false: "-B"}[long], quote(x.val))
			}
			unit = b
		case "d":
			n, err := strconv.Atoi(x.val)
			if err != nil {
				errf(p, "invalid maximum depth %s", curly(x.val))
				bad = true
			}
			if depth = n; n < 0 { // as unsigned
				depth = 1 << 30
			}
		case "t":
			v, minus := strings.CutPrefix(x.val, "-")
			n, ok := size(v)
			if !ok || minus && n == 0 {
				return errf(p, "invalid -t argument %s", quote(x.val))
			}
			threshold, least = n, !minus
		case "X":
			l, st := readAllLines(ctx, p, []string{x.val}, '\n')
			bad = bad || st != 0
			for _, s := range l {
				if s != "" {
					exclude = append(exclude, s)
				}
			}
		}
	}
	when, ok := choice(p, f, "time", "--time", "atime,access,use ctime,status")
	if !ok {
		return 1
	}
	style, ok := timeStyle(p, f, "long-iso")
	switch {
	case !ok:
		return 1
	case bad:
		return mistake(p, 1)
	case f.has("s") && f.has("a"):
		errf(p, "cannot both summarize and show all entries")
		return mistake(p, 1)
	case f.has("s") && f.has("d") && depth > 0:
		errf(p, "warning: summarizing conflicts with --max-depth=%d", depth)
		return mistake(p, 1)
	case f.has("s") && f.has("d"):
		errf(p, "warning: summarizing is the same as using --max-depth=0")
	}
	if f.has("s") {
		depth = 0
	}
	names := f.args
	status := 0
	if v := f.get("files0-from", ""); f.has("files0-from") {
		if len(names) > 0 {
			errf(p, "extra operand %s\nfile operands cannot be combined with --files0-from", curly(names[0]))
			return mistake(p, 1)
		}
		r, err := open(ctx, p, v)
		if err != nil {
			return errf(p, "cannot open %s for reading: %s", quote(v), errno(err))
		}
		b, _ := slurp(ctx, r)
		l := strings.Split(strings.TrimSuffix(string(b), "\x00"), "\x00")
		if len(b) == 0 {
			l = nil
		}
		for i, n := range l {
			if n == "" {
				status = errf(p, "%s:%d: invalid zero-length file name", quoteName(v), i+1)
				continue
			}
			names = append(names, n)
		}
	} else if len(names) == 0 {
		names = []string{"."}
	}

	o := stdout(p)
	defer o.flush()
	end := "\n"
	if f.has("0") {
		end = "\x00"
	}
	zone := now(p).Location()
	show := func(n int64, at time.Time, name string) {
		if least && n < threshold || !least && n > threshold {
			return
		}
		if f.has("inodes") {
			o.s(blockSize{unit: 1}.show(n))
		} else {
			o.s(unit.show(n))
		}
		if o.s("\t"); f.has("time") {
			o.s(cfmt.Time(style, at.In(zone)), "\t")
		}
		o.s(name, end)
	}
	weigh := func(i vfs.Info) int64 {
		switch {
		case f.has("inodes"):
			return 1
		case f.has("b", "apparent-size"):
			return i.Len()
		}
		return i.Blocks() * 512
	}
	stamp := func(i vfs.Info) time.Time {
		switch when {
		case "atime":
			return i.ATime.Time()
		case "ctime":
			return i.CTime.Time()
		}
		return i.MTime
	}
	excluded := func(name string) bool {
		for {
			if anyMatch(exclude, name) {
				return true
			}
			i := strings.IndexByte(name, '/')
			if i < 0 || len(exclude) == 0 {
				return false
			}
			name = name[i+1:]
		}
	}
	type inode struct {
		in string
		no uint64
	}
	seen := map[inode]bool{} // what is counted once
	left := maxWalk
	var visit func(i vfs.Info, name string, d int, top string) (n int64, at time.Time)
	host := container.Of(p.Deps) == nil
	device := func(at string) string { // the share is none that the file system knows of
		if share := world.SharedDir(p.Deps.Machine); host && (at == share || strings.HasPrefix(at, share+"/")) {
			return share
		}
		return vfs.Mount(at)
	}
	unlisted := map[string]int64{}
	if host && !f.has("inodes") {
		unlisted = world.Unlisted(p.Deps.Machine)
	}
	visit = func(i vfs.Info, name string, d int, top string) (n int64, at time.Time) {
		if left--; left < 0 || ctx.Err() != nil || !o.ok || d > 256 || excluded(name) {
			return 0, at
		}
		if f.has("L") && i.Mode&fs.ModeSymlink != 0 {
			if t, err := p.FS.Stat(i.Path); err == nil {
				i = t
			}
		}
		if !f.has("l") && (len(names) > 1 || i.Mode.IsDir() || p.FS.Links(i) > 1 || f.has("L")) {
			if key := (inode{vfs.Mount(i.Path), i.Ino}); seen[key] {
				return 0, at
			} else if len(seen) < maxWalk {
				seen[key] = true
			}
		}
		if f.has("x") && d > 0 && device(i.Path) != device(top) {
			return 0, at
		}
		n, at = weigh(i)+unlisted[i.Path], stamp(i)
		all := n
		if i.Mode.IsDir() {
			l, err := listDir(p.FS, i.Path)
			if err != nil {
				status = errf(p, "cannot read directory %s: %s", quote(name), errno(err))
			}
			for _, k := range l {
				more, t := visit(k, strings.TrimSuffix(name, "/")+"/"+k.Name, d+1, top)
				if all += more; !k.Mode.IsDir() || !f.has("S") {
					n += more
				}
				if t.After(at) {
					at = t
				}
			}
		}
		if d == 0 || (i.Mode.IsDir() || f.has("a")) && d <= depth {
			show(n, at, name)
		}
		return all, at
	}
	var total int64
	var last time.Time
	for _, n := range names {
		if n == "" {
			status = errf(p, "invalid zero-length file name")
			continue
		}
		stat := p.FS.Lstat
		if f.has("L", "D", "H") {
			stat = p.FS.Stat
		}
		i, err := stat(loc(p, n))
		if err != nil {
			status = errf(p, "cannot access %s: %s", quote(n), errno(err))
			continue
		}
		size, at := visit(i, n, 0, i.Path)
		if total += size; at.After(last) {
			last = at
		}
	}
	if f.has("c") {
		show(total, last, "total")
	}
	return status
}
