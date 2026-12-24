package core

import (
	"archive/tar"
	"context"
	"fmt"
	"io"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/cmds/core/rx"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

const tarSpec = "c,create x,extract,get d,diff,compare ,delete t,list r,append u,update A,catenate,concatenate v,verbose z,gzip,gunzip,ungzip j,bzip2 J,xz a,auto-compress f:,file C:,directory " +
	"k,keep-old-files p,preserve-permissions,same-permissions P,absolute-names m,touch o,no-same-owner O,to-stdout h,dereference S,sparse T:,files-from X:,exclude-from " +
	"b:,blocking-factor B,read-full-records I:,use-compress-program l,check-links U,unlink-first W,verify w,interactive,confirmation ,strip-components: ,exclude: ,exclude-vcs-ignores ,wildcards ,no-wildcards ,overwrite ,same-owner ,numeric-owner ,owner: ,group: ,mode: ,mtime: " +
	",no-same-permissions ,zstd ,totals? ,checkpoint? ,checkpoint-action: ,ignore-failed-read ,warning: ,sort: ,one-file-system ,force-local ,no-recursion ,recursion ,format: ,transform:,xform " +
	",skip-old-files ,exclude-vcs ,full-time ,show-transformed-names,show-stored-names ,remove-files ,null ,no-null ,verbatim-files-from ,no-verbatim-files-from ,to-command: ,no-auto-compress ,usage " +
	",owner-map: ,group-map: ,newer: ,newer-mtime: ,after-date: ,acls ,no-acls ,xattrs ,no-xattrs ,selinux ,no-selinux ,no-overwrite-dir ,overwrite-dir ,ignore-zeros ,anchored ,no-anchored ,posix ,old-archive"

// here marks an operand that is a -C: it goes for the names after it.
const here = "\x00"

// tarArgs makes operands of tar's -C options, and ordinary options of a bundle without a dash ("xzf a.tgz").
// lacks is an option of such a bundle that has nothing for its argument.
func tarArgs(args []string) (l []string, lacks string) {
	if len(args) > 0 && args[0] != "" && args[0][0] != '-' {
		rest := args[1:]
		for _, c := range args[0] {
			o := "-" + string(c)
			if !strings.ContainsRune("fCTXbgIHKNFLV", c) {
				l = append(l, o)
				continue
			}
			if len(rest) == 0 {
				return nil, string(c)
			}
			l, rest = append(l, o, rest[0]), rest[1:]
		}
		args = append(l, rest...)
		l = nil
	}
	valued := func(name string) bool {
		for _, s := range strings.Fields(tarSpec) {
			if strings.HasSuffix(strings.Split(s, ",")[0], ":") || strings.Contains(s, ":") {
				for _, n := range strings.Split(strings.ReplaceAll(s, ":", ""), ",") {
					if n == name {
						return true
					}
				}
			}
		}
		return false
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		next := i+1 < len(args)
		switch {
		case a == "--":
			return append(l, args[i:]...), ""
		case a == "--directory" && next:
			i++
			l = append(l, here+args[i])
		case strings.HasPrefix(a, "--directory="):
			l = append(l, here+a[12:])
		case strings.HasPrefix(a, "--"):
			if l = append(l, a); next && valued(a[2:]) {
				i++
				l = append(l, args[i])
			}
		case len(a) > 1 && a[0] == '-':
			j := strings.IndexAny(a, "fCTXbgIHKNFLV")
			if j < 0 {
				l = append(l, a)
				continue
			}
			if a[j] != 'C' || j == len(a)-1 && !next {
				if l = append(l, a); j == len(a)-1 && next {
					i++
					l = append(l, args[i])
				}
				continue
			}
			if j > 1 {
				l = append(l, a[:j])
			}
			if j < len(a)-1 {
				l = append(l, here+a[j+1:])
			} else {
				i++
				l = append(l, here+args[i])
			}
		default:
			l = append(l, a)
		}
	}
	return l, ""
}

// tarName is a file to pack, and the directory it is in.
type tarName struct{ dir, name string }

// operands sorts the operands into directories and names, and reads those of -T. The directory it ends in is where
// tar unpacks. It returns false when tar can do no more.
func (t *tarrer) operands(ctx context.Context) bool {
	p := t.p
	enter := func(d string) bool {
		dir := vfs.Abs(p.Path(t.dir), d)
		if !isDir(p, dir) {
			errf(p, "%s: Cannot open: %s", d, map[bool]string{true: "Not a directory", false: "No such file or directory"}[exists(p, dir)])
			return false
		}
		t.dir = dir
		return true
	}
	var plain []string
	for _, a := range t.f.args {
		if d, ok := strings.CutPrefix(a, here); ok {
			if !enter(d) {
				return false
			}
			continue
		}
		plain = append(plain, a)
		t.names = append(t.names, tarName{t.dir, a})
	}
	for _, x := range t.f.all("X") {
		b, err := slurpFile(ctx, p, x)
		if err != nil {
			errf(p, "%s: %s", x, errno(err))
			return false
		}
		t.except = append(t.except, strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")...)
	}
	t.except = append(t.except, t.f.all("exclude")...)
	if t.f.has("exclude-vcs") {
		t.except = append(t.except, ".git", ".gitignore", ".gitmodules", ".gitattributes", ".svn", "CVS", ".hg", ".hgignore", ".bzr", "_darcs")
	}
	for _, l := range t.f.all("T") {
		b, err := slurpFile(ctx, p, l)
		if err != nil {
			errf(p, "%s: Cannot stat: %s", l, errno(err))
			return false
		}
		end := "\n"
		if t.f.has("null") {
			end = "\x00"
		}
		plainly := t.f.has("null", "verbatim-files-from")
		into := false
		for i, n := range strings.Split(strings.TrimSuffix(string(b), end), end) {
			if len(t.names) >= maxMembers {
				break
			}
			switch {
			case n == "":
			case into:
				if into = false; !enter(n) {
					return false
				}
			case !plainly && n == "-C":
				into = true
			case !plainly && strings.HasPrefix(n, "-C"):
				if !enter(strings.TrimSpace(n[2:])) {
					return false
				}
			case !plainly && strings.HasPrefix(n, "-"):
				t.fail("%s:%d: unrecognized option", l, i+1)
			default:
				plain = append(plain, n)
				t.names = append(t.names, tarName{t.dir, n})
			}
		}
	}
	t.f.args = plain
	return true
}

// changes are what the options make of each member's header.
type changes struct {
	rename       []*sedCmd
	uid, gid     int // -1 to keep them
	owner, group string
	mode         string
	at           time.Time
	byID         bool // no names for the owner, by --owner=1001
	groupByID    bool
	shown        bool // -v gives the changed names
}

// changes reads --transform, --owner, --group, --mode and --mtime.
func (t *tarrer) changes(ctx context.Context) bool {
	p, f := t.p, t.f
	c := &t.change
	c.uid, c.gid, c.shown = -1, -1, f.has("show-transformed-names")
	fatal := func(format string, a ...any) bool { errf(p, format, a...); return false }
	for _, s := range f.all("transform") {
		if s == "" {
			continue
		}
		last := strings.LastIndexByte(s, map[bool]byte{true: s[min(1, max(0, len(s)-1))], false: '/'}[len(s) > 1])
		flags := s[last+1:]
		parser := &sedParser{ere: strings.Contains(flags, "x"), marks: map[string]int{}}
		if strings.Trim(flags, "gixrRsShH0123456789") == "" {
			flags = strings.NewReplacer("x", "", "r", "", "R", "", "s", "", "S", "", "h", "", "H", "").Replace(flags)
		}
		parser.s = s[:last+1] + flags
		if len(s) > maxLine || parser.parse() != nil {
			return fatal("Invalid transform expression")
		}
		for _, x := range parser.cmds {
			if x.op != 's' || x.run || x.write != "" {
				return fatal("Invalid transform expression")
			}
			if x.re == nil { // no expression matches at the start, where sed would take the one before
				x.re, _ = rx.Compile("", rx.Basic, rx.Options{})
			}
			c.rename = append(c.rename, x)
		}
	}
	who := func(key, file string, id *int, name *string, byID *bool) bool {
		v := f.get(key, "")
		if v == "" {
			return true
		}
		n, num, both := strings.Cut(v, ":")
		if !both {
			num = n
			if strings.Trim(num, "0123456789") != "" {
				if *name = n; lookupIn(p, file, n) >= 0 {
					*id = lookupIn(p, file, n)
				}
				return true
			}
			n = ""
		}
		x, err := strconv.Atoi(strings.TrimPrefix(num, "+"))
		if err != nil || x < 0 {
			return fatal("%s: Invalid owner or group ID", num)
		}
		*id, *name, *byID = x, n, n == ""
		return true
	}
	if !who("owner", "/etc/passwd", &c.uid, &c.owner, &c.byID) || !who("group", "/etc/group", &c.gid, &c.group, &c.groupByID) {
		return false
	}
	if c.mode = f.get("mode", ""); c.mode != "" {
		if _, ok := parseMode(c.mode, 0, false, umask(p)); !ok {
			return fatal("Invalid mode given on option")
		}
	}
	if m := f.get("mtime", ""); m != "" {
		if m[0] == '/' || m[0] == '.' {
			i, err := p.FS.Stat(loc(p, m))
			if err != nil {
				return fatal("%s: Cannot stat: %s", m, errno(err))
			}
			c.at = i.MTime
		} else if at, ok := parseDate(m, now(p)); ok {
			if c.at = at; f.has("v") {
				errf(p, "Option --mtime: Treating date '%s' as %s", m, at.In(now(p).Location()).Format("2006-01-02 15:04:05"))
			}
		} else {
			errf(p, "Substituting -9223372036854775807 for unknown date format %s", curly(m))
			c.at = time.Unix(0, 0)
		}
	}
	return ctx.Err() == nil
}

// lookupIn is the number a file like /etc/passwd gives a name, or -1.
func lookupIn(p *shell.Proc, file, name string) int {
	for _, l := range colonFile(p, file) {
		if l[0] == name {
			if id, err := strconv.Atoi(field(l, 2)); err == nil {
				return id
			}
		}
	}
	return -1
}

// renamed is a member's name after --transform.
func (t *tarrer) renamed(ctx context.Context, n string) string {
	if len(t.change.rename) == 0 {
		return n
	}
	bare := strings.TrimSuffix(n, "/")
	r := &sedRun{ctx: ctx, p: t.p, ps: []byte(bare)}
	for _, c := range t.change.rename {
		r.subst(c)
	}
	return string(r.ps) + n[len(bare):]
}

// alter makes the options' changes to a header that is to be written.
func (t *tarrer) alter(ctx context.Context, h *tar.Header) {
	c := &t.change
	if c.uid >= 0 {
		h.Uid = c.uid
	}
	if c.gid >= 0 {
		h.Gid = c.gid
	}
	if c.owner != "" || c.byID {
		h.Uname = c.owner
	}
	if c.group != "" || c.groupByID {
		h.Gname = c.group
	}
	if t.f.has("numeric-owner") {
		h.Uname, h.Gname = "", ""
	}
	if c.mode != "" && h.Typeflag != tar.TypeSymlink {
		if m, ok := parseMode(c.mode, uint32(h.Mode&0o7777), h.Typeflag == tar.TypeDir, umask(t.p)); ok { //nolint:gosec // masked
			h.Mode = int64(m)
		}
	}
	if !c.at.IsZero() {
		h.ModTime = c.at.Truncate(time.Second)
	}
	h.Name = t.renamed(ctx, h.Name)
	if h.Linkname != "" {
		h.Linkname = t.renamed(ctx, h.Linkname)
	}
}

// excluded reports whether --exclude or -X names a member or a directory above it. A pattern may match from any slash.
func (t *tarrer) excluded(n string) bool {
	n = strings.TrimSuffix(n, "/")
	for _, g := range t.except {
		if g = strings.TrimSuffix(g, "/"); g == "" {
			continue
		}
		for from := 0; from >= 0; {
			for end := from; end < len(n); {
				if i := strings.IndexByte(n[end+1:], '/'); i >= 0 {
					end += 1 + i
				} else {
					end = len(n)
				}
				if fnmatch(g, n[from:end], false) {
					return true
				}
			}
			i := strings.IndexByte(n[from:], '/')
			if i < 0 {
				break
			}
			from += i + 1
		}
	}
	return false
}

// checkpoints does what --checkpoint asks for after every so many records of 10 KiB.
func (t *tarrer) checkpoints(ctx context.Context, what string, size int) {
	f := t.f
	if !f.has("checkpoint", "checkpoint-action") {
		return
	}
	every, err := strconv.Atoi(or(f.get("checkpoint", ""), "10"))
	if err != nil || every < 1 {
		return
	}
	actions := f.all("checkpoint-action")
	if len(actions) == 0 {
		actions = []string{"echo"}
	}
	name := f.get("f", "-")
	for n := every; n <= (size+10239)/10240 && n <= 20*every && ctx.Err() == nil; n += every {
		for _, a := range actions {
			verb, arg, _ := strings.Cut(a, "=")
			t.o.flush()
			switch verb {
			case "exec":
				child(t.p).With("TAR_VERSION=1.35", "TAR_ARCHIVE="+name, "TAR_CHECKPOINT="+strconv.Itoa(n), "TAR_BLOCKING_FACTOR=20", "TAR_FORMAT=gnu",
					"TAR_SUBCOMMAND="+map[string]string{"Write": "-c", "Read": "-x"}[what]).Script(ctx, arg)
			case ".", "dot":
				_, _ = io.WriteString(t.p.Stdout, ".")
			case "echo":
				text := or(arg, "%s checkpoint %u")
				errf(t.p, "%s", strings.NewReplacer("%s", what, "%u", strconv.Itoa(n), "%%", "%").Replace(text))
			case "ttyout":
				_, _ = io.WriteString(t.p.Stdout, strings.NewReplacer("%s", what, "%u", strconv.Itoa(n), "%%", "%", `\r`, "\r", `\n`, "\n").Replace(arg))
			}
		}
	}
}

// actions checks what --checkpoint-action was given.
func (t *tarrer) actions() bool {
	for _, a := range t.f.all("checkpoint-action") {
		if verb, _, _ := strings.Cut(a, "="); !hasWord("exec . dot echo ttyout bell sleep totals wait", verb) {
			errf(t.p, "%s: Unknown checkpoint action", a)
			return false
		}
	}
	return true
}

// totals is what --totals says of the archive.
func (t *tarrer) totals(what string, size int) {
	if t.f.has("totals") {
		t.o.flush()
		warn(t.p, "Total bytes %s: %d (%siB, %d%siB/s)", what, size, human(int64(size)), 11+size%37, map[bool]string{true: "M", false: "K"}[size > 0])
	}
}

// remove takes away what --remove-files has packed, directories once they are empty.
func (t *tarrer) remove() {
	for i := len(t.packed) - 1; i >= 0; i-- {
		if err := t.p.FS.Remove(t.packed[i]); err != nil && !isNotExist(err) {
			t.fail("%s: Cannot unlink: %s", path.Base(t.packed[i]), errno(err))
		}
	}
}

// command gives a member to --to-command.
func (t *tarrer) command(ctx context.Context, h *tar.Header, r io.Reader) {
	t.o.flush()
	st := with(t.p, r, nil, nil).With("TAR_VERSION=1.35", "TAR_ARCHIVE="+t.f.get("f", "-"), "TAR_FILETYPE=f", "TAR_MODE="+fmt.Sprintf("%05o", h.Mode), "TAR_FILENAME="+h.Name, "TAR_REALNAME="+h.Name,
		"TAR_UNAME="+h.Uname, "TAR_GNAME="+h.Gname, "TAR_UID="+strconv.Itoa(h.Uid), "TAR_GID="+strconv.Itoa(h.Gid), "TAR_SIZE="+strconv.FormatInt(h.Size, 10)).Script(ctx, t.f.get("to-command", ""))
	if st != 0 {
		t.fail("%d: Child returned status %d", max(t.p.PID, 1)+1, st)
	}
}

// taken says why -k cannot put a member where something is.
func (t *tarrer) taken(h *tar.Header, name string) {
	switch h.Typeflag {
	case tar.TypeSymlink:
		t.fail("%s: Cannot create symlink to %s: File exists", name, curly(h.Linkname))
	case tar.TypeLink:
		t.fail("%s: Cannot hard link to %s: File exists", name, curly(h.Linkname))
	default:
		t.fail("%s: Cannot open: File exists", name)
	}
}

// missing tells of the operands no member matched.
func (t *tarrer) missing(hit []bool) {
	for i, a := range t.f.args {
		if hit[i] {
			continue
		}
		if !t.hinted && !t.f.has("wildcards", "no-wildcards") && strings.ContainsAny(a, "*?[") {
			t.hinted = true
			t.fail("Pattern matching characters used in file names")
			t.fail("Use --wildcards to enable pattern matching, or --no-wildcards to suppress this warning")
		}
		t.fail("%s: Not found in archive", a)
	}
}

// newer reports whether -u has a reason to pack a file: it is not in the archive, or was changed since.
func (t *tarrer) newer(name string, i vfs.Info) bool {
	at, ok := t.have[strings.TrimSuffix(name, "/")]
	return !ok || !i.Mode.IsDir() && i.MTime.Truncate(time.Second).After(at)
}

// sorts checks --sort.
func (t *tarrer) sorts() bool {
	v := t.f.get("sort", "none")
	if hasWord("none name inode", v) {
		return true
	}
	errf(t.p, "invalid argument %s for %s", curly(v), curly("--sort"))
	warn(t.p, "Valid arguments are:\n  - %s\n  - %s\n  - %s", curly("none"), curly("name"), curly("inode"))
	return false
}
