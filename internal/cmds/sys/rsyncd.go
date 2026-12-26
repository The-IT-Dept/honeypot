package sys

import (
	"bufio"
	"context"
	"crypto/sha512"
	"encoding/base64"
	"io"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
)

// module is a place at an rsync daemon: rsync://user@host:port/module/path or user@host::module/path.
type module struct {
	user, host, name, file string
	port                   int
}

func daemonModule(s string, port int) (d module, ok bool) {
	d.port = port
	rest, isURL := strings.CutPrefix(s, "rsync://")
	if isURL {
		d.host, rest, _ = strings.Cut(rest, "/")
	} else if d.host, rest, ok = strings.Cut(s, "::"); !ok || strings.Contains(d.host, "/") {
		return d, false
	}
	if i := strings.LastIndexByte(d.host, '@'); i >= 0 {
		d.user, d.host = d.host[:i], d.host[i+1:]
	}
	if h, n, ok := strings.Cut(d.host, ":"); ok && isURL {
		if v, err := strconv.Atoi(n); err == nil && v > 0 && v < 65536 {
			d.port = v
		}
		d.host = h
	}
	d.host = clip(d.host, 255)
	d.name, d.file, _ = strings.Cut(rest, "/")
	return d, true
}

// daemonCopy is rsync with a daemon at one end, which is asked for the list of its modules and for a login as it is by
// everybody. What crosses the wire after that is not rsync's own protocol, but goes from disk to disk.
func daemonCopy(ctx context.Context, p *shell.Proc, o *opts, d module) int {
	up := len(o.args) > 1 && moduleIn(o.args[len(o.args)-1])
	who := pick(up, "sender", "Receiver")
	connectEvent(p, "rsync", d.host, d.port)
	a, e := reach(ctx, p, d.host, d.port, 0)
	if e == noName {
		warn(p, "rsync: getaddrinfo: %s %d: %s\nrsync error: error in socket IO (code 10) at clientserver.c(139) [%s=3.2.7]", d.host, d.port, unresolved(p, d.host), who)
		return 10
	} else if e != fine {
		if up {
			unsent(p, "rsync", d.host, o.args[:len(o.args)-1]...)
		}
		warn(p, "rsync: [%s] failed to connect to %s (%s): %s (%d)\nrsync error: error in socket IO (code 10) at clientserver.c(139) [%[1]s=3.2.7]", who, d.host, a, e, map[netErr]int{timedOut: 110, refused: 111, unreachable: 113}[e])
		return 10
	}
	gone := func() int {
		warn(p, "rsync: did not see server greeting\nrsync error: error starting client-server protocol (code 5) at main.c(1863) [%s=3.2.7]", who)
		return 5
	}
	c, e := join(ctx, p, a, d.port)
	if e != fine {
		return gone()
	}
	defer func() { _ = c.Close() }()
	defer context.AfterFunc(ctx, func() { _ = c.Close() })()
	_ = c.SetDeadline(time.Now().Add(2 * time.Minute))
	in := bufio.NewReader(io.LimitReader(c, 1<<20))
	line := func() (string, bool) {
		l, err := in.ReadString('\n')
		return strings.TrimSuffix(l, "\n"), err == nil
	}
	if l, _ := line(); !strings.HasPrefix(l, "@RSYNCD: ") {
		return gone()
	}
	if _, err := io.WriteString(c, "@RSYNCD: 31.0 sha512 sha256 sha1 md5 md4\n"+clip(d.name, 900)+"\n"); err != nil {
		return gone()
	}
	for in := false; !in; {
		l, ok := line()
		switch {
		case !ok && l == "":
			return gone()
		case l == "@RSYNCD: OK":
			in = true
		case l == "@RSYNCD: EXIT":
			return 0
		case strings.HasPrefix(l, "@RSYNCD: AUTHREQD "):
			pw, ok := daemonPassword(p, o)
			if !ok {
				return 5
			}
			sum := sha512.Sum512([]byte(pw + strings.TrimPrefix(l, "@RSYNCD: AUTHREQD ")))
			_, _ = io.WriteString(c, cmpOr(d.user, p.User.Name)+" "+base64.RawStdEncoding.EncodeToString(sum[:])+"\n")
		case strings.HasPrefix(l, "@ERROR"):
			warn(p, "%s\nrsync error: error starting client-server protocol (code 5) at main.c(1863) [%s=3.2.7]", l, who)
			return 5
		default:
			put(p, l+"\n")
		}
	}
	_ = c.Close() // the rest goes from disk to disk
	q := p
	if locate(p, a) == neighbour {
		q = onPeer(ctx, p, a)
	}
	if q == nil {
		return gone()
	}
	l := world.Shares(q.Deps.Machine)
	i := slices.IndexFunc(l, func(s world.Share) bool { return s.Name == d.name })
	if i < 0 {
		return gone()
	}
	return daemonFiles(ctx, p, q, o, l[i], up)
}

func moduleIn(s string) bool { _, ok := daemonModule(s, 0); return ok }

// daemonPassword is what the user gives for a module that asks.
func daemonPassword(p *shell.Proc, o *opts) (string, bool) {
	if f := o.get("password-file", ""); f != "" {
		b, err := p.FS.ReadFile(p.Path(f))
		if err != nil {
			warn(p, "rsync: could not open password file %s: No such file or directory (2)", f)
			return "", false
		}
		l, _, _ := strings.Cut(string(b[:min(len(b), 1024)]), "\n")
		return l, true
	}
	if v := p.Getenv("RSYNC_PASSWORD"); v != "" || !p.IsTTY(0) {
		return v, true
	}
	put(p, "Password: ")
	restore := p.Terminal(false, false)
	defer restore()
	l, err := p.ReadLine()
	put(p, "\n")
	return clip(l, 1024), err == nil
}

// hauler carries files from one disk to another.
type hauler struct {
	ctx      context.Context //nolint:containedctx // it lives as long as the command
	p        *shell.Proc
	from, to *vfs.FS
	deep     bool
	dry      bool
	links    bool
	files    int
	bytes    int64
	said     func(name string)
	sent     func(f *vfs.File)
}

func (h *hauler) one(from, to, name string) bool {
	i, err := h.from.Lstat(from)
	if h.files++; err != nil || h.files > maxCopied || h.ctx.Err() != nil {
		return false
	}
	if i.Mode.IsDir() {
		if !h.deep {
			put(h.p, "skipping directory "+name+"\n")
			return true
		}
		h.said(name + "/")
		if !h.dry {
			_ = h.to.MkdirAll(to, i.Mode.Perm())
		}
		l, _ := h.from.ReadDir(from)
		ok := true
		for _, x := range l {
			ok = h.one(path.Join(from, x.Name), path.Join(to, x.Name), path.Join(name, x.Name)) && ok
		}
		return ok
	}
	if i.Mode&fs.ModeSymlink != 0 && !h.links {
		put(h.p, "skipping non-regular file \""+name+"\"\n")
		return true
	}
	h.said(name)
	if h.dry {
		return true
	}
	if i.Mode&fs.ModeSymlink != 0 {
		_ = h.to.Remove(to)
		return h.to.Symlink(i.Target, to) == nil
	}
	if !h.p.Sleep(h.ctx, time.Duration(float64(i.Len())/wireSpeed*float64(time.Second))) || h.to.CopyFrom(h.from, from, to, i.Mode.Perm()) != nil {
		return false
	}
	if f, err := h.from.Open(from); err == nil {
		h.sent(f)
	}
	h.bytes += i.Len()
	return true
}

// daemonFiles lists what is in a module, or copies to it or from it.
func daemonFiles(ctx context.Context, p, q *shell.Proc, o *opts, m world.Share, up bool) int {
	disk := q.Deps.Homes.For(shell.HomeKey(p.Sess.Src.Addr())).As(0, 0)
	in := func(s string) string { d, _ := daemonModule(s, 0); return path.Join(m.Dir, path.Clean("/"+d.file)) }
	if len(o.args) == 1 {
		return daemonList(p, disk, in(o.args[0]), strings.HasSuffix(o.args[0], "/") || in(o.args[0]) == m.Dir, o.has("r", "a"))
	}
	if up && !m.Writable {
		warn(p, "ERROR: module is read only\nrsync error: syntax or usage error (code 1) at main.c(1177) [Receiver=3.2.7]\nrsync: connection unexpectedly closed (5 bytes received so far) [sender]\nrsync error: error in rsync protocol data stream (code 12) at io.c(232) [sender=3.2.7]")
		return 12
	}
	h := &hauler{ctx: ctx, p: p, from: pick(up, p.FS, disk), to: pick(up, disk, p.FS), deep: o.has("r", "a"), dry: o.has("n"), links: o.has("l", "a"), said: func(string) {}, sent: func(f *vfs.File) {
		if !up {
			p.Sess.Sends(f, 0, f.Size(), "rsync")
		}
	}}
	if o.has("v") {
		put(p, pick(up, "sending", "receiving")+" incremental file list\n")
		h.said = func(n string) { put(p, pick(n == "/", "./", n)+"\n") }
	}
	last := o.args[len(o.args)-1]
	to := pick(up, in(last), p.Path(last))
	ok := true
	for _, s := range o.args[:len(o.args)-1] {
		from := pick(up, p.Path(s), in(s))
		i, err := h.from.Stat(from)
		if err != nil {
			warn(p, "rsync: [sender] %s \"%s\" failed: No such file or directory (2)", pick(up, "link_stat", "change_dir"), pick(up, from, "/"+strings.TrimPrefix(strings.TrimPrefix(from, m.Dir), "/")+"\" (in "+m.Name+")"))
			ok = false
			continue
		}
		at, name := to, ""
		if j, err := h.to.Stat(to); !i.Mode.IsDir() && (err == nil && j.Mode.IsDir() || strings.HasSuffix(last, "/")) || i.Mode.IsDir() && !strings.HasSuffix(s, "/") && from != m.Dir {
			at = path.Join(to, path.Base(from))
		}
		if !i.Mode.IsDir() || at != to {
			name = path.Base(from)
		}
		if !h.dry {
			_ = h.to.MkdirAll(path.Dir(at), 0o755)
		}
		ok = h.one(from, at, name) && ok
	}
	if o.has("v") {
		say(p, "\nsent %s bytes  received %s bytes  %s.00 bytes/sec\ntotal size is %s  speedup is 1.00\n", commas(int(pick(up, h.bytes+116, 43))), commas(int(pick(up, 35, h.bytes+116))), commas(int((h.bytes+151)*2/3)), commas(int(h.bytes)))
	}
	if !ok {
		warn(p, "rsync error: some files/attrs were not transferred (see previous errors) (code 23) at main.c(%s) [%s=3.2.7]", pick(up, "1338", "1865"), pick(up, "sender", "generator"))
		return 23
	}
	return 0
}

// daemonList is what rsync prints when it is not told where to copy to.
func daemonList(p *shell.Proc, disk *vfs.FS, dir string, inside, deep bool) int {
	n := 0
	row := func(i vfs.Info, name string) {
		say(p, "%s %14s %s %s\n", i.Mode, commas(int(max(i.Len(), 0))), i.MTime.UTC().Format("2006/01/02 15:04:05"), name)
	}
	var walk func(d, name string)
	walk = func(d, name string) {
		l, _ := disk.ReadDir(d)
		for _, x := range l {
			if n++; n > maxCopied {
				return
			}
			full := path.Join(name, x.Name)
			row(x, full)
			if deep && x.Mode.IsDir() {
				walk(path.Join(d, x.Name), full)
			}
		}
	}
	i, err := disk.Stat(dir)
	if err != nil {
		warn(p, "rsync: [sender] link_stat \"/%s\" failed: No such file or directory (2)\nrsync error: some files/attrs were not transferred (see previous errors) (code 23) at main.c(1865) [Receiver=3.2.7]", path.Base(dir))
		return 23
	}
	row(i, pick(inside, ".", path.Base(dir)))
	if inside && i.Mode.IsDir() {
		walk(dir, "")
	}
	return 0
}
