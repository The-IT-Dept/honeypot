package sys

import (
	"context"
	"fmt"
	"net/netip"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

func init() {
	sbin(showmount, "showmount")
	sbin(rpcinfo, "rpcinfo")
	sbin(exportfs, "exportfs")        //nolint:misspell // the program
	world.Spare("/usr/sbin/exportfs") //nolint:misspell // the program
}

// maxShown is how much of an export a visitor's files get.
const maxShown = 2000

// fileServer connects to a port of host and returns its machine as p's visitor sees it, or what went wrong.
func fileServer(ctx context.Context, p *shell.Proc, host string, port int) (*shell.Proc, netip.Addr, netErr) {
	a, e := reach(ctx, p, host, port, 0)
	if e != fine {
		return nil, a, e
	}
	switch locate(p, a) {
	case here:
		return p, a, fine
	case neighbour:
		if q := onPeer(ctx, p, a); q != nil {
			return q, a, fine
		}
	}
	return nil, a, timedOut
}

// givesFiles reports whether p's machine gives directories to others.
func givesFiles(p *shell.Proc) bool { return box.Outside(p.Deps).Machine.Role == "storage" }

// client is the address that the server at a sees p's machine come from.
func client(p *shell.Proc, a netip.Addr) netip.Addr {
	for _, n := range world.NICs(box.Outside(p.Deps).Machine) {
		if n.Addr.IsValid() && n.Addr.Contains(a) {
			return n.Addr.Addr()
		}
	}
	return box.Outside(p.Deps).Machine.PrivateIP
}

// rpc says what the RPC library does about an error.
func rpc(p *shell.Proc, tool string, e netErr) int {
	switch e {
	case noName:
		warn(p, "clnt_create: RPC: Unknown host")
	case refused:
		warn(p, "%s", pick(tool == "rpcinfo", "rpcinfo: can't contact portmapper: RPC: Remote system error - Connection refused", "clnt_create: RPC: Port mapper failure - Unable to receive: errno 111 (Connection refused)"))
	default:
		warn(p, "%s", pick(tool == "rpcinfo", "rpcinfo: can't contact portmapper: RPC: Remote system error - Connection timed out", "clnt_create: RPC: Port mapper failure - Timed out"))
	}
	return 1
}

func showmount(ctx context.Context, p *shell.Proc) int {
	o, bad := getopt("a,all d,directories e,exports h,help v,version no-headers", p.Args)
	switch {
	case bad != "" || o.has("h"):
		warn(p, "Usage: showmount [-adehv]\n       [--all] [--directories] [--exports]\n       [--no-headers] [--help] [--version] [host]")
		return pick(bad != "", 1, 0)
	case o.has("v"):
		put(p, "showmount for 2.6.4\n")
		return 0
	}
	host := clip(append(o.args, p.Deps.Machine.Hostname)[0], 255)
	connectEvent(p, "showmount", host, 111)
	q, _, e := fileServer(ctx, p, host, 111)
	if e != fine {
		return rpc(p, "showmount", e)
	}
	if !givesFiles(q) {
		warn(p, "clnt_create: RPC: Program not registered")
		return 1
	}
	head := func(s string) {
		if !o.has("no-headers") {
			say(p, s, host)
		}
	}
	var clients []string
	for _, h := range world.Hosts(p.Deps.Machine)[:6] {
		st, _ := world.StorageNet(world.Neighbour(p.Deps.Machine, h.IP))
		clients = append(clients, st.Addr().String())
	}
	slices.Sort(clients)
	switch {
	case o.has("e"):
		head("Export list for %s:\n")
		l, w := world.Exports(q.Deps.Machine), 0
		for _, x := range l {
			w = max(w, len(x.Path))
		}
		for _, x := range slices.Backward(l) {
			var to []string
			for _, n := range x.To {
				to = append(to, n.String())
			}
			say(p, "%-*s %s\n", w, x.Path, strings.Join(to, ","))
		}
	case o.has("d"):
		head("Directories on %s:\n")
		put(p, "/export/models\n")
	default:
		head(pick(o.has("a"), "All mount points on %s:\n", "Hosts on %s:\n"))
		for _, c := range clients {
			put(p, c+pick(o.has("a"), ":/export/models", "")+"\n")
		}
	}
	return 0
}

func rpcinfo(ctx context.Context, p *shell.Proc) int {
	o, bad := getopt("p s u t l b d n: a: T: m", p.Args)
	if bad != "" {
		warn(p, "rpcinfo: invalid option -- '%s'\nUsage: rpcinfo [-m | -s] [host]\n       rpcinfo -p [host]", strings.TrimLeft(bad, "-")) //nolint:misspell // as above
		return 1
	}
	host := clip(append(o.args, "localhost")[0], 255)
	connectEvent(p, "rpcinfo", host, 111)
	q, _, e := fileServer(ctx, p, host, 111)
	if e != fine {
		return rpc(p, "rpcinfo", e)
	}
	type prog struct {
		num, vers, port int
		name            string
	}
	l := []prog{{100000, 4, 111, "portmapper"}, {100000, 3, 111, "portmapper"}, {100000, 2, 111, "portmapper"}}
	if givesFiles(q) {
		m := q.Deps.Machine
		mountd, status, lock := 32768+m.Own().Int("rpc/mountd", 20000), 32768+m.Own().Int("rpc/statd", 20000), 32768+m.Own().Int("rpc/lockd", 20000)
		l = append(l, prog{100005, 1, mountd, "mountd"}, prog{100005, 2, mountd, "mountd"}, prog{100005, 3, mountd, "mountd"}, prog{100024, 1, status, "status"},
			prog{100003, 3, 2049, "nfs"}, prog{100003, 4, 2049, "nfs"}, prog{100227, 3, 2049, "nfs_acl"}, prog{100021, 1, lock, "nlockmgr"}, prog{100021, 3, lock, "nlockmgr"}, prog{100021, 4, lock, "nlockmgr"})
	}
	if o.has("s") || !o.has("p") {
		put(p, "   program version(s) netid(s)                         service     owner\n")
		for i := 0; i < len(l); {
			j, v := i, []string{}
			for ; j < len(l) && l[j].num == l[i].num; j++ {
				v = append(v, fmt.Sprint(l[j].vers))
			}
			say(p, "%10d  %-10s%-32s %-11s superuser\n", l[i].num, strings.Join(v, ","), "tcp,udp,tcp6,udp6", l[i].name)
			i = j
		}
		return 0
	}
	put(p, "   program vers proto   port  service\n")
	for _, x := range l {
		for _, proto := range []string{"tcp", "udp"} {
			if x.num != 100003 && x.num != 100227 || proto == "tcp" {
				say(p, "%10d%5d%6s%7d  %s\n", x.num, x.vers, proto, x.port, x.name)
			}
		}
	}
	return 0
}

func exportfs(_ context.Context, p *shell.Proc) int { //nolint:misspell // the program
	o, bad := getopt("a d:,debug i r u f o: v s", p.Args)
	switch {
	case bad != "":
		warn(p, "exportfs: invalid option -- '%s'\nusage: exportfs [-adfhioruvs] [host:/path]", strings.TrimLeft(bad, "-")) //nolint:misspell // as above
		return 1
	case !root(p):
		warn(p, "exportfs: could not open /var/lib/nfs/.etab.lock for locking: errno 13 (Permission denied)") //nolint:misspell // as above
		return 1
	case o.has("a", "r", "u", "f") || len(o.args) > 0:
		return 0
	}
	for _, x := range world.Exports(p.Deps.Machine) {
		for _, n := range x.To {
			switch {
			case o.has("s"):
				say(p, "%s  %s(%s)\n", x.Path, n, x.Options)
			case o.has("v"):
				say(p, "%-14s\t%s(%s)\n", x.Path, n, x.Options)
			default:
				say(p, "%-14s\t%s\n", x.Path, n)
			}
		}
	}
	return 0
}

// mountNFS shows src, which is host:/path, at dst, and returns how the table of mounts has it.
func mountNFS(ctx context.Context, p *shell.Proc, src, dst, opts string) (n world.Mount, ok bool) {
	host, dir, _ := strings.Cut(src, ":")
	if strings.HasPrefix(src, "[") {
		host, dir, _ = strings.Cut(src[1:], "]:")
	}
	record(p, event.Event{Kind: Connect, Host: clip(src, 256), Command: clip(typed(p), 4096), Data: map[string]any{"tool": "mount", "port": 2049}})
	q, a, e := fileServer(ctx, p, host, 2049)
	switch e {
	case fine:
	case noName:
		warn(p, "mount.nfs: Failed to resolve server %s: %s", host, unresolved(p, host))
		return n, false
	case refused:
		warn(p, "mount.nfs: Connection refused for %s on %s", src, dst)
		return n, false
	default:
		warn(p, "mount.nfs: Connection timed out for %s on %s", src, dst)
		return n, false
	}
	box.Shared(q.Deps, sourceOf(p), false)
	dir = path.Clean("/" + dir)
	from, shown := client(p, a), false
	for _, x := range world.Exports(q.Deps.Machine) {
		up := dir == "/" || strings.HasPrefix(x.Path, dir+"/") // the root that version 4 makes of what is given out
		if !givesFiles(q) || !up && dir != x.Path && !strings.HasPrefix(dir, x.Path+"/") || !slices.ContainsFunc(x.To, func(n netip.Prefix) bool { return n.Contains(from) }) {
			continue
		}
		at, of := dst, dir
		if up {
			at, of = path.Join(dst, strings.TrimPrefix(x.Path, dir)), x.Path
			_ = rootFS(p).MkdirAll(at, 0o755)
		}
		if !shown {
			rootFS(p).Cover(dst, maxShown)
		}
		err := rootFS(p).Show(at, q.FS.Overlay().As(0, 0), of, maxShown, strings.HasPrefix(x.Options, "ro") || slices.Contains(strings.Split(opts, ","), "ro"))
		if err != nil {
			warn(p, "mount.nfs: mounting %s failed, reason given by server: No such file or directory", src)
			return n, false
		}
		shown = true
	}
	if !shown {
		warn(p, "mount.nfs: access denied by server while mounting %s", src)
		return n, false
	}
	box.Mounted(p.Deps, sourceOf(p), dst)
	pause(ctx, p, 80*time.Millisecond)
	for _, m := range world.Mounts(q.Deps.Machine) {
		if strings.HasPrefix("/export/models", m.Target+"/") && m.Target != "/" || m.Target == "/export" {
			n = m
		}
	}
	vers := "4.2"
	for o := range strings.SplitSeq(opts, ",") {
		if v, ok := strings.CutPrefix(o, "vers="); ok || strings.HasPrefix(o, "nfsvers=") {
			vers = clip(strings.TrimPrefix(v, "nfsvers="), 3)
		}
	}
	n.Source, n.Target, n.Dev = src, dst, "0:73"
	n.FS = pick(strings.HasPrefix(vers, "3"), "nfs", "nfs4")
	n.Opts = fmt.Sprintf("%s,relatime,vers=%s,rsize=1048576,wsize=1048576,namlen=255,hard,proto=tcp,timeo=600,retrans=2,sec=sys,clientaddr=%s,local_lock=none,addr=%s", pick(slices.Contains(strings.Split(opts, ","), "ro"), "ro", "rw"), vers, from, a)
	return n, true
}

// unmountNFS takes away what a mount showed, and leaves on the server what was written to it.
func unmountNFS(p *shell.Proc, m world.Mount) {
	box.Shared(p.Deps, sourceOf(p), true)
	rootFS(p).Unshow(m.Target)
	if !slices.ContainsFunc(world.Mounts(p.Deps.Machine), func(x world.Mount) bool { return x.Target == m.Target }) {
		rootFS(p).Overlay().Forget(m.Target) // what the mount hid is there again
	}
}
