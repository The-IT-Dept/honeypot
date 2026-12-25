package sys

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/event"
	api "github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

// needs says what docker does when a command did not get its arguments.
func needs(p *shell.Proc, cmd, how, usage string) int {
	warn(p, "docker: 'docker %s' requires %s\n\nUsage:  docker %[1]s %[3]s\n\nRun 'docker %[1]s --help' for more information", cmd, how, usage)
	return 1
}

// noFlag refuses an option that a docker command does not have.
func noFlag(p *shell.Proc, cmd, bad string) int {
	warn(p, "unknown %s\n\nUsage:  docker %s [OPTIONS]\n\nRun 'docker %[2]s --help' for more information", pick(strings.HasPrefix(bad, "--"), "flag: "+bad, "shorthand flag: '"+strings.TrimLeft(bad, "-")+"' in "+bad), cmd)
	return 125
}

func dockerNetwork(p *shell.Proc, args []string) int {
	m := p.Deps.Machine
	verb := append(slices.Clone(args), "")[0]
	args = args[min(1, len(args)):]
	d := ledger(p)
	missing := func(n string) int {
		warn(p, "Error response from daemon: network %s not found", clip(n, 200))
		return 1
	}
	used := func(n box.Network) bool {
		return slices.ContainsFunc(containers(p), func(c world.Container) bool { return c.Finished.IsZero() && slices.Contains(box.Joined(c), n.Name) })
	}
	switch verb {
	case "":
		put(p, "Usage:  docker network COMMAND\n\nManage networks\n\nCommands:\n  connect     Connect a container to a network\n  create      Create a network\n  disconnect  Disconnect a container from a network\n  inspect     Display detailed information on one or more networks\n  ls          List networks\n  prune       Remove all unused networks\n  rm          Remove one or more networks\n\nRun 'docker network COMMAND --help' for more information on a command.\n")
		return 0
	case "ls", "list":
		o, bad := getopt("q,quiet no-trunc f:,filter format:", args)
		if bad != "" {
			return noFlag(p, "network ls", bad)
		}
		l := d.Nets(m)
		slices.SortFunc(l, func(a, b box.Network) int { return strings.Compare(a.Name, b.Name) })
		rows := [][]string{{"NETWORK ID", "NAME", "DRIVER", "SCOPE"}}
		for _, n := range l {
			id := pick(o.has("no-trunc"), n.ID, n.ID[:12])
			switch f := o.get("format", ""); {
			case o.has("q"):
				put(p, id+"\n")
			case f != "":
				put(p, formatRow(f, map[string]string{"ID": id, "Name": n.Name, "Driver": n.Driver, "Scope": "local"})+"\n")
			default:
				rows = append(rows, []string{id, n.Name, n.Driver, "local"})
			}
		}
		if !o.has("q", "format") {
			put(p, table(rows, "llll", "   "))
		}
		return 0
	case "create":
		o, bad := getopt("d:,driver subnet: gateway: ip-range: internal attachable ipv6 o:,opt label: scope: ingress aux-address: ipam-driver: ipam-opt:", args)
		switch {
		case bad != "":
			return noFlag(p, "network create", bad)
		case len(o.args) != 1:
			return needs(p, "network create", "1 argument", "[OPTIONS] NETWORK")
		}
		name := clip(o.args[0], 100)
		record(p, event.Event{Kind: Container, Command: clip(typed(p), 4096)})
		if _, dup := d.Net(m, name); dup {
			warn(p, "Error response from daemon: network with name %s already exists", name)
			return 1
		}
		n := box.Network{Name: name, ID: m.Seed.Hex(fmt.Sprint("net/", name, p.Now().UnixNano()), 64), Driver: clip(o.get("d", "bridge"), 40), Created: p.Now(), Internal: o.has("internal"), Attachable: o.has("attachable"),
			Subnet: clip(o.get("subnet", fmt.Sprintf("172.%d.0.0/16", 18+len(d.Networks)%14)), 60)}
		if n.Gateway = clip(o.get("gateway", ""), 60); n.Gateway == "" && strings.Contains(n.Subnet, ".") {
			n.Gateway = n.Subnet[:strings.LastIndexByte(n.Subnet, '.')] + ".1"
		}
		edit(p, func(d *box.Docker) { d.Networks = append([]box.Network{n}, d.Networks...) })
		put(p, n.ID+"\n")
		return 0
	case "rm", "remove":
		if len(args) == 0 {
			return needs(p, "network rm", "at least 1 argument", "NETWORK [NETWORK...]")
		}
		st := 0
		for _, a := range args {
			n, ok := ledger(p).Net(m, a)
			switch {
			case strings.HasPrefix(a, "-"):
			case !ok:
				st = missing(a)
			case n.Name == "bridge" || n.Name == "host" || n.Name == "none":
				warn(p, "Error response from daemon: %s is a pre-defined network and cannot be removed", n.Name)
				st = 1
			case used(n):
				warn(p, "Error response from daemon: error while removing network: network %s has active endpoints", n.Name)
				st = 1
			default:
				edit(p, func(d *box.Docker) {
					d.Networks = slices.DeleteFunc(d.Networks, func(x box.Network) bool { return x.ID == n.ID })
				})
				put(p, clip(a, 200)+"\n")
			}
		}
		if st != 0 {
			warn(p, "exit status 1")
		}
		return st
	case "prune":
		var gone []string
		for _, n := range d.Networks {
			if !used(n) {
				gone = append(gone, n.Name)
			}
		}
		edit(p, func(d *box.Docker) {
			d.Networks = slices.DeleteFunc(d.Networks, func(n box.Network) bool { return slices.Contains(gone, n.Name) })
		})
		if len(gone) > 0 {
			put(p, "Deleted Networks:\n"+strings.Join(gone, "\n")+"\n\n")
		}
		return 0
	case "connect", "disconnect":
		o, _ := getopt("ip: ip6: alias: link: driver-opt: gw-priority: f,force", args)
		if len(o.args) != 2 {
			return needs(p, "network "+verb, "2 arguments", "[OPTIONS] NETWORK CONTAINER")
		}
		n, ok := d.Net(m, o.args[0])
		if !ok {
			return missing(o.args[0])
		}
		c, ok := pickContainer(p, o.args[1])
		if !ok {
			warn(p, "Error response from daemon: No such container: %s", clip(o.args[1], 200))
			return 1
		}
		edit(p, func(d *box.Docker) {
			d.Alter(c.ID, func(c *world.Container) {
				c.Networks = slices.DeleteFunc(slices.Clone(box.Joined(*c)), func(s string) bool { return s == n.Name })
				if verb == "connect" {
					c.Networks = append(c.Networks, n.Name)
				}
			})
		})
		return 0
	case "inspect":
		o, _ := getopt("f:,format v,verbose", args)
		if len(o.args) == 0 {
			return needs(p, "network inspect", "at least 1 argument", "[OPTIONS] NETWORK [NETWORK...]")
		}
		l, st := api.A{}, 0
		for _, a := range o.args {
			if n, ok := d.Net(m, a); ok {
				l = append(l, d.InspectNet(m, n, containers(p)))
				continue
			}
			defer missing(a) // docker says so after the list
			st = 1
		}
		return showAll(p, o, l, st)
	}
	warn(p, "docker: unknown command: docker network %s\n\nUsage:  docker network\n\nRun 'docker network --help' for more information", clip(verb, 200))
	return 1
}

// showAll prints what docker inspect found, by the format if there is one.
func showAll(p *shell.Proc, o *opts, l api.A, st int) int {
	switch f := o.get("f", ""); f {
	case "json":
		put(p, api.GoLine.JSON(l))
	case "":
		laid := api.Pretty
		laid.Indent, laid.HTML = "    ", false
		put(p, laid.JSON(l))
	default:
		for _, x := range l {
			put(p, box.Format(f, x)+"\n")
		}
	}
	return st
}

// makeVolume makes a volume, or returns the one that has its name.
func makeVolume(p *shell.Proc, v box.Volume) box.Volume {
	edit(p, func(d *box.Docker) {
		if i := slices.IndexFunc(d.Volumes, func(x box.Volume) bool { return x.Name == v.Name }); i >= 0 {
			v = d.Volumes[i]
			return
		}
		d.Volumes = append([]box.Volume{v}, d.Volumes...)
	})
	_ = p.FS.Overlay().As(0, 0).MkdirAll(v.Dir(), 0o755)
	return v
}

func dockerVolume(p *shell.Proc, args []string) int {
	verb := append(slices.Clone(args), "")[0]
	args = args[min(1, len(args)):]
	d := ledger(p)
	find := func(n string) (box.Volume, bool) {
		i := slices.IndexFunc(d.Volumes, func(v box.Volume) bool { return v.Name == n })
		if i < 0 {
			return box.Volume{}, false
		}
		return d.Volumes[i], true
	}
	drop := func(names []string) {
		edit(p, func(d *box.Docker) {
			d.Volumes = slices.DeleteFunc(d.Volumes, func(v box.Volume) bool { return slices.Contains(names, v.Name) })
		})
	}
	used := func(n string) (id string) {
		for _, c := range containers(p) {
			if slices.ContainsFunc(c.Binds, func(b string) bool { return strings.HasPrefix(b, "/var/lib/docker/volumes/"+n+"/_data:") }) {
				return c.ID
			}
		}
		return ""
	}
	switch verb {
	case "":
		put(p, "Usage:  docker volume COMMAND\n\nManage volumes\n\nCommands:\n  create      Create a volume\n  inspect     Display detailed information on one or more volumes\n  ls          List volumes\n  prune       Remove unused local volumes\n  rm          Remove one or more volumes\n\nRun 'docker volume COMMAND --help' for more information on a command.\n")
		return 0
	case "ls", "list":
		o, bad := getopt("q,quiet f:,filter format: cluster", args)
		if bad != "" {
			return noFlag(p, "volume ls", bad)
		}
		rows := [][]string{{"DRIVER", "VOLUME NAME"}}
		l := slices.Clone(d.Volumes)
		slices.SortFunc(l, func(a, b box.Volume) int { return strings.Compare(a.Name, b.Name) })
		for _, v := range l {
			switch f := o.get("format", ""); {
			case o.has("q"):
				put(p, v.Name+"\n")
			case f != "":
				put(p, formatRow(f, map[string]string{"Name": v.Name, "Driver": v.Driver, "Scope": "local", "Mountpoint": v.Dir()})+"\n")
			default:
				rows = append(rows, []string{v.Driver, v.Name})
			}
		}
		if !o.has("q", "format") {
			put(p, table(rows, "ll", "    "))
		}
		return 0
	case "create":
		o, bad := getopt("d:,driver label: o:,opt name:", args)
		if bad != "" {
			return noFlag(p, "volume create", bad)
		}
		record(p, event.Event{Kind: Container, Command: clip(typed(p), 4096)}) // it can be a directory of the machine
		v := box.Volume{Name: clip(append(o.args, o.get("name", ""))[0], 100), Driver: clip(o.get("d", "local"), 40), Created: p.Now(), Options: map[string]string{}, Labels: map[string]string{}}
		for into, l := range map[*map[string]string][]string{&v.Options: o.all("o"), &v.Labels: o.all("label")} {
			for _, x := range l[:min(len(l), 32)] {
				k, val, _ := strings.Cut(clip(x, 1000), "=")
				(*into)[k] = val
			}
		}
		switch {
		case v.Name == "":
			v.Name = p.Deps.Machine.Seed.Hex(fmt.Sprint("volume/", p.Now().UnixNano()), 64)
		case strings.ContainsAny(v.Name, "/ \n") || v.Name[0] == '.':
			warn(p, "Error response from daemon: create %s: %q includes invalid characters for a local volume name, only \"[a-zA-Z0-9][a-zA-Z0-9_.-]\" are allowed. If you intended to pass a host directory, use absolute path", v.Name, v.Name)
			return 1
		}
		put(p, makeVolume(p, v).Name+"\n")
		return 0
	case "rm", "remove":
		o, _ := getopt("f,force", args)
		if len(o.args) == 0 {
			return needs(p, "volume rm", "at least 1 argument", "[OPTIONS] VOLUME [VOLUME...]")
		}
		st := 0
		for _, a := range o.args {
			if _, ok := find(a); !ok && !o.has("f") {
				warn(p, "Error response from daemon: get %s: no such volume", clip(a, 200))
				st = 1
			} else if id := used(a); id != "" {
				warn(p, "Error response from daemon: remove %s: volume is in use - [%s]", a, id)
				st = 1
			} else {
				drop([]string{a})
				put(p, clip(a, 200)+"\n")
			}
		}
		return st
	case "prune":
		var gone []string
		for _, v := range d.Volumes {
			if used(v.Name) == "" {
				gone = append(gone, v.Name)
			}
		}
		drop(gone)
		put(p, pick(len(gone) > 0, "Deleted Volumes:\n"+strings.Join(gone, "\n")+"\n\n", "")+"Total reclaimed space: 0B\n")
		return 0
	case "inspect":
		o, _ := getopt("f:,format", args)
		if len(o.args) == 0 {
			return needs(p, "volume inspect", "at least 1 argument", "[OPTIONS] VOLUME [VOLUME...]")
		}
		l, st := api.A{}, 0
		for _, a := range o.args {
			if v, ok := find(a); ok {
				l = append(l, v.Inspect())
				continue
			}
			defer warn(p, "Error response from daemon: get %s: no such volume", clip(a, 200))
			st = 1
		}
		return showAll(p, o, l, st)
	}
	warn(p, "docker: unknown command: docker volume %s\n\nUsage:  docker volume\n\nRun 'docker volume --help' for more information", clip(verb, 200))
	return 1
}

func dockerPort(p *shell.Proc, args []string) int {
	if len(args) == 0 || len(args) > 2 {
		return needs(p, "port", "at least 1 and at most 2 arguments", "CONTAINER [PRIVATE_PORT[/PROTO]]")
	}
	c, ok := pickContainer(p, args[0])
	if !ok {
		warn(p, "Error response from daemon: No such container: %s", clip(args[0], 200))
		return 1
	}
	found := false
	for _, x := range c.Ports {
		for _, a := range []string{"0.0.0.0", "[::]"} {
			at, in := a+":"+strconv.Itoa(int(x[0])), strconv.Itoa(int(x[1]))+"/tcp"
			switch {
			case !c.Finished.IsZero():
			case len(args) == 1:
				say(p, "%s -> %s\n", in, at)
			case strings.TrimSuffix(args[1], "/tcp")+"/tcp" == in:
				put(p, at+"\n")
				found = true
			}
		}
	}
	if len(args) == 2 && !found {
		warn(p, "no public port '%s' published for %s", clip(args[1], 100), clip(args[0], 200))
		return 1
	}
	return 0
}

func dockerHistory(p *shell.Proc, args []string) int {
	o, bad := getopt("H,human q,quiet no-trunc format: platform:", args)
	switch {
	case bad != "":
		return noFlag(p, "history", bad)
	case len(o.args) != 1:
		return needs(p, "history", "1 argument", "[OPTIONS] IMAGE")
	}
	i, ok := findImage(p, o.args[0])
	if !ok {
		r, t := box.SplitImage(clip(o.args[0], 300))
		warn(p, "Error response from daemon: No such image: %s:%s", r, t)
		return 1
	}
	rows := [][]string{{"IMAGE", "CREATED", "CREATED BY", "SIZE", "COMMENT"}}
	for _, l := range ledger(p).History(p.Deps.Machine, i) {
		id, by := pick(l.ID == "", "<missing>", l.ID), l.By
		if l.ID != "" && !o.has("no-trunc") {
			id = l.ID[:12]
		} else if l.ID != "" {
			id = "sha256:" + l.ID
		}
		if r := []rune(by); len(r) > 45 && !o.has("no-trunc") {
			by = string(r[:44]) + "…"
		}
		if o.has("q") {
			put(p, id+"\n")
			continue
		}
		rows = append(rows, []string{id, box.Ago(p.Now().Sub(l.Created)) + " ago", by, dockerSize(l.Size), l.Note})
	}
	if !o.has("q") {
		put(p, table(rows, "lllll", "   "))
	}
	return 0
}

// dockerOne serves what looks into a single container.
func dockerOne(ctx context.Context, p *shell.Proc, cmd string, args []string) int {
	o, bad := getopt("o:,output no-stdin sig-proxy: detach-keys:", args)
	switch {
	case bad != "":
		return noFlag(p, cmd, bad)
	case len(o.args) != 1:
		return needs(p, cmd, "1 argument", pick(cmd == "diff", "", "[OPTIONS] ")+"CONTAINER")
	}
	record(p, event.Event{Kind: Container, Command: clip(typed(p), 4096)})
	c, ok := pickContainer(p, o.args[0])
	if !ok {
		warn(p, "Error response from daemon: No such container: %s", clip(o.args[0], 200))
		return 1
	}
	switch b := openBox(p, c); cmd {
	case "diff":
		for _, x := range b.Changes() {
			put(p, "CAD"[x.Kind:x.Kind+1]+" "+x.Path+"\n")
		}
	case "export":
		b.Sync(false)
		if o.get("o", "") == "" && !p.IsTTY(1) {
			_ = box.Archive(ctx, p.Stdout, b.FS(), "/", "", func(f *vfs.File, off, n int64) { shell.Reads(ctx, f, off, n) })
			return 0
		}
		t := budget.NewText(ctx, 40<<20, nil)
		if o.get("o", "") != "" {
			_ = box.Archive(ctx, t, b.FS(), "/", "", nil)
		}
		return dockerOut(p, o, []byte(t.String()), "export")
	case "attach":
		if !c.Finished.IsZero() {
			warn(p, "cannot attach to a stopped container, start it first")
			return 1
		}
		return dockerLogs(ctx, p, []string{"-f", "--tail", "0", c.ID})
	}
	return 0
}

// dockerOut writes an archive to where it was asked for.
func dockerOut(p *shell.Proc, o *opts, data []byte, cmd string) int {
	if f := o.get("o", ""); f != "" {
		if err := p.FS.WriteFile(p.Path(f), data, 0o600); err != nil {
			warn(p, "failed to %s %s: open %s: %s", cmd, pick(cmd == "save", "image", "container"), clip(f, 1000), strings.ToLower(vfs.Errno(err)))
			return 1
		}
		return 0
	}
	if p.IsTTY(1) {
		warn(p, "cowardly refusing to save to a terminal. Use the -o flag or redirect")
		return 1
	}
	_, _ = p.Stdout.Write(data)
	return 0
}

func dockerSave(p *shell.Proc, args []string) int {
	o, bad := getopt("o:,output platform:", args)
	switch {
	case bad != "":
		return noFlag(p, "save", bad)
	case len(o.args) == 0:
		return needs(p, "save", "at least 1 argument", "[OPTIONS] IMAGE [IMAGE...]")
	}
	record(p, event.Event{Kind: Container, Command: clip(typed(p), 4096)})
	data, missing := ledger(p).Save(p.Deps.Machine, o.args)
	if missing != "" {
		warn(p, "Error response from daemon: No such image: %s", clip(missing, 300))
		return 1
	}
	return dockerOut(p, o, data, "save")
}

// dockerLoad takes an image out of an archive that somebody brought. Only its description is read.
func dockerLoad(p *shell.Proc, cmd string, args []string) int {
	o, bad := getopt("i:,input q,quiet platform: c:,change m:,message", args)
	if bad != "" {
		return noFlag(p, cmd, bad)
	}
	record(p, event.Event{Kind: Container, Command: clip(typed(p), 4096)})
	var data []byte
	name := o.get("i", "")
	if cmd == "import" {
		if len(o.args) == 0 {
			return needs(p, "import", "at least 1 argument", "[OPTIONS] file|URL|- [REPOSITORY[:TAG]]")
		}
		name = strings.TrimPrefix(o.args[0], "-")
	}
	if name != "" {
		b, err := p.FS.ReadFile(p.Path(name))
		if err != nil {
			warn(p, "open %s: %s", clip(name, 1000), strings.ToLower(vfs.Errno(err)))
			return 1
		}
		data = b
	} else {
		if p.IsTTY(0) {
			warn(p, "requested load from stdin, but stdin is empty")
			return 1
		}
		data, _ = io.ReadAll(io.LimitReader(p.Stdin, 64<<20))
	}
	id := p.Deps.Machine.Seed.Hex(fmt.Sprint(cmd, "/", p.Now().UnixNano()), 64)
	var names []string
	if cmd == "import" {
		names = []string{clip(append(o.args, "<none>:<none>")[1], 300)}
		put(p, "sha256:"+id+"\n")
	} else if names = imageNames(data); names == nil {
		warn(p, "unrecognized image format")
		return 1
	}
	for _, n := range names {
		i := box.NewImage(n)
		i.Local, i.Bytes, i.Created, i.ID = true, int64(len(data)), p.Now(), id
		if _, have := findImage(p, n); !have {
			edit(p, func(d *box.Docker) { d.AddImage(i) })
		}
		if cmd == "load" {
			put(p, "Loaded image: "+i.Repo+":"+i.Tag+"\n")
		}
	}
	return 0
}

// imageNames are the names in the manifest of a saved image, or nil if data is none.
func imageNames(data []byte) (names []string) {
	t := tar.NewReader(bytes.NewReader(data))
	for range 1000 {
		h, err := t.Next()
		if err != nil {
			return nil
		}
		if path.Clean(h.Name) != "manifest.json" {
			continue
		}
		b, err := io.ReadAll(io.LimitReader(t, 1<<20))
		if err != nil && !errors.Is(err, io.EOF) {
			return nil
		}
		v, _ := api.Parse(b)
		names = []string{}
		for _, m := range api.List(v) {
			for _, n := range api.Strs(m, "RepoTags") {
				if len(names) < 16 {
					names = append(names, clip(event.Safe(n), 300))
				}
			}
		}
		return names
	}
	return nil
}

// dockerEvents tells what became of the containers, from their record.
func dockerEvents(ctx context.Context, p *shell.Proc, args []string) int {
	o, bad := getopt("f:,filter since: until: format:", args)
	if bad != "" {
		return noFlag(p, "events", bad)
	}
	began := p.Now()
	at := func(name string, or time.Time) time.Time {
		s := o.get(name, "")
		if d, err := time.ParseDuration(strings.TrimPrefix(s, "-")); err == nil && s != "" {
			return began.Add(-d)
		}
		if n, err := strconv.ParseInt(s, 10, 64); err == nil {
			return time.Unix(n, 0)
		}
		for _, l := range []string{time.RFC3339Nano, "2006-01-02T15:04:05", "2006-01-02"} {
			if t, err := time.Parse(l, s); err == nil {
				return t
			}
		}
		return or
	}
	from, until := at("since", began), at("until", time.Time{})
	was := map[string]world.Container{}
	for _, c := range containers(p) {
		was[c.ID] = c
	}
	tell := func(t time.Time, c world.Container, what string, more string) {
		if t.Before(from) || !until.IsZero() && t.After(until) {
			return
		}
		for _, f := range o.all("f") {
			k, v, _ := strings.Cut(f, "=")
			if k == "container" && v != c.Name && !strings.HasPrefix(c.ID, v) || k == "event" && v != what || k == "type" && v != "container" || k == "image" && v != c.Image {
				return
			}
		}
		say(p, "%s container %s %s (%simage=%s, name=%s)\n", t.UTC().Format("2006-01-02T15:04:05.000000000Z07:00"), what, c.ID, more, c.Image, c.Name)
	}
	all := containers(p)
	slices.Reverse(all)
	for _, c := range all {
		tell(c.Created, c, "create", "")
		tell(c.Created.Add(180*time.Millisecond), c, "start", "")
		if !c.Finished.IsZero() {
			tell(c.Finished, c, "die", fmt.Sprintf("execDuration=%d, exitCode=%d, ", int(c.Finished.Sub(c.Created).Seconds()), c.Exit))
		}
	}
	for until.IsZero() || p.Now().Before(until) {
		if !p.Sleep(ctx, 500*time.Millisecond) {
			return 130
		}
		now := map[string]world.Container{}
		for _, c := range containers(p) {
			now[c.ID] = c
			x, had := was[c.ID]
			if !had {
				tell(c.Created, c, "create", "")
			}
			if c.Finished.IsZero() && (!had || !x.Finished.IsZero()) {
				tell(p.Now(), c, "start", "")
			}
			if !c.Finished.IsZero() && (!had || x.Finished.IsZero()) {
				tell(c.Finished, c, "die", fmt.Sprintf("execDuration=%d, exitCode=%d, ", int(c.Finished.Sub(c.Created).Seconds()), c.Exit))
			}
		}
		for id, c := range was {
			if _, there := now[id]; !there {
				tell(p.Now(), c, "destroy", "")
			}
		}
		was = now
	}
	return 0
}
