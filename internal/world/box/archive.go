package box

import (
	"archive/tar"
	"bytes"
	"cmp"
	"context"
	"io"
	"io/fs"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
)

// sink remembers that nobody takes what is written any more.
type sink struct {
	io.Writer
	err error
}

func (s *sink) Write(b []byte) (n int, err error) {
	if s.err == nil {
		n, s.err = s.Writer.Write(b)
	}
	return n, s.err
}

// told tells of the pieces of a file as they are read.
type told struct {
	ctx context.Context
	f   *vfs.File
	at  int64
	to  func(f *vfs.File, off, n int64)
}

func (t *told) Read(b []byte) (int, error) {
	if err := budget.Rest(t.ctx); err != nil {
		return 0, err
	}
	n, err := t.f.ReadAt(b, t.at)
	if t.to != nil && n > 0 {
		t.to(t.f, t.at, int64(n))
	}
	t.at += int64(n)
	return n, err
}

// Archive packs p and what is under it and writes it bit by bit. sent is told of the pieces of files that go to the
// visitor. Without it the archive is one that is kept here, and has a limit.
func Archive(ctx context.Context, w io.Writer, f *vfs.FS, p, name string, sent func(f *vfs.File, off, n int64)) error {
	return archive(ctx, w, f, p, name, sent, func(string) bool { return false })
}

// Export is docker export: the whole of the container, but nothing of what it mounts.
func (b *Box) Export(ctx context.Context, w io.Writer, sent func(f *vfs.File, off, n int64)) error {
	mounts := b.binds()
	return archive(ctx, w, b.FS(), "/", "", sent, func(p string) bool {
		return slices.ContainsFunc(mounts, func(m bind) bool { return p == m.at })
	})
}

func archive(ctx context.Context, w io.Writer, f *vfs.FS, p, name string, sent func(f *vfs.File, off, n int64), hollow func(p string) bool) error {
	const most, files = 24 << 20, 4000
	out := &sink{Writer: w}
	t, n, size := tar.NewWriter(out), 0, int64(0)
	var add func(p, name string) error
	add = func(p, name string) error {
		i, err := f.Lstat(p)
		if err != nil || n == files || sent == nil && size > most {
			return err
		}
		if out.err = cmp.Or(out.err, budget.Rest(ctx)); out.err != nil {
			return out.err
		}
		n++
		h := &tar.Header{Name: name, Mode: int64(i.Mode.Perm()), Uid: i.UID, Gid: i.GID, ModTime: i.MTime.Truncate(time.Second), Typeflag: tar.TypeReg, Format: tar.FormatPAX}
		var data *vfs.File
		switch {
		case i.Mode.IsDir():
			h.Typeflag, h.Name = tar.TypeDir, name+"/"
		case i.Mode&fs.ModeSymlink != 0:
			h.Typeflag, h.Linkname = tar.TypeSymlink, i.Target
		case i.Mode.IsRegular():
			if data, err = f.Open(p); err != nil {
				return nil //nolint:nilerr // it is left out
			}
			if h.Size = data.Size(); hollow(p) {
				h.Size = 0
			}
			if sent == nil {
				h.Size = min(h.Size, 8<<20)
			}
			size += h.Size
		default:
			return nil
		}
		if name != "" { // the root has no entry of its own
			if err := t.WriteHeader(h); err != nil {
				return nil //nolint:nilerr // a name that tar cannot hold is left out
			}
			if data != nil {
				if _, err := io.CopyN(t, &told{ctx: ctx, f: data, to: sent}, h.Size); err != nil {
					out.err = cmp.Or(out.err, err)
					return err
				}
			}
		}
		if h.Typeflag == tar.TypeDir && !hollow(p) {
			l, _ := f.ReadDir(p)
			for _, x := range l {
				if err := add(path.Join(p, x.Name), path.Join(name, x.Name)); out.err != nil {
					return err
				}
			}
		}
		return nil
	}
	err := add(p, name)
	_ = t.Close()
	return err
}

// Save is docker save: the descriptions of images, without their layers. It names one that is not there.
func (d Docker) Save(m *identity.Machine, names []string) (b []byte, missing string) {
	var out bytes.Buffer
	t, list := tar.NewWriter(&out), web.A{}
	add := func(name, body string) {
		_ = t.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), ModTime: time.Unix(0, 0)})
		_, _ = t.Write([]byte(body))
	}
	for _, n := range names[:min(len(names), 32)] {
		i, ok := d.Image(m, n)
		if !ok {
			repo, tag := SplitImage(n)
			return nil, repo + ":" + tag
		}
		of := d.Settings(m, n)
		add("blobs/sha256/"+i.ID, web.Go.JSON(web.O{"architecture", "amd64", "config", of, "created", i.Created.UTC().Format(time.RFC3339Nano), "os", "linux", "rootfs", web.O{"type", "layers", "diff_ids", web.A{}}}))
		list = append(list, web.O{"Config", "blobs/sha256/" + i.ID, "RepoTags", web.A{i.Repo + ":" + i.Tag}, "Layers", web.A{}})
	}
	add("manifest.json", web.Go.JSON(list))
	_ = t.Close()
	return out.Bytes(), ""
}

// Change is a path of a container that differs from its image: 0 is changed, 1 added, 2 gone.
type Change struct {
	Path string
	Kind int
}

// Changes are what docker diff shows, by path.
func (b *Box) Changes() (l []Change) {
	seen := map[string]bool{}
	o := b.FS().Overlay()
	mounts := b.binds()
	note := func(p string, kind int) {
		if slices.ContainsFunc(mounts, func(m bind) bool { return p == m.at || strings.HasPrefix(p, m.at+"/") }) {
			return
		}
		for d := path.Dir(p); d != "/" && !seen[d]; d = path.Dir(d) {
			if seen[d] = true; o.Original(d) != nil {
				l = append(l, Change{Path: d})
			}
		}
		if !seen[p] && len(l) < 500 {
			l = append(l, Change{p, kind})
		}
		seen[p] = true
	}
	for _, i := range o.Own() {
		note(i.Path, pick(o.Original(i.Path) == nil, 1, 0))
	}
	for _, p := range o.Gone() {
		if !slices.Contains(b.spare, p) {
			note(p, 2)
		}
	}
	slices.SortFunc(l, func(a, b Change) int { return strings.Compare(a.Path, b.Path) })
	return l
}

// Layer is a line of docker history.
type Layer struct {
	ID, By, Note string
	Created      time.Time
	Size         int64
	Tags         []string
}

// History is how an image came about, the last step first. Only the newest has an ID, as in every image that BuildKit
// or a registry made.
func (d Docker) History(m *identity.Machine, i world.Image) (l []Layer) {
	name := i.Repo + ":" + i.Tag
	of := d.Settings(m, name)
	base, _, k := kind(pick(i.Base != "", i.Base, name))
	note := pick(base == "busybox", "", "buildkit.dockerfile.v0")
	add := func(by string, size int64) { l = append(l, Layer{By: by, Note: note, Created: i.Created, Size: size}) }
	for _, x := range [][2]string{{"Cmd", "CMD "}, {"Entrypoint", "ENTRYPOINT "}} {
		if a := web.Strs(of, x[0]); len(a) > 0 {
			add(x[1]+web.Compact.JSON(a), 0)
		}
	}
	if dir := web.Str(of, "WorkingDir"); dir != "" && dir != "/" {
		add("WORKDIR "+dir, 0)
	}
	for _, e := range web.Strs(of, "Env") {
		if !strings.HasPrefix(e, "PATH=") {
			add("ENV "+e, 0)
		}
	}
	switch {
	case k.base == "alpine":
		_, _, v := osRelease("alpine", i.Tag)
		add("ADD alpine-minirootfs-"+pick(v == "", "3.25.1", v)+"-x86_64.tar.gz / # buildkit", i.Bytes)
	case base == "busybox":
		add("BusyBox 1.38.0 (glibc), Debian 13", i.Bytes)
	default:
		add("ADD rootfs.tar.xz / # buildkit", i.Bytes)
	}
	l[0].ID, l[0].Tags = i.ID, []string{name}
	return l
}
