package vfs

import (
	"path"
	"slices"
	"strings"
	"syscall"
)

// Show puts what is in dir on another machine into the directory at, as a network mount does, without holding any of it
// again. Of more than most files the rest is left out. readOnly makes nothing there changeable.
func (f *FS) Show(at string, from *FS, dir string, most int, readOnly bool) error {
	type item struct {
		p string
		n *Node
		h int64
	}
	var l []item
	for todo := []string{""}; len(todo) > 0; todo = todo[1:] { // first all of it, so that no two machines are locked at once
		in, err := from.ReadDir(path.Join(dir, todo[0]))
		if err != nil && todo[0] == "" {
			return err
		}
		for _, i := range in {
			if len(l) == most {
				break
			}
			x := item{path.Join(todo[0], i.Name), i.Node, 0}
			if from.o.Original(i.Path) != i.Node {
				x.h = content(i.Node)
			}
			if l = append(l, x); i.Mode.IsDir() {
				todo = append(todo, x.p)
			}
		}
	}
	defer f.lock()()
	f.o.quiet = true
	for _, x := range l {
		p := path.Join(at, x.p)
		if f.o.get(p) != nil {
			continue
		}
		if !f.o.room(1, x.h) {
			return syscall.ENOSPC
		}
		n := *x.n
		if n.more().used != nil {
			n.with(func(m *More) { m.used = nil })
		}
		if readOnly {
			n.Attr |= Immutable
		}
		f.o.note(p, &inode{n: &n, names: 1, held: x.h, far: true})
		f.o.charge(x.h)
	}
	return nil
}

// Cover hides what the machine came with in a directory, as a mount there does until Forget. Of a directory with more
// than most files it hides nothing.
func (f *FS) Cover(dir string, most int) {
	l := slices.Clone(f.o.OriginalNames(dir))
	for i := 0; i < len(l); i++ {
		if len(l) > most {
			return
		}
		for _, k := range f.o.OriginalNames(path.Join(dir, l[i])) {
			l = append(l, path.Join(l[i], k))
		}
	}
	quiet := *f
	quiet.Quiet = true
	for _, k := range f.o.OriginalNames(dir) {
		quiet.Hide(path.Join(dir, k))
	}
}

// Forget has a directory be as it came with the machine, whatever was done in it.
func (o *Overlay) Forget(dir string) {
	o.write()
	defer o.mu.Unlock()
	o.quiet = true
	defer func() { o.quiet = false }()
	var l []string
	for p := range o.files {
		if strings.HasPrefix(p, dir+"/") {
			l = append(l, p)
		}
	}
	slices.Sort(l)
	for _, p := range slices.Backward(l) {
		o.reset(p)
	}
}

// Unshow takes away what a directory shows of another machine, and hands over what the visitor wrote there since.
func (f *FS) Unshow(at string) (wrote []Info) {
	for _, i := range f.Overlay().Own() {
		if len(i.Path) > len(at) && i.Path[:len(at)+1] == at+"/" {
			wrote = append(wrote, i)
		}
	}
	l, _ := f.ReadDir(at)
	quiet := *f
	quiet.Quiet = true
	for _, i := range l {
		quiet.Hide(i.Path)
	}
	return wrote
}
