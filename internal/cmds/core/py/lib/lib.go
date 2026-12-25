// Package lib is the library of Python 3.12.3 as Ubuntu 24.04 has it, without what is a program of its own or a test, and
// the packages that the machine has. See README.
package lib

import (
	"archive/zip"
	"bytes"
	"embed"
	"io"
	"io/fs"
	"strings"
	"sync"
)

//go:embed lib.zip
var packed []byte

// own is embedded as it is, and goes before what the archive has of it: so it can be changed without packing it again.
//
//go:embed all:own
var own embed.FS

type file struct {
	size int64
	open func() (io.ReadCloser, error)
}

var files = sync.OnceValue(func() map[string]file {
	z, err := zip.NewReader(bytes.NewReader(packed), int64(len(packed)))
	if err != nil {
		panic(err)
	}
	m := map[string]file{}
	for _, f := range z.File {
		if !strings.HasPrefix(f.Name, "own/") {
			m[f.Name] = file{int64(f.UncompressedSize64), f.Open} //nolint:gosec // of a file made here
		}
	}
	err = fs.WalkDir(own, "own", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		i, err := d.Info()
		if err == nil {
			m[p] = file{i.Size(), func() (io.ReadCloser, error) { return own.Open(p) }}
		}
		return err
	})
	if err != nil {
		panic(err)
	}
	return m
})

// Has reports whether there is a file of that name: below /usr/lib/python3.12, or in dist/ for one of
// /usr/lib/python3/dist-packages. What is in own/ was written here, and stands for what is not Python or not free.
func Has(name string) bool { return files()[name].open != nil }

// File is the content of a file, or false.
func File(name string) (string, bool) {
	f := files()[name]
	if f.open == nil {
		return "", false
	}
	r, err := f.open()
	if err != nil {
		return "", false
	}
	b, err := io.ReadAll(r)
	return string(b), err == nil
}

// Each calls f for each file that the machine has, with its path and size.
func Each(f func(name, path string, size int64)) {
	for n, z := range files() {
		p, dist := strings.CutPrefix(n, "dist/")
		switch {
		case dist:
			p = "/usr/lib/python3/dist-packages/" + p
		case strings.HasPrefix(n, "own/dist/chardet/"):
			p = "/usr/lib/python3/dist-packages/" + strings.TrimPrefix(n, "own/dist/")
		case strings.HasPrefix(n, "own/"):
			continue
		default:
			p = "/usr/lib/python3.12/" + n
		}
		f(n, p, z.size)
	}
}
