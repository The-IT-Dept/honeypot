// Package lib is the library of Python 3.12.3 as Ubuntu 24.04 has it, without what is a program of its own or a test, and
// the packages that the machine has. See README.
package lib

import (
	"archive/zip"
	"bytes"
	_ "embed"
	"io"
	"strings"
	"sync"
)

//go:embed lib.zip
var packed []byte

var files = sync.OnceValue(func() map[string]*zip.File {
	z, err := zip.NewReader(bytes.NewReader(packed), int64(len(packed)))
	if err != nil {
		panic(err)
	}
	m := map[string]*zip.File{}
	for _, f := range z.File {
		m[f.Name] = f
	}
	return m
})

// Has reports whether there is a file of that name: below /usr/lib/python3.12, or in dist/ for one of
// /usr/lib/python3/dist-packages. What is in own/ was written here, and stands for what is not Python or not free.
func Has(name string) bool { return files()[name] != nil }

// File is the content of a file, or false.
func File(name string) (string, bool) {
	f := files()[name]
	if f == nil {
		return "", false
	}
	r, err := f.Open()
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
		f(n, p, int64(z.UncompressedSize64)) //nolint:gosec // of a file made here
	}
}
