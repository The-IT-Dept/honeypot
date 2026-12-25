package elfsize

import (
	"bytes"
	"compress/zlib"
	"context"
	"debug/elf"
	"encoding/binary"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/testkit/bomb"
)

type part struct {
	kind  elf.SectionType
	flags uint64
	link  uint32
	data  []byte
}

// program is a file with these sections, the first of them after the empty one being that of the names.
func program(parts ...part) []byte {
	var body, table bytes.Buffer
	le := binary.LittleEndian
	table.Write(make([]byte, 64))
	for _, p := range parts {
		h := make([]byte, 64)
		le.PutUint32(h, 1)
		le.PutUint32(h[4:], uint32(p.kind))
		le.PutUint64(h[8:], p.flags)
		le.PutUint64(h[24:], uint64(64+body.Len()))
		le.PutUint64(h[32:], uint64(len(p.data)))
		le.PutUint32(h[40:], p.link)
		table.Write(h)
		body.Write(p.data)
	}
	h := make([]byte, 64)
	copy(h, "\x7fELF\x02\x01\x01")
	le.PutUint16(h[16:], 3)
	le.PutUint16(h[18:], 62)
	le.PutUint32(h[20:], 1)
	le.PutUint64(h[40:], uint64(64+body.Len()))
	le.PutUint16(h[52:], 64)
	le.PutUint16(h[58:], 64)
	le.PutUint16(h[60:], uint16(len(parts)+1))
	le.PutUint16(h[62:], 1)
	return append(append(h, body.Bytes()...), table.Bytes()...)
}

func times(n int, f func(i int, b []byte) []byte) (b []byte) {
	for i := range n {
		b = f(i, b)
	}
	return b
}

func bombs() map[string][]byte {
	le := binary.LittleEndian
	name := append([]byte{0}, bytes.Repeat([]byte("a"), 5<<20)...)
	good := part{elf.SHT_STRTAB, 0, 0, []byte("\x00x\x00")}
	long := part{elf.SHT_STRTAB, 0, 0, name}
	symbols := times(100_000, func(_ int, b []byte) []byte { return append(append(b, 1, 0, 0, 0), make([]byte, 20)...) })
	var z bytes.Buffer
	z.Write(append(le.AppendUint64(le.AppendUint64(nil, 1), 512<<20), 1, 0, 0, 0, 0, 0, 0, 0))
	w, _ := zlib.NewWriterLevel(&z, zlib.BestSpeed)
	for range 512 {
		_, _ = w.Write(make([]byte, 1<<20))
	}
	_ = w.Close()
	record := func(last bool) func(i int, b []byte) []byte { // every one has all those after it for its versions
		return func(_ int, b []byte) []byte {
			b = le.AppendUint16(le.AppendUint16(b, 1), 0xffff)
			b = le.AppendUint32(le.AppendUint32(b, 1), 0)
			if last {
				return le.AppendUint32(b, 0)
			}
			return le.AppendUint32(b, 16)
		}
	}
	return map[string][]byte{
		"sections": program(append([]part{long}, make([]part, 60_000)...)...),
		"symbols":  program(good, long, part{elf.SHT_SYMTAB, 0, 2, symbols}),
		"dynamic":  program(good, long, part{elf.SHT_DYNSYM, 0, 2, symbols[:48]}, part{elf.SHT_DYNAMIC, 0, 2, times(100_000, func(_ int, b []byte) []byte { return le.AppendUint64(le.AppendUint64(b, 1), 1) })}),
		"versions": program(good, part{elf.SHT_DYNSYM, 0, 1, symbols[:48]}, part{elf.SHT_GNU_VERSYM, 0, 2, make([]byte, 4)}, part{elf.SHT_GNU_VERNEED, 0, 1, append(times(200_000, record(false)), record(true)(0, nil)...)}),
		"squeezed": program(good, part{elf.SHT_SYMTAB, uint64(elf.SHF_COMPRESSED), 1, z.Bytes()}),
		"names":    program(part{elf.SHT_STRTAB, uint64(elf.SHF_COMPRESSED), 0, z.Bytes()}),
		"text":     program(good, part{elf.SHT_PROGBITS, uint64(elf.SHF_COMPRESSED), 0, z.Bytes()}),
	}
}

// all reads what anybody here reads of a file.
func all(ctx context.Context, b []byte) (n int, err error) {
	f, err := Open(ctx, bytes.NewReader(b))
	if err != nil {
		return 0, err
	}
	l, _ := f.Symbols()
	d, _ := f.DynamicSymbols()
	s, _ := f.DynString(elf.DT_NEEDED)
	for _, x := range f.Sections {
		n += len(Content(x, 1<<20))
	}
	return n + len(l) + len(d) + len(s), nil
}

func TestBombs(t *testing.T) {
	for name, b := range bombs() {
		bomb.Run(t, name, func(ctx context.Context) { _, _ = all(ctx, b) })
	}
}

// The programs of this machine and the one that runs the test have tables like any other.
func TestOrdinaryPrograms(t *testing.T) {
	le := binary.LittleEndian
	b := program(part{elf.SHT_STRTAB, 0, 0, []byte("\x00main\x00libc.so.6\x00")}, part{elf.SHT_SYMTAB, 0, 1, append(make([]byte, 24), append([]byte{1, 0, 0, 0}, make([]byte, 20)...)...)},
		part{elf.SHT_DYNAMIC, 0, 1, le.AppendUint64(le.AppendUint64(nil, 1), 6)})
	f, err := Open(t.Context(), bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	l, _ := f.Symbols()
	if s, _ := f.DynString(elf.DT_NEEDED); len(l) != 1 || l[0].Name != "main" || len(s) != 1 || s[0] != "libc.so.6" {
		t.Errorf("got %v and %v", l, s)
	}
	for _, p := range []string{"/bin/sh", "/bin/ls", "/usr/bin/env", "/proc/self/exe"} {
		b, err := os.ReadFile(p)
		if err != nil || !bytes.HasPrefix(b, []byte("\x7fELF")) {
			continue
		}
		if _, err := Open(t.Context(), bytes.NewReader(b)); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
}

func TestOnlyHere(t *testing.T) {
	err := filepath.WalkDir("..", func(p string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() && e.Name() == "elfsize" {
			return filepath.SkipDir
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(token.NewFileSet(), p, nil, parser.SkipObjectResolution)
		if err != nil {
			return nil //nolint:nilerr // the compiler says it better
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if s, ok := n.(*ast.SelectorExpr); ok && (s.Sel.Name == "NewFile" || s.Sel.Name == "Open") {
				if x, ok := s.X.(*ast.Ident); ok && x.Name == "elf" {
					t.Errorf("%s: use elfsize.Open", p)
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func FuzzOpen(f *testing.F) {
	for _, b := range bombs() {
		if len(b) < 100_000 {
			f.Add(b)
		}
	}
	le := binary.LittleEndian
	f.Add(program(part{elf.SHT_STRTAB, 0, 0, []byte("\x00main\x00libc.so.6\x00")}, part{elf.SHT_DYNSYM, 0, 1, make([]byte, 48)}, part{elf.SHT_GNU_VERSYM, 0, 2, make([]byte, 4)},
		part{elf.SHT_GNU_VERNEED, 0, 1, make([]byte, 64)}, part{elf.SHT_DYNAMIC, 0, 1, le.AppendUint64(le.AppendUint64(nil, 1), 6)}))
	f.Fuzz(func(t *testing.T, b []byte) {
		if n, _ := all(t.Context(), b); n > maxCost {
			t.Error(n)
		}
	})
}
