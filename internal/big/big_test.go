package big

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"math"
	"math/rand/v2"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

var key = NewKey([]byte("a seed"))

// at reads a blob as a file.
type at struct {
	b    *Blob
	mark uint64
}

func (a at) ReadAt(p []byte, off int64) (int, error) {
	n := int(min(int64(len(p)), a.b.size-off))
	if n <= 0 {
		return 0, io.EOF
	}
	a.b.Fill(p[:n], off, a.mark)
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func (a at) all(t *testing.T) []byte {
	t.Helper()
	if a.b.size > 64<<20 {
		t.Fatal("too much")
	}
	p := make([]byte, a.b.size)
	a.b.Fill(p, 0, a.mark)
	return p
}

// decoder is the model of the pretend training run, in small.
func decoder(dim, layers, heads, kv, vocab, hidden int64) (l []Tensor, modules []string) {
	add := func(name string, shape ...int64) {
		l = append(l, Tensor{Name: "_orig_mod." + name + ".weight", Shape: shape, Dev: 0.02})
	}
	modules = append(modules, "", "_orig_mod", "_orig_mod.emb", "_orig_mod.blocks")
	add("emb", vocab, dim)
	for i := range layers {
		b := fmt.Sprintf("blocks.%d", i)
		modules = append(modules, "_orig_mod."+b)
		for _, n := range []string{"wq", "wkv", "wo", "gate", "down", "n1", "n2"} {
			modules = append(modules, "_orig_mod."+b+"."+n)
		}
		head := dim / heads
		add(b+".wq", heads*head, dim)
		add(b+".wkv", 2*kv*head, dim)
		add(b+".wo", dim, heads*head)
		add(b+".gate", 2*hidden, dim)
		add(b+".down", dim, hidden)
		add(b+".n1", dim)
		add(b+".n2", dim)
	}
	add("norm", dim)
	add("out", vocab, dim)
	return l, append(modules, "_orig_mod.norm", "_orig_mod.out")
}

// The reference was written by torch 2.11.0 for the same model.
func TestThePickleIsWhatTorchWrites(t *testing.T) {
	want, err := os.ReadFile("testdata/state_dict.pkl")
	if err != nil {
		t.Fatal(err)
	}
	l, m := decoder(64, 2, 4, 2, 300, 96)
	b := Torch{Name: "model", Device: "cpu", Tensors: l, Modules: m}.Blob(key)
	z, err := zip.NewReader(at{b, 7}, b.size)
	if err != nil {
		t.Fatal(err)
	}
	got := read(t, z.File[0])
	if !bytes.Equal(got, want) {
		i := 0
		for i < min(len(got), len(want)) && got[i] == want[i] {
			i++
		}
		t.Errorf("%d bytes for %d, which differ from %d on: %q for %q", len(got), len(want), i, got[i:min(i+40, len(got))], want[i:min(i+40, len(want))])
	}
	if b.size != 406338 { // the size of that file
		t.Errorf("the file has %d bytes", b.size)
	}
}

func read(t *testing.T, f *zip.File) []byte {
	t.Helper()
	r, err := f.Open()
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(r) // which checks the CRC
	if err != nil {
		t.Fatalf("%s: %v", f.Name, err)
	}
	return b
}

func TestEveryMemberHasItsCRC(t *testing.T) {
	l, m := decoder(256, 2, 4, 2, 1003, 700) // of which some end in the middle of a chunk
	b := Torch{Name: "model", Device: "cuda:0", Tensors: l, Modules: m, Seed: 5, Step: 2000}.Blob(key)
	for _, mark := range []uint64{0, 1, 0xdeadbeef12345678} {
		z, err := zip.NewReader(at{b, mark}, b.size)
		if err != nil {
			t.Fatal(err)
		}
		if len(z.File) != len(l)+6 {
			t.Errorf("%d members", len(z.File))
		}
		for _, f := range z.File {
			c := read(t, f)
			if off, _ := f.DataOffset(); off%64 != 0 {
				t.Errorf("%s begins at %d", f.Name, off)
			}
			if f.Name == "model/.data/serialization_id" {
				if got, ok := key.Serial(string(c)); !ok || got != mark {
					t.Errorf("the serial number says %x and not %x", got, mark)
				}
			}
		}
	}
}

// A file of 32 GB is laid out as PyTorch does past 4 GB, and is ready at once.
func TestABigFileHasADirectoryThatFits(t *testing.T) {
	l, m := decoder(4096, 32, 32, 8, 128256, 14336)
	b := Torch{Name: "model", Device: "cuda:0", Tensors: l, Modules: m, Seed: 5}.Blob(key)
	if b.size < 8_030_261_248*4 {
		t.Fatalf("%d bytes", b.size)
	}
	z, err := zip.NewReader(at{b, 9}, b.size)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range z.File[len(z.File)-4:] {
		if f.UncompressedSize64 < 64<<20 {
			read(t, f)
		}
	}
	l = nil
	for i := range 4 {
		l = append(l, Tensor{Name: fmt.Sprintf("t%d.weight", i), Shape: []int64{1500 << 18}, Dev: 0.1})
	}
	b = Torch{Name: "archive", Device: "cpu", Tensors: l}.Blob(key)
	if b.size != 6291458313 { // what torch 2.11.0 makes of four such tensors
		t.Errorf("the file has %d bytes", b.size)
	}
}

func TestAnyPieceIsThatOfTheWhole(t *testing.T) {
	l, m := decoder(128, 2, 4, 2, 500, 300)
	l[3].Kind, l[4].Kind, l[5].Kind = BF16, F8, Tokens
	b := Torch{Name: "model", Tensors: l, Modules: m}.Blob(key)
	all := at{b, 3}.all(t)
	for range 3000 {
		off := rand.Int64N(b.size)
		p := make([]byte, rand.Int64N(min(b.size-off, 20_000))+1)
		if b.Fill(p, off, 3); !bytes.Equal(p, all[off:off+int64(len(p))]) {
			t.Fatalf("%d bytes from %d on are others", len(p), off)
		}
	}
}

func TestSumsOfManyChunks(t *testing.T) {
	for _, n := range []int64{4096, 4096 * 7, 4096*3 + 100, 40, 1<<20 + 4} {
		x := Tensor{Name: "x", Shape: []int64{n / 4}, Dev: 1}.make(1, 1)
		want := x.sum()
		b := make([]byte, n)
		x.fill(b, 0, key, 0x1234)
		if got := crc32.ChecksumIEEE(b); got != want {
			t.Errorf("%d bytes: %08x and not %08x", n, want, got)
		}
	}
	a, b := []byte("some text"), []byte("and more of it")
	if join(sumOf(a), sumOf(b), int64(len(b))) != sumOf(append(a, b...)) {
		t.Error("join")
	}
}

func TestNumbersLookTrained(t *testing.T) {
	x := Tensor{Name: "x", Shape: []int64{1 << 20, 4}, Dev: 0.02}
	b := make([]byte, 1<<22)
	x.make(1, 1).fill(b, 0, key, 99)
	var sum, sq float64
	n := len(b) / 4
	for i := range n {
		v := float64(math.Float32frombits(binary.LittleEndian.Uint32(b[4*i:])))
		if math.IsNaN(v) || math.Abs(v) > 0.3 {
			t.Fatalf("number %d is %v", i, v)
		}
		sum += v
		sq += v * v
	}
	if mean, dev := sum/float64(n), math.Sqrt(sq/float64(n)); math.Abs(mean) > 1e-3 || dev < 0.015 || dev > 0.03 {
		t.Errorf("mean %v, deviation %v", mean, dev)
	}
	y := make([]byte, len(b)) // the next checkpoint of the run is much the same
	x.make(1, 2).fill(y, 0, key, 99)
	far := 0.0
	for i := range n {
		far = max(far, math.Abs(float64(math.Float32frombits(binary.LittleEndian.Uint32(b[4*i:]))/math.Float32frombits(binary.LittleEndian.Uint32(y[4*i:])))-1))
	}
	if bytes.Equal(b, y) || far > 0.01 {
		t.Errorf("a number changed by %v", far)
	}
	x = Tensor{Name: "tokens", Shape: []int64{1 << 20}, Kind: Tokens, Mid: 128000}
	x.make(1, 1).fill(b, 0, key, 99)
	for i := range n {
		if v := binary.LittleEndian.Uint32(b[4*i:]); v >= 128001 {
			t.Fatalf("token %d is %d", i, v)
		}
	}
}

func TestAMarkIsFoundInAPiece(t *testing.T) {
	who := []netip.Prefix{netip.MustParsePrefix("192.0.2.77/32"), netip.MustParsePrefix("2001:db8:1:2::/64")}
	for _, p := range who {
		mark := key.Mark(p)
		if got := key.Source(mark); got != p {
			t.Errorf("the mark of %v is that of %v", p, got)
		}
		for _, kind := range []Kind{F32, BF16, F8, Tokens} {
			x := Tensor{Name: "x", Shape: []int64{1 << 24}, Dev: 0.02, Kind: kind, Mid: 0}
			if kind == Tokens {
				x.Mid = 128000
			}
			b := make([]byte, 40_000)
			x.make(8, 1).fill(b, 12_345_677, key, mark) // nowhere near the beginning of a word
			r, err := key.Read(bytes.NewReader(b))
			if err != nil || !r.Sure() || r.Mark != mark {
				t.Errorf("%v, kind %d: %+v, %v", p, kind, r, err)
			}
			r, _ = key.Read(bytes.NewReader(b[:9000]))
			if !r.Fits(mark) || r.Fits(mark^0xff) {
				t.Errorf("%v, kind %d: a small piece says %+v", p, kind, r)
			}
			if r, _ := NewKey([]byte("another")).Read(bytes.NewReader(b)); r.Sure() || r.Fits(mark) {
				t.Errorf("%v: another install finds its own mark: %+v", p, r)
			}
		}
	}
	h := sha256.New()
	noise := make([]byte, 0, 1<<20)
	for len(noise) < 1<<20 {
		h.Write([]byte{1})
		noise = h.Sum(noise)
	}
	if r, _ := key.Read(bytes.NewReader(noise)); r.Sure() {
		t.Errorf("there is a mark in noise: %+v", r)
	}
}

func BenchmarkFill(b *testing.B) {
	for _, k := range []Kind{F32, BF16, F8, Tokens} {
		b.Run(fmt.Sprint(k), func(b *testing.B) {
			x := Tensor{Name: "x", Shape: []int64{1 << 28}, Dev: 0.02, Kind: k, Mid: 128000}
			if k != Tokens {
				x.Mid = 0
			}
			t := x.make(1, 1)
			t.sum()
			p := make([]byte, 64<<10)
			b.SetBytes(int64(len(p)))
			for i := range b.N {
				t.fill(p, int64(i%1000)*int64(len(p)), key, 5)
			}
		})
	}
}

type counted struct{}

func (counted) Fill(b []byte, off int64, _ uint64) {
	for i := range b {
		b[i] = byte(off) + byte(i)
	}
}

// A tar file has the members that it was given, whichever way it is read.
func TestTar(t *testing.T) {
	b := NewTar(7, []Member{{Header: tar.Header{Name: "db/", Typeflag: tar.TypeDir, Mode: 0o700}}, {Header: tar.Header{Name: "db/a.gz", Mode: 0o600, Size: 100_001}, Data: []byte("\x1f\x8b")}, {Header: tar.Header{Name: "b.yml", Mode: 0o644, Size: 5}, Data: []byte("a: 1\n")},
		{Header: tar.Header{Name: "c", Mode: 0o600, Size: 1000}, Body: counted{}}})
	all := make([]byte, b.Size())
	b.Fill(all, 0, 0)
	for off := int64(0); off < b.Size(); off += 777 {
		p := make([]byte, min(777, b.Size()-off))
		if b.Fill(p, off, 0); !bytes.Equal(p, all[off:off+int64(len(p))]) {
			t.Fatalf("other bytes at %d", off)
		}
	}
	z, got := tar.NewReader(bytes.NewReader(all)), ""
	for {
		h, err := z.Next()
		if err != nil {
			if !errors.Is(err, io.EOF) {
				t.Error(err)
			}
			break
		}
		d, err := io.ReadAll(z)
		if err != nil || int64(len(d)) != h.Size {
			t.Errorf("%s: %d bytes, %v", h.Name, len(d), err)
		}
		got += fmt.Sprintf("%s %d %q\n", h.Name, h.Size, d[:min(2, len(d))])
	}
	if want := "db/ 0 \"\"\ndb/a.gz 100001 \"\\x1f\\x8b\"\nb.yml 5 \"a:\"\nc 1000 \"\\x00\\x01\"\n"; got != want || b.Size()%10240 != 0 {
		t.Errorf("%d bytes:\n%s", b.Size(), got)
	}
}

// A Java archive has a directory, and every class the sum that stands there.
func TestJar(t *testing.T) {
	for _, size := range []int64{6_000, 31_000, 77_777, 1_308_720} {
		j := NewJar(5, size, "Manifest-Version: 1.0\r\n\r\n", time.Date(2025, 4, 3, 2, 1, 0, 0, time.UTC), []string{"org/a/b", "org/a/c"}, []string{"Data", "Node", "Tree"})
		all := make([]byte, j.Size())
		j.Fill(all, 0, 0)
		z, err := zip.NewReader(bytes.NewReader(all), j.Size())
		if err != nil {
			t.Fatal(err)
		}
		seen := map[string]bool{}
		for _, f := range z.File {
			b := read(t, f)
			if seen[f.Name] || strings.HasSuffix(f.Name, ".class") && !bytes.HasPrefix(b, []byte("\xca\xfe\xba\xbe")) {
				t.Errorf("%s twice, or no class", f.Name)
			}
			seen[f.Name] = true
		}
		if len(z.File) < 3 || j.Size() != size {
			t.Errorf("%d files in %d bytes, for %d", len(z.File), j.Size(), size)
		}
		p := make([]byte, size-2111)
		if j.Fill(p, 1111, 0); !bytes.Equal(p, all[1111:size-1000]) {
			t.Error("a piece is another")
		}
	}
}
