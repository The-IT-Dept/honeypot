package ssh

import (
	"bytes"
	"compress/flate"
	"compress/zlib"
	"errors"
	"io"
	"math/rand/v2"
	"strings"
	"testing"
)

func packets() [][]byte {
	r := rand.New(rand.NewPCG(1, 2))
	noise := make([]byte, 40_000)
	for i := range noise {
		noise[i] = byte(r.Uint32())
	}
	return [][]byte{[]byte("a"), []byte("hello hello hello hello"), []byte(strings.Repeat("GPU 0 | ", 5000)), noise, noise[:300],
		{0}, []byte("the end"), noise[20_000:]}
}

// What we compress must be readable by the ordinary library.
func TestDeflate(t *testing.T) {
	var d deflater
	var wire, want bytes.Buffer
	for range 3 {
		for _, p := range packets() {
			wire.Write(d.deflate(p))
			want.Write(p)
		}
	}
	zr, err := zlib.NewReader(&wire)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(zr)
	if !errors.Is(err, io.ErrUnexpectedEOF) || !bytes.Equal(got, want.Bytes()) { // the stream has no end
		t.Fatalf("%d bytes of %d: %v", len(got), want.Len(), err)
	}
}

// And each packet must be readable as soon as it is there, with nothing held back.
func TestInflate(t *testing.T) {
	for _, level := range []int{flate.HuffmanOnly, flate.NoCompression, flate.BestSpeed, 6, flate.BestCompression} {
		var wire bytes.Buffer
		zw, _ := zlib.NewWriterLevel(&wire, level)
		var z inflater
		for i, p := range packets() {
			_, _ = zw.Write(p)
			_ = zw.Flush()
			got, err := z.inflate(wire.Bytes())
			if err != nil || !bytes.Equal(got, p) {
				t.Fatalf("level %d packet %d: %d bytes of %d, %v", level, i, len(got), len(p), err)
			}
			wire.Reset()
		}
	}
	var d deflater
	var z inflater
	for i, p := range packets() {
		if got, err := z.inflate(d.deflate(p)); err != nil || !bytes.Equal(got, p) {
			t.Fatalf("our own packet %d: %d bytes of %d, %v", i, len(got), len(p), err)
		}
	}
}

func TestInflateBomb(t *testing.T) {
	var wire bytes.Buffer
	zw := zlib.NewWriter(&wire)
	_, _ = zw.Write(make([]byte, 50<<20))
	_ = zw.Flush()
	var z inflater
	if _, err := z.inflate(wire.Bytes()); !errors.Is(err, errBomb) {
		t.Errorf("%d bytes stand for 50 MiB: %v", wire.Len(), err)
	}
	if cap(z.win) > 2*(maxPacket+inflateWindow) {
		t.Errorf("it took %d bytes to find out", cap(z.win))
	}
}

func FuzzInflate(f *testing.F) {
	var wire bytes.Buffer
	zw := zlib.NewWriter(&wire)
	_, _ = zw.Write([]byte("hello hello hello"))
	_ = zw.Flush()
	f.Add(wire.Bytes(), 5)
	f.Add([]byte{0x78, 0x9c, 0xed}, 1)
	f.Fuzz(func(t *testing.T, in []byte, at int) {
		// Cutting the input anywhere must not change what comes out.
		var whole, cut inflater
		a, errA := whole.inflate(in)
		at = min(max(at, 0), len(in))
		b1, errB := cut.inflate(in[:at])
		got := bytes.Clone(b1)
		if errB == nil {
			var b2 []byte
			b2, errB = cut.inflate(in[at:])
			got = append(got, b2...)
		}
		if errA == nil && (errB != nil || !bytes.Equal(a, got)) {
			t.Fatalf("whole %q, cut %q %v", a, got, errB)
		}
	})
}

func FuzzDeflate(f *testing.F) {
	f.Add([]byte("aaaaaaaaaaaaaaaaaaaaaaaa"), []byte("aaaab"))
	f.Fuzz(func(t *testing.T, a, b []byte) {
		var d deflater
		var z inflater
		for _, p := range [][]byte{a, b, a} {
			if len(p) > maxPacket {
				return
			}
			if got, err := z.inflate(d.deflate(p)); err != nil || !bytes.Equal(got, p) {
				t.Fatalf("%q became %q, %v", p, got, err)
			}
		}
	})
}
