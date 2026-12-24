package pack

import (
	"bytes"
	"compress/bzip2"
	"crypto/md5" //nolint:gosec // to compare with recorded output
	"encoding/hex"
	"errors"
	"io"
	"math/rand/v2"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/testkit/raced"
)

func samples() map[string][]byte {
	var seq strings.Builder
	for i := 1; i <= 100_000; i++ {
		seq.WriteString(strconv.Itoa(i) + "\n")
	}
	r := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // test data
	noise := make([]byte, 200_000)
	for i := range noise {
		noise[i] = byte(r.Uint32())
	}
	return map[string][]byte{"empty": nil, "one": []byte("1\n"), "abc": []byte("abc\n"), "zeros": make([]byte, 300_000), "seq": []byte(seq.String()),
		"noise": noise, "period": bytes.Repeat([]byte("ab"), 5000), "runs": []byte(strings.Repeat("a", 259) + strings.Repeat("b", 255) + "cccc" + strings.Repeat("d", 5))}
}

func TestBzip2(t *testing.T) {
	// From the real program: seq 100000 | bzip2 | md5sum, and so on. Only a block that is the same thing over and
	// over may differ, in which of its equal rotations comes first.
	want := map[string]string{"empty": "4059d198768f9f8dc9372dc1c54bc3c3", "one": "435a21db3c533229e7bed982824cb2b2", "abc": "6f6ae46f3515b9d087b7245385d7c6d6",
		"seq": "dd3e4bfc3edb8a7055e21cb439150824", "zeros": "c4f0a9b5f5161796f7011f55e9a588b8", "runs": "655fd801adde68a53f46cd43fe2dccf9"}
	for name, b := range samples() {
		z := Bzip2(t.Context(), b, 9)
		got, err := io.ReadAll(bzip2.NewReader(bytes.NewReader(z)))
		if len(b) == 0 {
			err = nil // Go calls a file with no blocks truncated
		}
		if err != nil || !bytes.Equal(got, b) {
			t.Errorf("%s: %d bytes back, want %d: %v", name, len(got), len(b), err)
		}
		sum := md5.Sum(z) //nolint:gosec // see above
		if h := hex.EncodeToString(sum[:]); want[name] != "" && h != want[name] {
			t.Errorf("%s: %d bytes, md5 %s, want %s", name, len(z), h, want[name])
		}
	}
	z := Bzip2(t.Context(), samples()["seq"], 1)
	if got, err := io.ReadAll(bzip2.NewReader(bytes.NewReader(z))); err != nil || !bytes.Equal(got, samples()["seq"]) {
		t.Errorf("several blocks: %v", err)
	}
}

func TestBzip2Speed(t *testing.T) {
	start := time.Now()
	Bzip2(t.Context(), bytes.Repeat([]byte("abcab"), 500_000), 9)
	if d := time.Since(start); d > raced.Limit(20*time.Second) {
		t.Errorf("took %v", d)
	}
}

func TestXZ(t *testing.T) {
	for name, b := range samples() {
		z := XZ(t.Context(), b)
		got, err := UnXZ(t.Context(), append(z, z...), 4<<20)
		if want := append(bytes.Clone(b), b...); err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s: %d bytes back, want %d: %v", name, len(got), len(want), err)
		}
		if name == "seq" && len(z) > len(b)/3 {
			t.Errorf("%s: packed %d bytes into %d", name, len(b), len(z))
		}
	}
}

func TestLZMA(t *testing.T) {
	for name, b := range samples() {
		got, err := UnXZ(t.Context(), LZMA(t.Context(), b), len(b)+1)
		if err != nil || !bytes.Equal(got, b) {
			t.Errorf("%s: %v, %d bytes of %d", name, err, len(got), len(b))
		}
	}
}

func TestUnXZReal(t *testing.T) {
	// echo hello | xz --format=lzma, and the same with -C sha256 --x86 --lzma2=preset=6
	for _, s := range []string{
		"5d00008000ffffffffffffffff00341949ee8ddd3d3adfffffdd120000",
		"fd377a585a00000ae1fb0ca102010400210116000d86351f01000568656c6c6f0a0000005891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03000136066b81f940189b4b9a01000000000a595a",
	} {
		z, _ := hex.DecodeString(s)
		if got, err := UnXZ(t.Context(), z, 100); err != nil || string(got) != "hello\n" {
			t.Errorf("%q %v", got, err)
		}
	}
}

func TestUnXZBad(t *testing.T) {
	z := XZ(t.Context(), []byte(strings.Repeat("hello world ", 100)))
	for i := range z {
		if _, err := UnXZ(t.Context(), z[:i], 1<<20); i > 0 && err == nil {
			t.Errorf("cut at %d: no error", i)
		}
	}
	if _, err := UnXZ(t.Context(), z, 100); !errors.Is(err, ErrTooMuch) {
		t.Error(err)
	}
	if _, err := UnXZ(t.Context(), []byte("hello"), 100); !errors.Is(err, ErrFormat) {
		t.Error(err)
	}
}

func FuzzUnXZ(f *testing.F) {
	f.Add(XZ(f.Context(), []byte("hello hello hello")))
	f.Add([]byte("\x5d\x00\x00\x80\x00\xff\xff\xff\xff\xff\xff\xff\xff\x00\x34\x19\x49\xee\x8d\xe9"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if out, _ := UnXZ(t.Context(), b, 1<<16); len(out) > 1<<16 {
			t.Fatal(len(out))
		}
		m, _ := parameters(0x5d)
		d := &decoder{in: b, limit: 1 << 16}
		d.start()
		_ = d.run(m, -1)
		unx86(b)
	})
}

func FuzzPack(f *testing.F) {
	f.Add([]byte("aaaaaaaaaabcabcabcabc"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if got, err := UnXZ(t.Context(), XZ(t.Context(), b), 1<<24); err != nil || !bytes.Equal(got, b) {
			t.Fatal(err)
		}
		if len(b) > 0 {
			if got, err := io.ReadAll(bzip2.NewReader(bytes.NewReader(Bzip2(t.Context(), b, 1)))); err != nil || !bytes.Equal(got, b) {
				t.Fatal(err)
			}
		}
	})
}
