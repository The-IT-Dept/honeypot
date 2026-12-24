package pack

import (
	"bytes"
	"compress/flate"
	"context"
	"fmt"
	"hash/crc32"
	"io"
	"math/rand/v2"
	"strings"
	"testing"
	"time"
)

func deflateSamples() map[string][]byte {
	r := rand.New(rand.NewPCG(1, 2))
	noise := make([]byte, 100_000)
	for i := range noise {
		noise[i] = byte(r.UintN(256))
	}
	words := strings.Fields("the quick brown fox jumps over a lazy dog and then some more of it")
	var text, seq strings.Builder
	for text.Len() < 300_000 {
		text.WriteString(words[r.IntN(len(words))] + " ")
	}
	for i := 1; i <= 20000; i++ {
		fmt.Fprintln(&seq, i)
	}
	mixed := append(append([]byte(text.String()[:90000]), noise[:70000]...), text.String()[:90000]...)
	return map[string][]byte{"empty": nil, "one": []byte("a"), "hello": []byte("hello\n"), "zeros": make([]byte, 200_000), "noise": noise, "short noise": noise[:300],
		"text": []byte(text.String()), "seq": []byte(seq.String()), "mixed": mixed, "two": []byte(strings.Repeat("ab", 300))}
}

func TestDeflateRoundTrip(t *testing.T) {
	for name, data := range deflateSamples() {
		for level := 1; level <= 9; level++ {
			z := Deflate(context.Background(), data, level)
			got, err := io.ReadAll(flate.NewReader(bytes.NewReader(z)))
			if err != nil || !bytes.Equal(got, data) {
				t.Errorf("%s at %d: %v, %d bytes of %d", name, level, err, len(got), len(data))
			}
		}
	}
}

func FuzzDeflate(f *testing.F) {
	for _, d := range deflateSamples() {
		f.Add(d[:min(len(d), 2000)], byte(6))
	}
	f.Fuzz(func(t *testing.T, data []byte, level byte) {
		z := Deflate(context.Background(), data, int(level%9)+1)
		if got, err := io.ReadAll(flate.NewReader(bytes.NewReader(z))); err != nil || !bytes.Equal(got, data) {
			t.Fatal(err)
		}
	})
}

// TestDeflateIsGzip compares with what gzip 1.12 made of the same samples, byte for byte, by its CRC.
func TestDeflateIsGzip(t *testing.T) {
	samples := deflateSamples()
	for name, want := range map[string][4]uint32{
		"empty":       {0xc5e84b84, 0xc6ee70fb, 0xc6ee70fb, 0x2ad5ee64},
		"one":         {0x2dfd216a, 0xed444bfc, 0xed444bfc, 0x8d18feb7},
		"hello":       {0x4cc73343, 0x476fe445, 0x476fe445, 0x42bb8fc6},
		"zeros":       {0x2b26cfbc, 0xf720526c, 0xd9d18bc0, 0xa717f2d6},
		"noise":       {0x4741efed, 0x8ae03720, 0x9deb3170, 0x16835e36},
		"short noise": {0xb7189444, 0x188251f3, 0x188251f3, 0xa2f7b008},
		"text":        {0xa3982255, 0xbf859714, 0xbbec35f, 0xae7cf12},
		"seq":         {0x555a3913, 0x66c2a35e, 0xe599941f, 0x1ef91dc8},
		"mixed":       {0x3c861ea0, 0x986582bf, 0x9d418b32, 0x13a8b908},
		"two":         {0xb60c064e, 0xeaad954e, 0x91d4692a, 0x5b1a1fa6},
	} {
		for i, level := range []int{1, 3, 6, 9} {
			if got := crc32.ChecksumIEEE(Gzip(context.Background(), samples[name], level, "", time.Time{})); got != want[i] {
				t.Errorf("%s at %d is not what gzip makes of it", name, level)
			}
		}
	}
}
