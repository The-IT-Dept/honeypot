package ssh

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
)

// The vectors of RFC 4418's appendix. They use an 8-byte nonce, so they reach past the 4-byte sequence number.
func TestUMACVectors(t *testing.T) {
	for _, v := range []struct {
		msg  string
		want [3]string // tags of 4, 8 and 12 bytes
	}{
		{"", [3]string{"113145fb", "6e155fad26900be1", "32fedb100c79ad58f07ff764"}},
		{"aaa", [3]string{"3b91d102", "44b5cb542f220104", "185e4fe905cba7bd85e4c2dc"}},
		{strings.Repeat("a", 1<<10), [3]string{"599b350b", "26bf2f5d60118bd9", "7a54abe04af82d60fb298c3c"}},
		{strings.Repeat("a", 1<<15), [3]string{"58dcf532", "27f8ef643b0d118d", "7b136bd911e4b734286ef2be"}},
		{strings.Repeat("a", 1<<20), [3]string{"db6364d1", "a4477e87e9f55853", "f8acfa3ac31cfeea047f7b11"}},
		{"abc", [3]string{"abf3a3a0", "d4d7b9f6bd4fbfcf", "883c3d4b97a61976ffcf2323"}},
		{strings.Repeat("abc", 500), [3]string{"abeb3c8b", "d4cf26ddefd5c01a", "8824a260c53c66a36c9260a6"}},
	} {
		for i, want := range v.want {
			u := newUMAC([]byte("abcdefghijklmnop"), 4*(i+1))
			u.seq = append(u.seq, "bcdefghi"...)
			for m := []byte(v.msg); len(m) > 0; { // uneven pieces must not matter
				n := min(len(m), 777)
				_, _ = u.Write(m[:n])
				m = m[n:]
			}
			if got := hex.EncodeToString(u.Sum(nil)); got != want {
				t.Errorf("%d bytes, tag %d: %s, want %s", len(v.msg), 4*(i+1), got, want)
			}
		}
	}
}

func TestUMACResetAndSequence(t *testing.T) {
	u := newUMAC(make([]byte, 16), 16)
	tag := func(seq byte) []byte {
		u.Reset()
		_, _ = u.Write([]byte{0, 0, 0, seq})
		_, _ = u.Write([]byte("packet"))
		return u.Sum(nil)
	}
	if a := tag(1); bytes.Equal(a, tag(2)) || !bytes.Equal(a, tag(1)) || len(a) != 16 {
		t.Error("the tag must depend on the sequence number, and on nothing left from before")
	}
}
