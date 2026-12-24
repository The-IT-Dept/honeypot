package wire

import (
	"bytes"
	"testing"
)

func TestBER(t *testing.T) {
	for n, want := range map[int64]string{0: "\x02\x01\x00", 127: "\x02\x01\x7f", 128: "\x02\x02\x00\x80", -1: "\x02\x01\xff", 1 << 40: "\x02\x06\x01\x00\x00\x00\x00\x00"} {
		b := BERInt(2, n)
		if string(b) != want {
			t.Errorf("%d: %x", n, b)
		}
		if e, _ := Seq(b, 1); e[0].Int() != n {
			t.Errorf("%d comes back as %d", n, e[0].Int())
		}
	}
	const oid = "1.3.6.1.4.1.8072.3.2.10"
	if got := OIDString(OID(oid)); got != oid {
		t.Errorf("OID %s", got)
	}
}

func FuzzTLV(f *testing.F) {
	f.Add([]byte("\x30\x84\x00\x00\x00\x01a"))
	f.Add(BER(0x30, bytes.Repeat([]byte{4, 0}, 200)))
	f.Fuzz(func(t *testing.T, b []byte) {
		tag, v, rest, err := TLV(b)
		if err != nil {
			return
		}
		if len(v)+len(rest) > len(b)-2 {
			t.Fatal("more came out than went in")
		}
		tag2, v2, _, err := TLV(BER(tag, v))
		if err != nil || tag2 != tag || !bytes.Equal(v, v2) {
			t.Fatal("does not survive a round trip")
		}
		_, _ = Seq(v, 64)
		_ = OIDString(v)
		_ = Element{tag, v}.Int()
	})
}

// Lower case can be longer than upper when the text is not valid UTF-8, so positions in one are not positions in the other.
func TestParseDigest(t *testing.T) {
	if _, ok := ParseDigest("\xbd\xbd\xbd\xbdDigest x"); ok {
		t.Error("nothing there to read")
	}
	d, ok := ParseDigest(`\xffdigest username="Mufasa", realm="testrealm@host.com", nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093", uri="/dir/index.html", qop=auth, nc=00000001, cnonce="0a4f113b", response="6629fae49393a05397450978507c4ef1"`)
	if !ok || !d.Is("GET", "Circle Of Life") || d.Is("GET", "circle of life") {
		t.Errorf("%+v", d)
	}
}
