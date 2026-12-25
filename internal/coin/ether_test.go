package coin

import (
	"bytes"
	"math/big"
	"testing"
	"time"
)

// The example of EIP-155, and what it says comes of it.
func TestOldTransaction(t *testing.T) {
	k, _ := NewKey(bytes.Repeat([]byte{0x46}, 32))
	to, _ := ParseAddress("0x3535353535353535353535353535353535353535")
	x := &Tx{Chain: big.NewInt(1), Nonce: 9, Fee: big.NewInt(20_000_000_000), Gas: 21000, To: &to, Value: big.NewInt(1_000_000_000_000_000_000)}
	k.SignTx(x)
	const want = "0xf86c098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a76400008025a028ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276a067cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83"
	if got := Hex(x.Raw()); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

func TestTransactionsComeBack(t *testing.T) {
	k, _ := NewKey(Keccak([]byte("x")))
	to, _ := ParseAddress("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed")
	if to.String() != "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed" {
		t.Errorf("the checksum of %s", to)
	}
	for kind := range byte(3) {
		for _, a := range []*Address{&to, nil} {
			x := &Tx{Type: kind, Chain: big.NewInt(1), Nonce: 300, Tip: big.NewInt(7), Fee: big.NewInt(1000), Gas: 100000, To: a, Value: big.NewInt(5), Data: bytes.Repeat([]byte{1}, 80)}
			k.SignTx(x)
			y, err := ParseTx(x.Raw())
			if err != nil {
				t.Fatal(kind, err)
			}
			if from, err := y.From(); err != nil || from != k.Address() || !bytes.Equal(y.Hash(), x.Hash()) || y.Nonce != 300 || (y.To == nil) != (a == nil) {
				t.Errorf("type %d comes back as %+v from %s: %v", kind, y, from, err)
			}
		}
	}
}

func TestKeystore(t *testing.T) {
	k, _ := NewKey(Keccak([]byte("x")))
	b := Keystore(k, "a password", bytes.Repeat([]byte{9}, 64))
	if got, err := OpenKeystore(b, "a password"); err != nil || got.D.Cmp(k.D) != 0 {
		t.Errorf("%s: %v", b, err)
	}
	if _, err := OpenKeystore(b, "another"); err == nil {
		t.Error("any password opens it")
	}
	if n := KeystoreName(k.Address(), time.Unix(0, 5)); n[:38] != "UTC--1970-01-01T00-00-00.000000005Z--"+n[37:38] {
		t.Error(n)
	}
}

func FuzzParseTx(f *testing.F) {
	k, _ := NewKey(Keccak([]byte("x")))
	x := &Tx{Type: 2, Chain: big.NewInt(1), Tip: big.NewInt(7), Fee: big.NewInt(1000), Value: big.NewInt(5)}
	k.SignTx(x)
	f.Add(x.Raw())
	f.Add([]byte{0xf8, 0xff})
	f.Fuzz(func(_ *testing.T, b []byte) {
		if x, err := ParseTx(b); err == nil {
			_ = x.Hash()
			_, _ = x.From()
		}
	})
}

func TestUnits(t *testing.T) {
	for s, want := range map[string]string{"1.5": "1.5", "0.000000000000000001": "0.000000000000000001", "12": "12", "0": "0"} {
		if n, ok := Units(s, 18); !ok || Ether(n, 18) != want {
			t.Errorf("%s is %v", s, Ether(n, 18))
		}
	}
	for _, s := range []string{"", ".", "1.2.3", "-1", "0x1", "1.0000000000000000001"} {
		if _, ok := Units(s, 18); ok {
			t.Errorf("%q is a number", s)
		}
	}
}
