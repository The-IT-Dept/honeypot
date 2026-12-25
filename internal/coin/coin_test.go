package coin

import (
	"encoding/hex"
	"math/big"
	"testing"
)

func unhex(s string) []byte { b, _ := hex.DecodeString(s); return b }

// The phrase is the one that every test of a wallet uses, and what comes of it is in the documents of each.
const zoo = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

func TestKnownAnswers(t *testing.T) {
	root := Trunk(SeedOf(zoo, ""))
	eth, btc := root.At(44|Hard, 60|Hard, Hard, 0, 0), root.At(84|Hard, Hard, Hard)
	for _, x := range [][3]string{
		{"keccak", hex.EncodeToString(Keccak(nil)), "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"},
		{"phrase", Phrase(make([]byte, 16)), zoo},
		{"seed", hex.EncodeToString(SeedOf(zoo, "TREZOR"))[:32], "c55257c360c07c72029aebc1b53c05ed"},
		{"ethereum", eth.Address().String(), "0x9858EfFD232B4033E47d90003D41EC34EcaEda94"},
		{"bitcoin", btc.At(0, 0).Bech(), "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"},
		{"wif", btc.At(0, 0).WIF(), "KyZpNDKnfs94vbrwhJneDi77V6jF64PWPF8x5cdJb8ifgg2DUc9d"},
		{"solana", Base58(Solana(SeedOf(zoo, ""))[32:]), "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk"},
		{"xprv", Trunk(unhex("000102030405060708090a0b0c0d0e0f")).At(Hard, 1).Private(), "xprv9wTYmMFdV23N2TdNG573QoEsfRrWKQgWeibmLntzniatZvR9BmLnvSxqu53Kw1UmYPxLgboyZQaXwTCg8MSY3H2EU4pWcQDnRnrVA1xe8fs"},
		{"xpub", Trunk(unhex("000102030405060708090a0b0c0d0e0f")).At(Hard, 1).Public(), "xpub6ASuArnXKPbfEwhqN6e3mwBcDTgzisQN1wXN9BJcM47sSikHjJf3UFHKkNAWbWMiGj7Wf5uMash7SyYq527Hqck2AxYysAA7xmALppuCkwQ"},
	} {
		if x[1] != x[2] {
			t.Errorf("%s is %s, not %s", x[0], x[1], x[2])
		}
	}
	for s, want := range map[string]bool{zoo: true, "abandon " + zoo[:len(zoo)-6]: false, "a b c": false} {
		if IsPhrase(s) != want {
			t.Errorf("IsPhrase(%q) is not %v", s, want)
		}
	}
}

func TestSignatures(t *testing.T) {
	k, _ := NewKey(unhex("0000000000000000000000000000000000000000000000000000000000000001"))
	h := Keccak([]byte("a"))
	s := k.Sign(h)
	if p, err := Recover(h, s); err != nil || p.X.Cmp(k.X) != 0 || p.Y.Cmp(k.Y) != 0 {
		t.Errorf("the key is not found again: %v", err)
	}
	crowd, by := Series(big.NewInt(12345), 40), NewSigner(big.NewInt(999), 40)
	for i, k := range crowd {
		if one, _ := NewKey(k.Bytes()); one.X.Cmp(k.X) != 0 {
			t.Fatalf("key %d of the series is another", i)
		}
		if p, err := Recover(h, by.Sign(i, k, h)); err != nil || p.X.Cmp(k.X) != 0 {
			t.Fatalf("signature %d: %v", i, err)
		}
	}
}

func TestAddresses(t *testing.T) {
	for _, b := range [][]byte{{}, {0, 0, 1}, unhex("00f54a5851e9372b87810a8e60cdd2e7cfd80b6e31")} {
		if got, err := FromCheck58(Check58(b)); len(b) > 0 && (err != nil || string(got) != string(b)) {
			t.Errorf("%x comes back as %x: %v", b, got, err)
		}
	}
	for _, s := range []string{"bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu", "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr"} {
		if v, p, err := FromSegwit("bc", s); err != nil || Segwit("bc", v, p) != s {
			t.Errorf("%s: %v", s, err)
		}
		if _, _, err := FromSegwit("bc", s[:20]+"z"+s[21:]); err == nil {
			t.Errorf("a wrong %s passes", s)
		}
	}
}

func BenchmarkSign(b *testing.B) {
	k, _ := NewKey(Keccak([]byte("k")))
	for b.Loop() {
		k.Sign(k.Bytes())
	}
}

func BenchmarkBlock(b *testing.B) {
	for b.Loop() {
		l, s := Series(big.NewInt(77777), 150), NewSigner(big.NewInt(88888), 150)
		for i := range l {
			s.Sign(i, l[i], l[i].Bytes())
		}
	}
}
