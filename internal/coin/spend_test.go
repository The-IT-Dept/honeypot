package coin

import (
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"slices"
	"testing"
)

// TestSpend has the example of BIP 143: a transaction that spends an output to a key hash, of which the second input is
// signed by the key it gives.
func TestSpend(t *testing.T) {
	const signed = "01000000000102fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f00000000494830450221008b9d1dc26ba6a9cb62127b02742fa9d754cd3bebf337f7a55d114c8e5cdd30be022040529b194ba3f9281a99f2b1c0a19c0489bc22ede944ccf4ecbab4cc618ef3ed01eeffffffef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff02202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac9093510d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac000247304402203609e17b84f6a7d30c80bfa610b5b4542f32a8a0d5447a12fb1366d7f01cc44a0220573a954c4518331561406f90300e8f3358f51928d43c212a8caed02de67eebee0121025476c2e83188368da1ff3e292e7acafcdb3566bb0ad253f62fc70f07aeee635711000000"
	b, _ := hex.DecodeString(signed)
	x, err := ParseSpend(b)
	if err != nil || hex.EncodeToString(x.Raw()) != signed {
		t.Fatalf("%v: %x", err, x.Raw())
	}
	want := x.In[1].Witness
	d, _ := hex.DecodeString("619c335025c7f4012e556c2a58b2506e30b8511b53ade95ea316fd8c3286feb9")
	k, _ := NewKey(d)
	x.Sign(1, k, 6e8)
	if !slices.EqualFunc(want, x.In[1].Witness, slices.Equal) {
		t.Errorf("signed as %x", x.In[1].Witness)
	}
	if !x.Right(1, k.Point, 6e8) || x.Right(1, k.Point, 5e8) || x.Right(0, k.Point, 6e8) {
		t.Error("the signature is taken for wrong, or a wrong one for right")
	}
	for n := range b { // whatever is cut off is seen
		if _, err := ParseSpend(b[:n]); err == nil {
			t.Errorf("%d of its bytes are a transaction", n)
		}
	}
	for _, a := range []string{"1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2", "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy", "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"} {
		s, ok := Script(a)
		if got, kind := Payee(s); !ok || got != a || kind == "nonstandard" {
			t.Errorf("%s is %x, and that %s %s", a, s, got, kind)
		}
	}
	if _, ok := Script("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5"); ok {
		t.Error("an address with a wrong checksum is one")
	}
}

func TestMove(t *testing.T) {
	k := ed25519.NewKeyFromSeed(make([]byte, 32))
	to := slices.Repeat([]byte{7}, 32)
	m := slices.Concat([]byte{1, 0, 1, 3}, k[32:], to, make([]byte, 32), slices.Repeat([]byte{9}, 32), []byte{1, 2, 2, 0, 1, 12, 2, 0, 0, 0}, binary.LittleEndian.AppendUint64(nil, 5e9))
	b := slices.Concat([]byte{1}, ed25519.Sign(k, m), m)
	if made, ok := NewMove(k, Base58(to), 5e9, Base58(slices.Repeat([]byte{9}, 32))); !ok || !slices.Equal(made, b) {
		t.Errorf("made %x, want %x", made, b)
	}
	x, err := ParseMove(b)
	if err != nil || !x.Signed || len(x.Transfers) != 1 || x.Transfers[0] != (Transfer{Base58(k[32:]), Base58(to), 5e9, ""}) {
		t.Fatalf("%v %+v", err, x)
	}
	for n := range b {
		if _, err := ParseMove(b[:n]); err == nil {
			t.Errorf("%d of its bytes are a transaction", n)
		}
	}
}

func TestTokenAccount(t *testing.T) {
	// The bump of this one is not the first, and so it has both sorts of points.
	seen := map[string]bool{}
	for i := range byte(20) {
		seen[TokenAccount(Base58(slices.Repeat([]byte{i}, 32)), SolanaUSDC)] = true
	}
	if len(seen) != 20 || seen[""] {
		t.Errorf("%v", seen)
	}
	k := ed25519.NewKeyFromSeed(make([]byte, 32))
	if !onCurve(k[32:]) {
		t.Error("a public key is on no curve")
	}
}

func TestMoneroKind(t *testing.T) {
	for i := range byte(30) {
		a := NewMonero(slices.Repeat([]byte{i}, 32), slices.Repeat([]byte{i + 1}, 32)).Address
		if MoneroKind(a) != "address" || MoneroKind(a[:94]+string(a[93])) == "address" && a[93] != a[94] {
			t.Errorf("%s is %q", a, MoneroKind(a))
		}
	}
	if MoneroKind("888tNkZrPN6JsEgekjMnABU4TBzc2Dt29EPAvkRxbANsAnjyPbb3iQ1YBRk1UXcdRsiKc9dhwMVgN5S9cQUiyoogDavup3H") != "subaddress" {
		t.Error("a subaddress is none")
	}
}

func FuzzSpend(f *testing.F) {
	s := &Spend{Version: 2, In: []Input{{Script: []byte{1}, Witness: [][]byte{{1, 2}, {3}}}}, Out: []Output{{Sat: 5, Script: []byte{0x6a, 1, 2}}}}
	f.Add(s.Raw())
	f.Add([]byte{1, 0, 1, 2})
	k, _ := NewKey(Keccak([]byte("x")))
	f.Fuzz(func(t *testing.T, b []byte) {
		if x, err := ParseSpend(b); err == nil {
			if string(x.Raw()) != string(b) && x.witnessed() {
				t.Errorf("%x is written as %x", b, x.Raw())
			}
			for _, o := range x.Out {
				_, _ = Payee(o.Script)
				_ = Assembly(o.Script)
			}
			_ = x.Right(0, k.Point, 1)
		}
		if m, err := ParseMove(b); err == nil && m.Payer == "" {
			t.Errorf("nobody pays for %x", b)
		}
	})
}
