package coin

import (
	"bytes"
	"testing"
)

func TestFilesOfWallets(t *testing.T) {
	root := Trunk(SeedOf(zoo, ""))
	if got, want := Described("wpkh(xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8/84'/0'/0'/0/*)"), 9; len(got) == 0 || got[len(got)-want] != '#' {
		t.Error(got)
	}
	if got := Described("raw(deadbeef)"); got != "raw(deadbeef)#89f8spxm" { // of BIP 380
		t.Error(got)
	}
	w := WalletDat(root, 320100, 1_700_000_000, [][2]string{{root.At(84|Hard, Hard, Hard, 0, 0).Bech(), "a"}})
	if len(w)%page != 0 || !bytes.HasPrefix(w, []byte("SQLite format 3\x00")) || !bytes.Contains(w, []byte(root.Public())) || !bytes.Contains(w, root.Bytes()) {
		t.Errorf("a wallet of %d bytes", len(w))
	}
	if m := NewMonero(make([]byte, 32), make([]byte, 32)); len(m.Address) != 95 || m.Address[0] != '4' {
		t.Error(m)
	}
}
