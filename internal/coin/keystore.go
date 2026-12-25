package coin

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/scrypt"
)

// The cost of the files that geth writes with --lightkdf: 4 MB and some milliseconds. The usual one takes 256 MB, which
// no visitor may make this process hold.
const (
	scryptN = 1 << 12
	scryptP = 6
)

// Keystore is a file of geth's keystore: a private key under a password (Web3 Secret Storage, version 3). noise are
// the 64 bytes that such a file has at random.
func Keystore(k Key, password string, noise []byte) []byte {
	salt, iv, id := noise[:32], noise[32:48], noise[48:64]
	d, err := scrypt.Key([]byte(password), salt, scryptN, 8, scryptP, 32)
	if err != nil {
		return nil
	}
	text := make([]byte, 32)
	flip(d[:16], iv, text, k.Bytes())
	id[6], id[8] = id[6]&0x0f|0x40, id[8]&0x3f|0x80
	a := k.Address()
	return fmt.Appendf(nil, `{"address":"%x","crypto":{"cipher":"aes-128-ctr","ciphertext":"%x","cipherparams":{"iv":"%x"},"kdf":"scrypt","kdfparams":{"dklen":32,"n":%d,"p":%d,"r":8,"salt":"%x"},"mac":"%x"},"id":"%x-%x-%x-%x-%x","version":3}`,
		a[:], text, iv, scryptN, scryptP, salt, Keccak(d[16:32], text), id[:4], id[4:6], id[6:8], id[8:10], id[10:])
}

func flip(key, iv, to, from []byte) {
	if b, err := aes.NewCipher(key); err == nil && len(iv) == aes.BlockSize {
		cipher.NewCTR(b, iv).XORKeyStream(to, from)
	}
}

// KeystoreName is the name geth gives the file.
func KeystoreName(a Address, at time.Time) string {
	return "UTC--" + at.UTC().Format("2006-01-02T15-04-05.000000000Z") + "--" + hex.EncodeToString(a[:])
}

// ErrDecrypt is what geth says of a wrong password.
var ErrDecrypt = errors.New("could not decrypt key with given password")

// OpenKeystore is the key in such a file. It takes only files that cost no more than ours.
func OpenKeystore(b []byte, password string) (Key, error) {
	var f struct {
		Crypto struct {
			Ciphertext   string
			Cipherparams struct{ IV string }
			KDF          string
			KDFParams    struct {
				N, P, R int
				Salt    string
			}
			MAC string
		}
		Version int
	}
	if len(b) > 4096 || json.Unmarshal(b, &f) != nil || f.Version != 3 {
		return Key{}, errors.New("invalid keystore file")
	}
	c := f.Crypto
	if p := c.KDFParams; c.KDF != "scrypt" || p.N < 2 || p.R != 8 || p.P < 1 || p.P > scryptP || p.N > scryptN {
		return Key{}, ErrDecrypt
	}
	hx := func(s string) []byte { b, _ := hex.DecodeString(strings.TrimPrefix(s, "0x")); return b }
	text := hx(c.Ciphertext)
	d, err := scrypt.Key([]byte(password), hx(c.KDFParams.Salt), c.KDFParams.N, 8, c.KDFParams.P, 32)
	if err != nil || len(text) != 32 || string(Keccak(d[16:32], text)) != string(hx(c.MAC)) {
		return Key{}, ErrDecrypt
	}
	out := make([]byte, 32)
	flip(d[:16], hx(c.Cipherparams.IV), out, text)
	k, ok := NewKey(out)
	if !ok {
		return Key{}, ErrDecrypt
	}
	return k, nil
}
