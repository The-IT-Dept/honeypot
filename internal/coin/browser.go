package coin

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash/crc32"

	"golang.org/x/crypto/nacl/secretbox"
)

// What a browser's wallets leave in its profile.

// MetaMask is the vault of that wallet, as its older releases wrote it: a phrase under a password. noise are 48 bytes.
func MetaMask(phrase, password string, noise []byte) string {
	b, _ := json.Marshal([]any{map[string]any{"type": "HD Key Tree", "data": map[string]any{"mnemonic": phrase, "numberOfAccounts": 1, "hdPath": "m/44'/60'/0'/0"}}})
	salt, iv := noise[:32], noise[32:48]
	key, err := pbkdf2.Key(sha256.New, password, salt, 10_000, 32)
	if err != nil {
		return ""
	}
	c, err := aes.NewCipher(key)
	if err != nil {
		return ""
	}
	g, err := cipher.NewGCMWithNonceSize(c, len(iv))
	if err != nil {
		return ""
	}
	e := base64.StdEncoding
	return fmt.Sprintf(`{"data":"%s","iv":"%s","salt":"%s"}`, e.EncodeToString(g.Seal(nil, iv, b, nil)), e.EncodeToString(iv), e.EncodeToString(salt)) //nolint:gosec // the same nonce each time is what makes the file the same
}

// Phantom is what that wallet keeps: a key under the password, and what is locked with that key. noise are 112 bytes.
func Phantom(secret []byte, password string, noise []byte) (key, vault string) {
	salt, n1, n2, inner := noise[:16], noise[16:40], noise[40:64], noise[64:96]
	k, err := pbkdf2.Key(sha256.New, password, salt, 10_000, 32)
	if err != nil {
		return "", ""
	}
	one := secretbox.Seal(nil, inner, (*[24]byte)(n1), (*[32]byte)(k))
	two := secretbox.Seal(nil, secret, (*[24]byte)(n2), (*[32]byte)(inner))
	return fmt.Sprintf(`{"encryptedKey":{"digest":"sha256","encrypted":"%s","iterations":10000,"kdf":"pbkdf2","nonce":"%s","salt":"%s"},"version":1}`, Base58(one), Base58(n1), Base58(salt)),
		fmt.Sprintf(`{"content":{"encrypted":"%s","nonce":"%s"},"version":1}`, Base58(two), Base58(n2))
}

var castagnoli = crc32.MakeTable(crc32.Castagnoli)

// journal is a log of LevelDB: each of the records in the blocks of 32 KB that such a file has.
func journal(records ...[]byte) (out []byte) {
	const block = 32 << 10
	for _, r := range records {
		for first := true; first || len(r) > 0; first = false {
			room := block - len(out)%block
			if room < 7 {
				out = append(out, make([]byte, room)...)
				room = block
			}
			n := min(len(r), room-7)
			kind := byte(3) // in the middle
			switch last := n == len(r); {
			case first && last:
				kind = 1
			case first:
				kind = 2
			case last:
				kind = 4
			}
			c := crc32.Update(crc32.Checksum([]byte{kind}, castagnoli), castagnoli, r[:n])
			out = le32(out, (c>>15|c<<17)+0xa282ead8)
			out = append(binary.LittleEndian.AppendUint16(out, uint16(n)), kind) //nolint:gosec // within a block
			out = append(out, r[:n]...)
			r = r[n:]
		}
	}
	return out
}

func batch(seq uint64, kv ...string) []byte {
	b := le32(le64(nil, seq), uint32(len(kv)/2)) //nolint:gosec // few
	for i, s := range kv {
		if i%2 == 0 {
			b = append(b, 1)
		}
		b = append(binary.AppendUvarint(b, uint64(len(s))), s...)
	}
	return b
}

// LevelDB are the files of a small database, by name: pairs of a key and a value, as an extension of Chrome stores them.
func LevelDB(kv ...string) map[string][]byte {
	const order = "leveldb.BytewiseComparator"
	edit := append([]byte{1, byte(len(order))}, order...)
	edit = append(edit, 2, 0, 3, 2, 4, 0) // the number of the log, of the next file, and of the last write
	var l [][]byte
	for i := 0; i+1 < len(kv); i += 2 {
		l = append(l, batch(uint64(i/2+1), kv[i], kv[i+1])) //nolint:gosec // few
	}
	return map[string][]byte{"000003.log": journal(l...), "MANIFEST-000001": journal(edit), "CURRENT": []byte("MANIFEST-000001\n"), "LOCK": {}}
}
