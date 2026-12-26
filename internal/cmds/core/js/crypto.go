package js

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des" //nolint:gosec // programs ask for it
	"crypto/hmac"
	"crypto/md5"  //nolint:gosec // as above
	"crypto/sha1" //nolint:gosec // as above
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"crypto/subtle"
	encodings "encoding"
	"encoding/binary"
	"errors"
	"hash"
	"hash/crc32"
	"io"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/ripemd160"     //nolint:staticcheck,gosec // as above
	"golang.org/x/crypto/salsa20/salsa" //nolint:staticcheck // what scrypt is made of

	"github.com/the-it-dept/honeypot/internal/cmds/core/unix"
)

var hashes = map[string]func() hash.Hash{
	"md5": md5.New, "sha1": sha1.New, "sha224": sha256.New224, "sha256": sha256.New, "sha384": sha512.New384, "sha512": sha512.New, "sha512-256": sha512.New512_256, "sha512-224": sha512.New512_224,
	"sha3-224": func() hash.Hash { return sha3.New224() }, "sha3-256": func() hash.Hash { return sha3.New256() }, "sha3-384": func() hash.Hash { return sha3.New384() }, "sha3-512": func() hash.Hash { return sha3.New512() },
	"ripemd160":  ripemd160.New,
	"blake2b512": func() hash.Hash { h, _ := blake2b.New512(nil); return h }, "blake2s256": func() hash.Hash { h, _ := blake2s.New256(nil); return h },
}

func hashNamed(s string) func() hash.Hash {
	if len(s) > 40 {
		return nil
	}
	s = strings.ToLower(s)
	s = strings.TrimPrefix(strings.TrimSuffix(s, "withrsaencryption"), "rsa-")
	switch s {
	case "rmd160", "ripemd", "ripemd-160":
		s = "ripemd160"
	case "sha512/256", "sha512/224":
		s = strings.Replace(s, "/", "-", 1)
	case "sha-1", "sha-224", "sha-256", "sha-384", "sha-512":
		s = "sha" + s[4:]
	}
	return hashes[s]
}

type (
	hashing struct {
		h   hash.Hash
		new func() hash.Hash
	}
	// ciphering is what createCipheriv and createDecipheriv give.
	ciphering struct {
		block   cipher.Block
		mode    string
		seal    bool
		chain   cipher.BlockMode
		stream  cipher.Stream
		left    []byte // what did not fill a block
		pad     bool
		key, iv []byte
		all     []byte // of GCM: the plain text so far
		aad     []byte
		tag     []byte
		done    bool
	}
)

func (h *hashing) weigh(w *weigher) { w.n += 400 }
func (c *ciphering) weigh(w *weigher) {
	w.n += 800 + int64(cap(c.left)+cap(c.all)+cap(c.aad))
}

func (in *Interp) hashOf(v any) *hashing {
	if o, ok := v.(*Object); ok {
		if h, ok := o.in.(*hashing); ok {
			return h
		}
	}
	panic(in.typeError("Illegal invocation"))
}

func (in *Interp) cipherOf(v any) *ciphering {
	if o, ok := v.(*Object); ok {
		if h, ok := o.in.(*ciphering); ok {
			return h
		}
	}
	panic(in.typeError("Illegal invocation"))
}

// ciphers is what the modules crypto and zlib have from this package.
func (in *Interp) ciphers(o *Object) {
	bytesAt := func(a []any, i int) []byte { b, _ := bytesOf(arg(a, i)); return b }
	in.methods(o, "-",
		m{"hashNew", 2, func(_ any, a []any) any {
			f := hashNamed(in.str(arg(a, 0)))
			if f == nil {
				return null
			}
			h := &hashing{h: f(), new: f}
			if key, ok := bytesOf(arg(a, 1)); ok {
				in.step(len(key) / 64)
				h.h = hmac.New(f, key)
			}
			in.charge(400)
			x := in.object()
			x.proto, x.in = nil, h
			return x
		}},
		m{"hashAdd", 2, func(_ any, a []any) any {
			h := in.hashOf(arg(a, 0))
			for b := bytesAt(a, 1); len(b) > 0; {
				n := min(len(b), 64<<10)
				_, _ = h.h.Write(b[:n])
				b = b[n:]
				in.step(n / 64)
			}
			return nil
		}},
		m{"hashSum", 1, func(_ any, a []any) any { return in.buffer(in.hashOf(arg(a, 0)).h.Sum(nil)) }},
		m{"hashCopy", 1, func(_ any, a []any) any {
			h := in.hashOf(arg(a, 0))
			c := &hashing{h: h.new(), new: h.new}
			if m, ok := h.h.(encodings.BinaryMarshaler); ok {
				if b, err := m.MarshalBinary(); err == nil {
					if u, ok := c.h.(encodings.BinaryUnmarshaler); ok {
						_ = u.UnmarshalBinary(b)
					}
				}
			}
			in.charge(400)
			x := in.object()
			x.proto, x.in = nil, c
			return x
		}},
		m{"randomBytes", 1, func(_ any, a []any) any {
			n := in.int(arg(a, 0), 0)
			in.sized(n)
			b := make([]byte, n)
			unix.Random(b)
			return in.buffer(b)
		}},
		m{"sameTime", 2, func(_ any, a []any) any { return subtle.ConstantTimeCompare(bytesAt(a, 0), bytesAt(a, 1)) == 1 }},
		m{"pbkdf2", 5, func(_ any, a []any) any {
			f := hashNamed(in.str(arg(a, 4)))
			if f == nil {
				return null
			}
			return in.buffer(in.pbkdf2(f, bytesAt(a, 0), bytesAt(a, 1), in.int(arg(a, 2), 1), in.int(arg(a, 3), 0)))
		}},
		m{"scrypt", 7, func(_ any, a []any) any {
			n, r, p, size, most := in.int(arg(a, 2), 0), in.int(arg(a, 3), 0), in.int(arg(a, 4), 0), in.int(arg(a, 5), 0), in.whole(arg(a, 6))
			if n < 2 || n&(n-1) != 0 || r < 1 || p < 1 || r > 1<<20 || p > 1<<20 || r*p >= 1<<30 {
				return "Invalid scrypt params"
			}
			if 128*float64(n)*float64(r)+float64(128*r*p) > most {
				return "Invalid scrypt params: memory limit exceeded"
			}
			return in.buffer(in.scrypt(bytesAt(a, 0), bytesAt(a, 1), n, r, p, size))
		}},
		m{"cipherNew", 5, func(_ any, a []any) any {
			c, bad := in.newCipher(in.str(arg(a, 0)), bytesAt(a, 1), bytesAt(a, 2), arg(a, 2) == null, truth(arg(a, 3)))
			if bad != "" {
				return bad
			}
			x := in.object()
			x.proto, x.in = nil, c
			return x
		}},
		m{"cipherAdd", 2, func(_ any, a []any) any { return in.buffer(in.cipherOf(arg(a, 0)).add(in, bytesAt(a, 1))) }},
		m{"cipherEnd", 1, func(_ any, a []any) any {
			b, bad := in.cipherOf(arg(a, 0)).end(in)
			if bad != "" {
				return bad
			}
			return in.buffer(b)
		}},
		m{"cipherAAD", 2, func(_ any, a []any) any {
			c := in.cipherOf(arg(a, 0))
			in.charge(len(bytesAt(a, 1)))
			c.aad = append(c.aad, bytesAt(a, 1)...)
			return nil
		}},
		m{"cipherTag", 2, func(_ any, a []any) any {
			c := in.cipherOf(arg(a, 0))
			if b, ok := bytesOf(arg(a, 1)); ok {
				if c.mode != "gcm" || c.seal || len(b) > 16 || len(b) < 4 {
					return false
				}
				c.tag = slices.Clone(b)
				return true
			}
			if c.tag == nil || !c.seal || !c.done {
				return null
			}
			return in.buffer(slices.Clone(c.tag))
		}},
		m{"cipherPad", 2, func(_ any, a []any) any { in.cipherOf(arg(a, 0)).pad = truth(arg(a, 1)); return nil }},
		m{"cipherInfo", 1, func(_ any, a []any) any {
			size, mode, _ := cipherNamed(in.str(arg(a, 0)))
			if size == 0 {
				return null
			}
			iv := 16
			switch mode {
			case "gcm":
				iv = 12
			case "ecb":
				iv = 0
			}
			return in.array([]any{mode, float64(size), float64(iv)})
		}},
		m{"deflate", 3, func(_ any, a []any) any { return in.deflate(in.str(arg(a, 0)), bytesAt(a, 1), in.int(arg(a, 2), -1)) }},
		m{"inflate", 3, func(_ any, a []any) any { return in.inflate(in.str(arg(a, 0)), bytesAt(a, 1)) }},
		m{"crc32", 2, func(_ any, a []any) any {
			in.step(len(bytesAt(a, 0)) / 32)
			return float64(crc32.Update(uint32Of(in.whole(arg(a, 1))), crc32.IEEETable, bytesAt(a, 0)))
		}},
	)
}

func (in *Interp) pbkdf2(f func() hash.Hash, key, salt []byte, n, size int) []byte {
	in.sized(size + 64)
	h := hmac.New(f, key)
	in.step(len(key)/64 + 4)
	var out, sum []byte
	for block := uint32(1); len(out) < size; block++ {
		h.Reset()
		_, _ = h.Write(salt)
		_ = binary.Write(h, binary.BigEndian, block)
		in.step(len(salt)/64 + 4)
		sum = h.Sum(sum[:0])
		all := slices.Clone(sum)
		for range n - 1 {
			h.Reset()
			_, _ = h.Write(sum)
			sum = h.Sum(sum[:0])
			for i, c := range sum {
				all[i] ^= c
			}
			in.step(4)
		}
		out = append(out, all...)
	}
	return out[:size]
}

// scrypt is that of RFC 7914, which can be stopped.
func (in *Interp) scrypt(key, salt []byte, n, r, p, size int) []byte {
	b := in.pbkdf2(sha256.New, key, salt, 1, p*128*r)
	if 128*float64(r)*float64(n) > 40<<20 {
		panic(outOfMemory{})
	}
	in.charge(128 * r * (n + 2))
	defer func() { in.making -= int64(128 * r * n) }()
	v, x, y := make([][64]byte, 2*r*n), make([][64]byte, 2*r), make([][64]byte, 2*r)
	mix := func() {
		last := x[2*r-1]
		for i := range x {
			for j := range last {
				last[j] ^= x[i][j]
			}
			salsa.Core208(&last, &last)
			y[i/2+i%2*r] = last
		}
		x, y = y, x
		in.step(2 * r)
	}
	for i := range p {
		part := b[i*128*r:]
		for j := range x {
			copy(x[j][:], part[64*j:])
		}
		for j := range n {
			copy(v[2*r*j:], x)
			mix()
		}
		for range n {
			j := int(binary.LittleEndian.Uint32(x[2*r-1][:])) & (n - 1)
			for l := range x {
				subtle.XORBytes(x[l][:], x[l][:], v[2*r*j+l][:])
			}
			mix()
		}
		for j := range x {
			copy(part[64*j:], x[j][:])
		}
	}
	return in.pbkdf2(sha256.New, key, b, 1, size)
}

// cipherNamed takes the name of a cipher apart.
func cipherNamed(s string) (size int, mode, kind string) {
	if len(s) > 40 {
		return 0, "", ""
	}
	s = strings.ToLower(s)
	switch s {
	case "aes128", "aes192", "aes256":
		s = "aes-" + s[3:] + "-cbc"
	case "id-aes128-gcm", "id-aes192-gcm", "id-aes256-gcm":
		s = "aes-" + s[6:]
	case "des3", "des-ede3":
		s = "des-ede3-cbc"
	}
	if s == "des-ede3-cbc" {
		return 24, "cbc", "des"
	}
	f := strings.Split(s, "-")
	if len(f) == 3 && f[0] == "aes" && slices.Contains([]string{"cbc", "ctr", "ecb", "gcm", "cfb", "cfb8", "ofb"}, f[2]) {
		if n, _ := strconv.Atoi(f[1]); n == 128 || n == 192 || n == 256 {
			return n / 8, f[2], "aes"
		}
	}
	return 0, "", ""
}

func (in *Interp) newCipher(name string, key, iv []byte, noIV, seal bool) (*ciphering, string) {
	size, mode, kind := cipherNamed(name)
	if size == 0 {
		in.unknown("cipher " + name)
		return nil, "Unknown cipher"
	}
	if long := map[string]int{"ecb": 0, "gcm": max(1, len(iv))}; len(key) != size {
		want, ok := long[mode]
		if !ok {
			want = map[bool]int{true: 8, false: 16}[kind == "des"]
		}
		if len(iv) != want { // it is looked at first
			return nil, "Invalid initialization vector"
		}
		return nil, "Invalid key length"
	}
	in.charge(800 + len(iv))
	c := &ciphering{mode: mode, seal: seal, pad: true, key: slices.Clone(key), iv: slices.Clone(iv)}
	var err error
	if kind == "des" {
		c.block, err = des.NewTripleDESCipher(key) //nolint:gosec // as above
	} else {
		c.block, err = aes.NewCipher(key)
	}
	if err != nil {
		return nil, "Invalid key length"
	}
	switch {
	case mode == "ecb":
		if len(iv) > 0 {
			return nil, "Invalid initialization vector"
		}
		return c, ""
	case mode == "gcm":
		if len(iv) == 0 {
			return nil, "Invalid initialization vector"
		}
		if len(iv) == 12 {
			c.stream = cipher.NewCTR(c.block, append(slices.Clone(iv), 0, 0, 0, 2))
		}
		return c, ""
	case noIV || len(iv) != c.block.BlockSize():
		return nil, "Invalid initialization vector"
	}
	switch {
	case mode == "ctr":
		c.stream = cipher.NewCTR(c.block, iv)
	case mode == "ofb":
		c.stream = cipher.NewOFB(c.block, iv) //nolint:staticcheck // programs ask for it
	case mode == "cfb" && seal:
		c.stream = cipher.NewCFBEncrypter(c.block, iv) //nolint:staticcheck // as above
	case mode == "cfb":
		c.stream = cipher.NewCFBDecrypter(c.block, iv) //nolint:staticcheck // as above
	case mode == "cfb8":
		c.stream = &cfb8{b: c.block, r: slices.Clone(iv), seal: seal}
	case seal:
		c.chain = cipher.NewCBCEncrypter(c.block, iv)
	default:
		c.chain = cipher.NewCBCDecrypter(c.block, iv)
	}
	return c, ""
}

type cfb8 struct {
	b    cipher.Block
	r    []byte
	seal bool
}

func (c *cfb8) XORKeyStream(to, from []byte) {
	var out [aes.BlockSize]byte
	for i, x := range from {
		c.b.Encrypt(out[:], c.r)
		y := x ^ out[0]
		copy(c.r, c.r[1:])
		if c.r[len(c.r)-1] = y; !c.seal {
			c.r[len(c.r)-1] = x
		}
		to[i] = y
	}
}

func (c *ciphering) add(in *Interp, b []byte) []byte {
	in.sized(len(b) + 32)
	in.step(len(b) / 64)
	if c.mode == "gcm" {
		out := make([]byte, len(b))
		if c.stream != nil {
			c.stream.XORKeyStream(out, b)
		} else if g, err := cipher.NewGCMWithNonceSize(c.block, len(c.iv)); err == nil {
			in.sized(len(c.all) + len(b) + 32)
			in.step(len(c.all) / 64)
			subtle.XORBytes(out, b, g.Seal(nil, c.iv, make([]byte, len(c.all)+len(b)), nil)[len(c.all):])
		}
		in.sized(len(c.all) + len(b))
		if c.seal {
			c.all = append(c.all, b...)
		} else {
			c.all = append(c.all, out...)
		}
		return out
	}
	if c.stream != nil {
		out := make([]byte, len(b))
		c.stream.XORKeyStream(out, b)
		return out
	}
	c.left = append(c.left, b...)
	size := c.block.BlockSize()
	n := len(c.left) / size * size
	if !c.seal && c.pad && n == len(c.left) && n > 0 { // the last block may have to be cut
		n -= size
	}
	out := make([]byte, n)
	c.crypt(out, c.left[:n])
	c.left = append([]byte{}, c.left[n:]...)
	return out
}

func (c *ciphering) crypt(to, from []byte) {
	if c.chain != nil {
		c.chain.CryptBlocks(to, from)
		return
	}
	for i := 0; i < len(from); i += c.block.BlockSize() {
		if c.seal {
			c.block.Encrypt(to[i:], from[i:])
		} else {
			c.block.Decrypt(to[i:], from[i:])
		}
	}
}

const (
	badDecrypt = "error:1C800064:Provider routines::bad decrypt"
	badLength  = "error:1C80006B:Provider routines::wrong final block length"
	badData    = "error:1C80006A:Provider routines::data not multiple of block length"
)

func (c *ciphering) end(in *Interp) (b []byte, bad string) {
	if c.done {
		return nil, "Unsupported state"
	}
	c.done = true
	if c.mode == "gcm" {
		g, err := cipher.NewGCMWithNonceSize(c.block, len(c.iv))
		if err != nil {
			return nil, "Unsupported state"
		}
		in.sized(len(c.all) + 32)
		in.step(len(c.all) / 32)
		s := g.Seal(nil, c.iv, c.all, c.aad)
		tag := s[len(c.all):]
		if c.seal {
			c.tag = slices.Clone(tag)
			return nil, ""
		}
		if c.tag == nil || subtle.ConstantTimeCompare(tag[:len(c.tag)], c.tag) != 1 {
			return nil, "Unsupported state or unable to authenticate data"
		}
		return nil, ""
	}
	if c.stream != nil {
		return nil, ""
	}
	size := c.block.BlockSize()
	switch {
	case c.seal && c.pad:
		n := size - len(c.left)
		out := append(c.left, bytes.Repeat([]byte{byte(n)}, n)...) //nolint:gosec // at most 16
		c.crypt(out, out)
		return out, ""
	case c.seal || !c.pad:
		if len(c.left) != 0 {
			if c.seal {
				return nil, badData
			}
			return nil, badLength
		}
		return nil, ""
	case len(c.left) != size:
		return nil, badLength
	}
	out := make([]byte, size)
	c.crypt(out, c.left)
	n := int(out[size-1])
	if n == 0 || n > size || !bytes.Equal(out[size-n:], bytes.Repeat(out[size-1:], n)) {
		return nil, badDecrypt
	}
	return out[:size-n], ""
}

// deflate packs b.
func (in *Interp) deflate(how string, b []byte, level int) any {
	in.sized(1<<20 + len(b)) // what a writer of flate has for itself
	in.step(len(b) / 8)
	var out bytes.Buffer
	var w io.WriteCloser
	if level < -1 || level > 9 {
		level = -1
	}
	switch how {
	case "gzip":
		z, _ := gzip.NewWriterLevel(&out, level)
		z.OS = 3
		w = z
	case "deflate":
		w, _ = zlib.NewWriterLevel(&out, level)
	default:
		w, _ = flate.NewWriter(&out, level)
	}
	for len(b) > 0 {
		n := min(len(b), 64<<10)
		_, _ = w.Write(b[:n])
		b = b[n:]
		in.step(1024)
	}
	_ = w.Close()
	in.making -= 1 << 20
	return in.buffer(out.Bytes())
}

// inflate unpacks b, or gives the code and the text of what is wrong.
func (in *Interp) inflate(how string, b []byte) any {
	in.charge(64 << 10)
	var r io.Reader
	var err error
	from := bytes.NewReader(b)
	switch {
	case len(b) == 0:
		return "Z_BUF_ERROR unexpected end of file"
	case how == "gzip" && b[0] != 0x1f, how == "deflate" && len(b) > 1 && (int(b[0])<<8|int(b[1]))%31 != 0:
		return "Z_DATA_ERROR incorrect header check"
	case how == "gzip" || how == "unzip" && b[0] == 0x1f:
		r, err = gzip.NewReader(from)
	case how == "deflate" || how == "unzip":
		r, err = zlib.NewReader(from)
	default:
		r = flate.NewReader(from)
	}
	if err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
			return "Z_BUF_ERROR unexpected end of file"
		}
		return "Z_DATA_ERROR incorrect header check"
	}
	var out []byte
	part := make([]byte, 32<<10)
	for {
		n, err := r.Read(part)
		in.sized(len(out) + n)
		in.making -= int64(len(out))
		out = append(out, part[:n]...)
		in.step(n / 32)
		switch {
		case errors.Is(err, io.EOF):
			return in.buffer(out)
		case errors.Is(err, io.ErrUnexpectedEOF):
			return "Z_BUF_ERROR unexpected end of file"
		case errors.Is(err, gzip.ErrChecksum), errors.Is(err, zlib.ErrChecksum):
			return "Z_DATA_ERROR incorrect data check"
		case err != nil:
			return "Z_DATA_ERROR invalid block type"
		}
	}
}
