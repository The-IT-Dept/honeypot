package unix

import (
	"context"
	"crypto/md5" //nolint:gosec // the format of openssl passwd -1
	"crypto/sha256"
	"crypto/sha512"
	"hash"
	"strconv"
	"strings"
)

const crypt64 = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// Crypt is crypt(3). It cannot work a yescrypt hash out, and gives one that is right for no password. ok is false for a
// setting that glibc refuses, and for DES, which nothing here has.
func Crypt(ctx context.Context, password, setting string) (hash string, ok bool) {
	part := strings.SplitN(setting, "$", 4)
	switch {
	case strings.HasPrefix(setting, "$5$"), strings.HasPrefix(setting, "$6$"):
		return SHACrypt(ctx, password, setting[:3], setting[3:]), true
	case strings.HasPrefix(setting, "$1$"):
		return MD5Crypt(password, part[2][:min(len(part[2]), 8)], "$1$"), true
	case strings.HasPrefix(setting, "$y$") && len(part) == 4:
		salt, _, _ := strings.Cut(part[3], "$")
		h := sha512.Sum512([]byte(salt + password))
		for i := range h {
			h[i] = crypt64[h[i]&63]
		}
		return "$y$" + part[2] + "$" + salt + "$" + string(h[:42]) + crypt64[h[42]&15:][:1], true
	}
	return "*0", false
}

// maxRounds bounds what one hash may cost, whatever number of rounds the salt asks for.
const maxRounds = 200_000

// SHACrypt is SHA-256-crypt ($5$) or SHA-512-crypt ($6$), as glibc has them. The salt may begin with rounds=N$.
func SHACrypt(ctx context.Context, password, magic, salt string) string {
	newHash := sha256.New
	if magic == "$6$" {
		newHash = sha512.New
	}
	rounds, given := 5000, ""
	if r, ok := strings.CutPrefix(salt, "rounds="); ok {
		if n, rest, ok := strings.Cut(r, "$"); ok {
			if v, err := strconv.Atoi(n); err == nil {
				rounds = min(max(v, 1000), 999_999_999)
				given, salt = "rounds="+strconv.Itoa(rounds)+"$", rest
				rounds = min(rounds, maxRounds)
			}
		}
	}
	salt, _, _ = strings.Cut(salt, "$")
	salt = salt[:min(len(salt), 16)]
	pw, sl := []byte(password), []byte(salt)
	sum := func(parts ...[]byte) []byte {
		h := newHash()
		for _, p := range parts {
			_, _ = h.Write(p)
		}
		return h.Sum(nil)
	}
	fill := func(b []byte, n int) []byte { // b over and over until there are n bytes
		out := make([]byte, 0, n+len(b))
		for len(out) < n {
			out = append(out, b...)
		}
		return out[:n]
	}
	b := sum(pw, sl, pw)
	h := newHash()
	for _, p := range [][]byte{pw, sl, fill(b, len(pw))} {
		_, _ = h.Write(p)
	}
	for n := len(pw); n > 0; n >>= 1 {
		if n&1 == 1 {
			_, _ = h.Write(b)
		} else {
			_, _ = h.Write(pw)
		}
	}
	a := h.Sum(nil)
	repeat := func(b []byte, n int) []byte {
		h := newHash()
		for range n {
			_, _ = h.Write(b)
		}
		return h.Sum(nil)
	}
	p := fill(repeat(pw, len(pw)), len(pw))
	s := fill(repeat(sl, 16+int(a[0])), len(sl))
	for i := range rounds {
		if i&1023 == 0 && ctx.Err() != nil {
			break
		}
		a = shaRound(h, a, p, s, i)
	}
	order := [][3]int{{0, 21, 42}, {22, 43, 1}, {44, 2, 23}, {3, 24, 45}, {25, 46, 4}, {47, 5, 26}, {6, 27, 48}, {28, 49, 7}, {50, 8, 29}, {9, 30, 51}, {31, 52, 10},
		{53, 11, 32}, {12, 33, 54}, {34, 55, 13}, {56, 14, 35}, {15, 36, 57}, {37, 58, 16}, {59, 17, 38}, {18, 39, 60}, {40, 61, 19}, {62, 20, 41}}
	if magic == "$5$" {
		order = [][3]int{{0, 10, 20}, {21, 1, 11}, {12, 22, 2}, {3, 13, 23}, {24, 4, 14}, {15, 25, 5}, {6, 16, 26}, {27, 7, 17}, {18, 28, 8}, {9, 19, 29}}
	}
	out := []byte(magic + given + salt + "$")
	for _, t := range order {
		out = crypted(out, uint32(a[t[0]])<<16|uint32(a[t[1]])<<8|uint32(a[t[2]]), 4)
	}
	if magic == "$5$" {
		return string(crypted(out, uint32(a[31])<<8|uint32(a[30]), 3))
	}
	return string(crypted(out, uint32(a[63]), 2))
}

func shaRound(h hash.Hash, a, p, s []byte, i int) []byte {
	h.Reset()
	first, last := a, p
	if i&1 == 1 {
		first, last = p, a
	}
	_, _ = h.Write(first)
	if i%3 != 0 {
		_, _ = h.Write(s)
	}
	if i%7 != 0 {
		_, _ = h.Write(p)
	}
	_, _ = h.Write(last)
	return h.Sum(a[:0:0])
}

// crypted appends the low bits of v, six at a time from the bottom.
func crypted(b []byte, v uint32, n int) []byte {
	for ; n > 0; n-- {
		b = append(b, crypt64[v&63])
		v >>= 6
	}
	return b
}

// MD5Crypt is the old BSD password hash.
func MD5Crypt(pw, salt, magic string) string {
	if magic == "" {
		magic = "$1$"
	}
	alt := md5.Sum([]byte(pw + salt + pw)) //nolint:gosec // see above
	b := []byte(pw + magic + salt)
	for i := len(pw); i > 0; i -= 16 {
		b = append(b, alt[:min(i, 16)]...)
	}
	for i := len(pw); i > 0; i >>= 1 {
		if i&1 == 1 {
			b = append(b, 0)
		} else {
			b = append(b, pw[0])
		}
	}
	sum := md5.Sum(b) //nolint:gosec // see above
	for i := range 1000 {
		b = b[:0]
		if i&1 == 1 {
			b = append(b, pw...)
		} else {
			b = append(b, sum[:]...)
		}
		if i%3 != 0 {
			b = append(b, salt...)
		}
		if i%7 != 0 {
			b = append(b, pw...)
		}
		if i&1 == 1 {
			b = append(b, sum[:]...)
		} else {
			b = append(b, pw...)
		}
		sum = md5.Sum(b) //nolint:gosec // see above
	}
	h := []byte(magic + salt + "$")
	for _, t := range [][3]int{{0, 6, 12}, {1, 7, 13}, {2, 8, 14}, {3, 9, 15}, {4, 10, 5}} {
		h = crypted(h, uint32(sum[t[0]])<<16|uint32(sum[t[1]])<<8|uint32(sum[t[2]]), 4)
	}
	return string(crypted(h, uint32(sum[11]), 2))
}
