package core

import (
	"context"
	"crypto/sha512"

	"github.com/the-it-dept/honeypot/internal/cmds/core/unix"
)

const crypt64 = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

func saltOf(n int) string {
	b := make([]byte, n)
	_, _ = noise().Read(b)
	for i := range b {
		b[i] = crypt64[b[i]&63]
	}
	return string(b)
}

func noiseByte() byte {
	var b [1]byte
	_, _ = noise().Read(b[:])
	return b[0]
}

// yescrypt looks like the hash Ubuntu puts in /etc/shadow. The password is in the events; nobody needs to check it here.
func yescrypt(password string) string {
	salt := saltOf(21) + crypt64[noiseByte()&3:][:1] // the last ones of each carry two and four bits
	h := sha512.Sum512([]byte(salt + password))
	for i := range h {
		h[i] = crypt64[h[i]&63]
	}
	return "$y$j9T$" + salt + "$" + string(h[:42]) + crypt64[h[42]&15:][:1]
}

func shaCrypt(ctx context.Context, password, magic, salt string) string {
	return unix.SHACrypt(ctx, password, magic, salt)
}

func md5crypt(pw, salt, magic string) string { return unix.MD5Crypt(pw, salt, magic) }
