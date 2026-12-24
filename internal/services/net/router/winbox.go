package router

import (
	"context"
	"crypto/rand"

	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/svc"
)

type winbox struct{}

// NewWinbox makes the Winbox service. It has no options. The user's name arrives in clear; the password never does.
func NewWinbox(d svc.Deps) (any, error) { return winbox{}, wire.Options(d, "winbox") }

func (winbox) Serve(_ context.Context, c *svc.Conn) {
	r := wire.NewReader(c)
	defer r.Release()
	h, err := r.Next(2, 2)
	if err != nil || h[1] != 6 && h[1] != 5 {
		// RouterOS before 6.43 read files for anybody who asked, by messages that start "M2".
		_, _ = r.Peek(16)
		b := append(h, r.Rest()...)
		if len(b) > 6 && string(b[4:6]) == "M2" {
			c.Sess.Tag("winbox-exploit")
		}
		wire.Payload(c.Sess, b, "not a Winbox login")
		return
	}
	b, err := r.Next(int(h[0]), 255)
	if err != nil {
		wire.Payload(c.Sess, append(h, b...), "cut short")
		return
	}
	random := func(head []byte, n int, tail ...byte) []byte {
		k := make([]byte, n)
		_, _ = rand.Read(k)
		return append(append(head, k...), tail...)
	}
	if h[1] == 5 { // the old key exchange
		wire.Command(c.Sess, "hello", "key_exchange", "DH")
		_, _ = c.Write(random([]byte{0xf8, 5}, 248))
		return
	}
	if len(b) < 34 || b[len(b)-34] != 0 { // name, NUL, a public key of 32 bytes and its sign
		wire.Payload(c.Sess, append(h, b...), "not a Winbox login")
		return
	}
	user := string(b[:len(b)-34])
	reply := random([]byte{0x31, 6}, 32, 0)
	if user == "" {
		wire.Command(c.Sess, "hello")
		reply[0] = 0x21
	} else {
		wire.Login(c.Sess, user, "", false, "method", "EC-SRP5", "note", "sent, not readable")
		reply = random(reply, 16)
	}
	if _, err := c.Write(reply); err != nil {
		return
	}
	if h, err := r.Next(2, 2); err == nil {
		_, _ = r.Next(int(h[0]), 255) // its proof that it knows the password, which tells us nothing
	}
}
