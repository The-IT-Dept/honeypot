// Package grpctest calls gRPC methods in tests.
package grpctest

import (
	"bytes"
	"encoding/binary"
	"io"
	"testing"

	"golang.org/x/net/http2/hpack"

	"github.com/the-it-dept/honeypot/internal/grpc"
)

// Frame is one frame of HTTP/2.
func Frame(kind, flags byte, id uint32, b string) string {
	h := binary.BigEndian.AppendUint32(nil, uint32(len(b))<<8|uint32(kind))
	return string(binary.BigEndian.AppendUint32(append(h, flags), id)) + b
}

// Headers is a block of headers: names and values in turn.
func Headers(kv ...string) string {
	var b bytes.Buffer
	e := hpack.NewEncoder(&b)
	for i := 0; i < len(kv); i += 2 {
		_ = e.WriteField(hpack.HeaderField{Name: kv[i], Value: kv[i+1]})
	}
	return b.String()
}

// Message is a message with its length.
func Message(s string) string {
	return "\x00" + string(binary.BigEndian.AppendUint32(nil, uint32(len(s)))) + s
}

// Open is what a client says before its first call.
func Open() string {
	return grpc.Preface + Frame(4, 0, 0, "\x00\x04\x00\x7f\xff\xff") + Frame(8, 0, 0, "\x3f\xff\x00\x00")
}

// Reply is how a call ended.
type Reply struct {
	Head, Trailer map[string]string // Head has the trailer's too, if nothing came between
	Messages      []string
}

// Call makes one call on a new connection and returns when it ends, or, if it goes on, when it has given want messages.
func Call(t testing.TB, c io.ReadWriter, method, message string, want int, headers ...string) (r Reply) {
	t.Helper()
	h := append([]string{":method", "POST", ":scheme", "http", ":path", method, ":authority", "x", "content-type", "application/grpc", "user-agent", "grpc-go/1.71.1", "te", "trailers"}, headers...)
	if _, err := io.WriteString(c, Open()+Frame(1, 4, 1, Headers(h...))+Frame(0, byte(max(0, 1-want)), 1, Message(message))); err != nil {
		t.Fatal(err)
	}
	d := hpack.NewDecoder(4096, nil)
	var data []byte
	for {
		var head [9]byte
		if _, err := io.ReadFull(c, head[:]); err != nil {
			t.Fatalf("%s: %v after %+v", method, err, r)
		}
		b := make([]byte, binary.BigEndian.Uint32(head[:4])>>8)
		if _, err := io.ReadFull(c, b); err != nil {
			t.Fatal(err)
		}
		if head[8] != 1 {
			continue
		}
		switch head[3] {
		case 0:
			for data = append(data, b...); len(data) >= 5; {
				n := int(binary.BigEndian.Uint32(data[1:]))
				if len(data) < 5+n {
					break
				}
				r.Messages, data = append(r.Messages, string(data[5:5+n])), data[5+n:]
			}
			if want > 0 && len(r.Messages) == want {
				return r
			}
		case 1:
			f, err := d.DecodeFull(b)
			if err != nil {
				t.Fatal(err)
			}
			m := map[string]string{}
			for _, x := range f {
				m[x.Name] = x.Value
			}
			if r.Head == nil {
				r.Head = m
			}
			r.Trailer = m
			if head[4]&1 != 0 {
				return r
			}
		case 3:
			t.Fatalf("%s: reset %x", method, b)
		}
	}
}
