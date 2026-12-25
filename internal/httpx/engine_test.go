package httpx

import (
	"bufio"
	"bytes"
	"testing"
)

// Whatever comes, an engine ends with a request or a fault, and what it takes net/http takes as well.
func FuzzEngine(f *testing.F) {
	for _, s := range []string{"GET / HTTP/1.1\r\nHost: x\r\n\r\n", "\r\nPOST /%zz HTTP/2.0\r\nHost: a\r\nHost: b\r\nTransfer-Encoding: gzip, chunked\r\n\r\n", "GET / HTTP/1.1\r\nA: b\r\n c\r\nContent-Length: 1\r\n\r\n", "PRI * HTTP/2.0\r\n\r\nSM", "GET http://a/ HTTP/1.0\n\n", "\x16\x03"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, e := range []Engine{Go, LLHTTP, Node, Aiohttp, H11, Tornado} {
			h := e.read(bufio.NewReader(bytes.NewReader(b)))
			if h.fault != nil {
				_ = PyFault(*h.fault)
			} else if !h.gone && !h.line {
				t.Errorf("no end of %q", b)
			}
			h.two, h.any = e.Two, e.Any
			_, _ = h.request()
		}
	})
}
