package rtsp

import (
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/services/net/wire/wiretest"
	"github.com/the-it-dept/honeypot/internal/testkit"
)

func TestCamera(t *testing.T) {
	s := wiretest.Make(t, New)
	c := wiretest.Dial(t, s, "rtsp")
	c.Ask("OPTIONS / RTSP/1.0\r\n\r\n", "RTSP/1.0 200 OK\r\nPublic: OPTIONS, DESCRIBE, SETUP, PLAY, TEARDOWN, PAUSE\r\n\r\n")
	c.Ask("DESCRIBE rtsp://x/Streaming/Channels/101 RTSP/1.0\r\nCSeq: 2\r\n\r\n", "RTSP/1.0 401 Unauthorized\r\nCSeq: 2\r\nWWW-Authenticate: Basic realm=\"IP Camera(")
	c.Until("\r\n\r\n")
	c.Ask("DESCRIBE rtsp://x/Streaming/Channels/101 RTSP/1.0\r\nCSeq: 3\r\nauthorization: : Basic YWRtaW46MTIzNDU=\r\n\r\n", "RTSP/1.0 200 OK\r\nCSeq: 3\r\nContent-Type: application/sdp\r\n")
	c.Until("a=appversion:1.0\r\n")
	c.Ask("DESCRIBE rtsp://x/nope RTSP/1.0\r\nCSeq: 4\r\nAuthorization: Basic YWRtaW46MTIzNDU=\r\n\r\n", "RTSP/1.0 404 Not Found\r\n")
	c.Until("\r\n\r\n")
	c.Ask("SETUP rtsp://x/Streaming/Channels/101/trackID=1 RTSP/1.0\r\nCSeq: 5\r\nAuthorization: Basic YWRtaW46MTIzNDU=\r\n\r\n", "RTSP/1.0 453 ")
	wiretest.Login(t, c.End(), "admin", "12345")
	wiretest.Junk(t, s, "DESCRIBE x RTSP/1.0\r\nContent-Length: -1\r\n\r\n", "DESCRIBE %zz RTSP/1.0\r\nAuthorization: Basic !\r\n\r\n", "DESCRIBE x RTSP/1.0\r\n"+strings.Repeat("A", 20000))
}

func FuzzServe(f *testing.F) {
	f.Add([]byte("DESCRIBE rtsp://x/ RTSP/1.0\r\nCSeq: 3\r\nAuthorization: Basic YWRtaW46MTIzNDU=\r\n\r\n"))
	f.Add([]byte("DESCRIBE rtsp://x/ RTSP/1.0\r\nCSeq: 3\r\nAuthorization: Digest username=\"a\", response=\"b\"\r\n\r\n"))
	d, _, stop := testkit.Deps()
	f.Cleanup(stop)
	s, _ := New(d)
	f.Fuzz(func(t *testing.T, b []byte) { wiretest.Script(t, s, b) })
}
