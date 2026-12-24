// Package rtsp is a pretend camera watching a machine room. It asks for a password, takes the first, describes its stream and
// is then too busy to send it.
package rtsp

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/svc"
)

func init() { svc.Register("rtsp", New) }

type service struct {
	d     svc.Deps
	realm string
}

// New makes the service. It has no options.
func New(d svc.Deps) (any, error) {
	return &service{d, "IP Camera(" + strings.ToUpper(d.Machine.Seed.Hex("rtsp/realm", 5)) + ")"}, wire.Options(d, "rtsp")
}

// streams are the paths that exist. People guess at many.
var streams = map[string]bool{"": true, "/": true, "/Streaming/Channels/101": true, "/Streaming/Channels/102": true, "/Streaming/Channels/1": true, "/h264/ch1/main/av_stream": true, "/ISAPI/Streaming/Channels/101": true}

func (s *service) Serve(ctx context.Context, c *svc.Conn) {
	r := wire.NewReader(c)
	defer r.Release()
	for ctx.Err() == nil {
		r.Release()
		start, h, err := r.Head(16 << 10)
		if err != nil && start == "" {
			return
		}
		f := strings.Fields(start)
		if err != nil || len(f) != 3 || !strings.HasPrefix(f[2], "RTSP/1.") {
			wire.Payload(c.Sess, append([]byte(start+"\r\n"), r.Rest()...), "not RTSP")
			return
		}
		if n, _ := strconv.Atoi(h.Get("Content-Length")); n != 0 {
			if _, err := r.Next(n, 64<<10); err != nil {
				return
			}
		}
		wire.Command(c.Sess, f[0]+" "+f[1], "user_agent", h.Get("User-Agent"))
		if _, err := io.WriteString(c, s.answer(c.Sess, f[0], f[1], h)); err != nil || f[0] == "TEARDOWN" {
			return
		}
	}
}

func (s *service) answer(sess *svc.Session, method, uri string, h wire.Headers) string {
	seq := h.Get("CSeq")
	reply := func(status string, more ...string) string {
		b := "RTSP/1.0 " + status + "\r\n"
		if seq != "" {
			b += "CSeq: " + wire.OneLine(seq, 64) + "\r\n"
		}
		body := ""
		for i := 0; i+1 < len(more); i += 2 {
			if more[i] == "" {
				body = more[i+1]
				b += "Content-Length: " + strconv.Itoa(len(body)) + "\r\n"
				continue
			}
			b += more[i] + ": " + more[i+1] + "\r\n"
		}
		return b + "Date:  " + time.Now().UTC().Format("Mon, Jan 02 2006 15:04:05 GMT") + "\r\n\r\n" + body
	}
	if method == "OPTIONS" {
		if seq == "" {
			return "RTSP/1.0 200 OK\r\nPublic: OPTIONS, DESCRIBE, SETUP, PLAY, TEARDOWN, PAUSE\r\n\r\n"
		}
		return reply("200 OK", "Public", "OPTIONS, DESCRIBE, PLAY, PAUSE, SETUP, TEARDOWN, SET_PARAMETER, GET_PARAMETER")
	}
	cred, in := h.Get("Authorization"), false
	known := func(user string) bool { return user == "admin" || user == "root" }
	if i := strings.Index(cred, "Basic "); i >= 0 { // hydra puts a stray colon before it
		b, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(cred[i+6:]))
		user, pw, _ := strings.Cut(string(b), ":")
		in = wire.Shared.Password(s.d, sess, user, pw, known(user), "method", "basic")
	} else if d, ok := wire.ParseDigest(cred); ok {
		in = d.Check(s.d, sess, method, known(d.User))
	}
	if !in {
		return reply("401 Unauthorized", "WWW-Authenticate", `Basic realm="`+s.realm+`"`)
	}
	u, err := url.Parse(uri)
	if err != nil || !streams[u.Path] && !strings.HasPrefix(u.Path, "/Streaming/Channels/101/") {
		return reply("404 Not Found")
	}
	switch method {
	case "DESCRIBE":
		now := time.Now().UnixMicro()
		set := s.d.Machine.Seed.Hex("rtsp/h265", 24)
		return reply("200 OK", "Content-Type", "application/sdp", "Content-Base", wire.OneLine(strings.TrimSuffix(uri, "/"), 1024)+"/", "", fmt.Sprintf("v=0\r\no=- %d %d IN IP4 %s\r\ns=Media Presentation\r\ne=NONE\r\nb=AS:5100\r\nt=0 0\r\na=control:*\r\nm=video 0 RTP/AVP 96\r\nc=IN IP4 0.0.0.0\r\nb=AS:5000\r\na=recvonly\r\na=x-dimensions:2688,1520\r\na=control:trackID=1\r\na=rtpmap:96 H265/90000\r\na=fmtp:96 sprop-sps=QgEB%s\r\na=Media_header:MEDIAINFO=494D4B48010300000400050000000000000000000000000000000000000000000000000000000000;\r\na=appversion:1.0\r\n",
			now, now, s.d.Machine.PrivateIP, set))
	case "SETUP", "PLAY", "PAUSE":
		return reply("453 Not Enough Bandwidth")
	case "TEARDOWN", "GET_PARAMETER", "SET_PARAMETER":
		return reply("200 OK")
	}
	return reply("405 Method Not Allowed")
}
