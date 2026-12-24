package ssh

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ssh/capture"
	"github.com/the-it-dept/honeypot/internal/xcrypto/ssh"
)

func itoa[T uint16 | uint32](n T) string { return strconv.FormatUint(uint64(n), 10) }

const (
	maxTunnel    = 4 << 10          // bytes kept of what is sent into a tunnel
	tunnelSilent = 3 * time.Second  // how long the far end seems to be thinking
	tunnelLife   = 15 * time.Second // whatever is sent
)

// forward opens a tunnel that leads nowhere, to see what the client sends into it. Nothing is ever connected.
func (l *login) forward(ctx context.Context, nc ssh.NewChannel) {
	target, from := "", ""
	if nc.ChannelType() == "direct-tcpip" {
		var m struct {
			Host   string
			Port   uint32
			Orig   string
			OrigPt uint32
		}
		if gossh.Unmarshal(nc.ExtraData(), &m) == nil {
			target, from = net.JoinHostPort(m.Host, itoa(m.Port)), net.JoinHostPort(m.Orig, itoa(m.OrigPt))
		}
	} else if p, _, ok := takeString(nc.ExtraData()); ok {
		target = string(p)
	}
	if target == "" {
		_ = nc.Reject(ssh.ConnectionFailed, "open failed")
		return
	}
	e := event.Event{Kind: event.Forward, Data: map[string]any{"target": target, "type": nc.ChannelType(), "originator": from}}
	defer func() { l.sess.Log(e) }()
	ch, reqs, err := nc.Accept()
	if err != nil {
		return
	}
	defer func() { _ = ch.Close() }()
	l.start(func() {
		for r := range reqs {
			_ = r.Reply(false, nil)
		}
	})
	got := collect(ctx, l, ch)
	e.Size = int64(len(got))
	if len(got) > 0 {
		e.Data["raw"] = event.Printable(got)
	}
	host, body, ok := l.proxyTest(target, got)
	if ok {
		e.Data["answered"] = host
		_, _ = ch.Write(body)
		_ = ch.CloseWrite()
	}
}

// collect reads what comes until the client is silent, has sent enough, or has had enough time.
func collect(ctx context.Context, l *login, ch ssh.Channel) []byte {
	type part struct {
		b   []byte
		err error
	}
	parts := make(chan part)
	ctx, cancel := context.WithTimeout(ctx, tunnelLife)
	defer cancel()
	l.start(func() { // ends with the channel, which the caller closes
		for {
			b := make([]byte, maxTunnel)
			n, err := ch.Read(b)
			select {
			case parts <- part{b[:n], err}:
			case <-ctx.Done():
				return
			}
			if err != nil {
				return
			}
		}
	})
	var got []byte
	quiet := time.NewTimer(tunnelSilent)
	defer quiet.Stop()
	for len(got) < maxTunnel {
		select {
		case p := <-parts:
			got = append(got, p.b...)
			if p.err != nil || isRequest(got) && bytes.Contains(got, []byte("\r\n\r\n")) {
				return got[:min(len(got), maxTunnel)]
			}
			quiet.Reset(tunnelSilent)
		case <-quiet.C:
			return got
		case <-ctx.Done():
			return got
		}
	}
	return got[:maxTunnel]
}

func isRequest(b []byte) bool {
	m, _, _ := bytes.Cut(b, []byte(" "))
	switch string(m) {
	case "GET", "HEAD", "CONNECT", "POST":
		return true
	}
	return false
}

// proxyTest answers the requests that proxy checkers use to see which address a tunnel comes out at.
func (l *login) proxyTest(target string, got []byte) (host string, reply []byte, ok bool) {
	ip := l.s.d.Machine.PublicIP
	if !isRequest(got) || !ip.IsValid() {
		return "", nil, false
	}
	r, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(got)))
	if err != nil {
		return "", nil, false
	}
	host = r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if host == "" {
		host, _, _ = net.SplitHostPort(target)
	}
	path := r.URL.RequestURI()
	if r.Method == http.MethodConnect {
		path = "/"
	}
	body, ok := capture.IPCheck(host, path, ip.String())
	if !ok {
		return "", nil, false
	}
	if r.Method == http.MethodConnect { // whatever they send next goes unanswered
		return host, []byte("HTTP/1.1 200 Connection established\r\n\r\n"), true
	}
	kind := "text/plain; charset=utf-8"
	if strings.HasPrefix(body, "{") {
		kind = "application/json"
	}
	head := fmt.Sprintf("HTTP/1.1 200 OK\r\nDate: %s\r\nContent-Type: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n",
		time.Now().UTC().Format(http.TimeFormat), kind, len(body))
	if r.Method == http.MethodHead {
		body = ""
	}
	return host, []byte(head + body), true
}

// listen agrees to pass connections back to the client. There never are any.
func (l *login) listen(r *ssh.Request) {
	e := event.Event{Kind: event.Forward, Data: map[string]any{"type": r.Type}}
	var reply []byte
	if r.Type == "tcpip-forward" {
		var m struct {
			Host string
			Port uint32
		}
		if gossh.Unmarshal(r.Payload, &m) != nil || m.Port > 65535 {
			_ = r.Reply(false, nil)
			return
		}
		if m.Port == 0 {
			m.Port = 32768 + uint32(time.Now().UnixNano()/1000%28000) //nolint:gosec // an ephemeral port
			reply = binary.BigEndian.AppendUint32(nil, m.Port)
		}
		e.Data["target"] = net.JoinHostPort(m.Host, itoa(m.Port))
	} else {
		p, _, ok := takeString(r.Payload)
		if !ok {
			_ = r.Reply(false, nil)
			return
		}
		e.Data["target"] = string(p)
	}
	l.sess.Log(e)
	_ = r.Reply(true, reply)
}
