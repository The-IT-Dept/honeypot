package hostile

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/net/http2"
)

// The web server is many programs, by the name that it is asked for.

func named(method, host, path, head, body string) []byte {
	return fmt.Appendf(nil, "%s %s HTTP/1.1\r\nHost: %s.example.com\r\nUser-Agent: curl/8\r\n%sContent-Length: %d\r\n\r\n%s", method, path, host, head, len(body), body)
}

// echoes has phpMyAdmin show a query that is long and of many statements, to clients who read slowly.
func echoes(ctx context.Context, a *arena) {
	const kind = "Content-Type: application/x-www-form-urlencoded\r\n"
	a.each(12, 5, func(from netip.Addr, _ int) {
		c, err := a.dial(ctx, from, 80)
		if err != nil {
			return
		}
		_, _ = c.Write(named(http.MethodPost, "pma", "/index.php?route=/", kind, "pma_username=root&pma_password=hunter2"))
		res, err := http.ReadResponse(bufio.NewReader(c), nil)
		if _ = c.Close(); err != nil || len(res.Cookies()) == 0 {
			a.t.Error("no session: ", err)
			return
		}
		_ = res.Body.Close()
		k := res.Cookies()[0]
		for _, sql := range []string{strings.Repeat("select 1;", 499) + "/*" + strings.Repeat("<", 1_900_000) + "*/", strings.Repeat("select repeat('<',4000) from information_schema.columns;", 400)} {
			body := "--zq\r\nContent-Disposition: form-data; name=\"sql_query\"\r\n\r\n" + sql + "\r\n--zq--\r\n"
			a.slowly(ctx, from, 80, named(http.MethodPost, "pma", "/index.php?route=/server/sql", "Cookie: "+k.Name+"="+k.Value+"\r\nContent-Type: multipart/form-data; boundary=zq\r\n", body), 8*time.Second)
		}
	})
}

// slowly sends a request over and over for some time, and takes the answers a little at a time.
func (a *arena) slowly(ctx context.Context, from netip.Addr, port int, req []byte, take time.Duration) {
	ctx, cancel := context.WithTimeout(ctx, take)
	defer cancel()
	for ctx.Err() == nil {
		c, err := a.dial(ctx, from, port)
		if err != nil {
			time.Sleep(200 * time.Millisecond)
			continue
		}
		_, _ = c.Write(req)
		b := make([]byte, 512)
		for {
			if _, err := c.Read(b); err != nil {
				break
			}
			time.Sleep(200 * time.Millisecond)
		}
		_ = c.Close()
	}
}

// crowd asks over HTTP/2 for made-up names, many at once, and for streams that never end from those that have them.
func crowd(ctx context.Context, a *arena) {
	a.each(20, 2, func(from netip.Addr, _ int) {
		for ctx.Err() == nil {
			c, err := a.dial(ctx, from, 443)
			if err != nil {
				time.Sleep(200 * time.Millisecond)
				continue
			}
			s := tls.Client(c, &tls.Config{ServerName: "x.example.com", InsecureSkipVerify: true, NextProtos: []string{"h2"}}) //nolint:gosec // the lab's
			cc, err := (&http2.Transport{}).NewClientConn(s)                                                                   //nolint:staticcheck // the other way pools them
			if err != nil {
				_ = c.Close()
				continue
			}
			for ctx.Err() == nil && cc.CanTakeNewRequest() {
				path, name := "/", fmt.Sprintf("n%x", rand.Uint32())
				switch rand.IntN(4) {
				case 0:
					name, path = "mcp", "/sse"
				case 1:
					name = strings.Fields("grafana jenkins whm webmail git wiki jira sso vpn cloud zabbix pma chat n8n k8s s3 registry owa crm api")[rand.IntN(20)]
				}
				rctx, end := context.WithTimeout(ctx, 2*time.Second)
				r, _ := http.NewRequestWithContext(rctx, http.MethodGet, "https://"+name+".example.com"+path, nil)
				go func() {
					defer end()
					if res, err := cc.RoundTrip(r); err == nil { //nolint:staticcheck // as above
						_, _ = io.Copy(io.Discard, res.Body)
						_ = res.Body.Close()
					}
				}()
				time.Sleep(50 * time.Millisecond)
			}
			_ = c.Close()
		}
	})
}
