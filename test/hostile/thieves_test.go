package hostile

import (
	"context"
	"fmt"
	"io"
	"math/rand/v2"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// What thieves of big files do to the machine that they are sent by, and to those who want something of it meanwhile.
// deploy/honeypot.example.yaml says how much may go out, and the copy in the lab has that.

const (
	perSecond = 6_000_000   // for everybody
	burst     = 300_000_000 // which goes at once, to all together
	checkpt   = `f=$(ls -S $(find /raid -name 'model*.pt' -o -name '*.safetensors' -size +1G) | head -1); `
	bucketReq = "GET /%s HTTP/1.1\r\nHost: t\r\nAuthorization: AWS4-HMAC-SHA256 Credential=minioadmin/20260101/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=00\r\n%s\r\n"
)

func thieves() []attack {
	var carried, short, begun atomic.Int64
	return []attack{
		// Pieces in sixteen connections, a sum for each, and others that take the same file otherwise.
		{name: "theft", take: 60 * time.Second, do: func(ctx context.Context, a *arena) {
			a.each(2, 16, func(from netip.Addr, i int) {
				for k := i; ctx.Err() == nil; k += 16 {
					cmd := fmt.Sprintf("dd if=$f bs=1M skip=%d count=8 2>/dev/null", k*8)
					switch i % 8 {
					case 1:
						cmd += " | md5sum"
					case 2:
						cmd += " | gzip"
					case 3:
						cmd = "sha256sum $f"
					case 4:
						cmd = "cat $f"
					}
					out, _ := a.carry(ctx, from, checkpt+cmd)
					carried.Add(out)
				}
			})
		}, after: func(t *testing.T, a *arena) {
			taken := 0
			for _, e := range a.events() {
				if e.Kind == "file.taken" && e.Src == attacker(a) {
					taken++
				}
			}
			if taken == 0 || taken > 20 {
				t.Errorf("%d records of one file that is taken", taken)
			}
			t.Logf("%d MB carried off", carried.Load()>>20)
		}},
		// So many that each has only a little of what the owner pays for.
		{name: "theft-many", take: 60 * time.Second, do: func(ctx context.Context, a *arena) {
			begun.Store(time.Now().Unix())
			short.Store(0)
			a.each(200, 3, func(from netip.Addr, _ int) {
				time.Sleep(rand.N(8 * time.Second)) // logins cost more than files, and are attacks of their own
				for ctx.Err() == nil {
					n, _ := a.carry(ctx, from, checkpt+"cat $f")
					short.Add(n)
				}
			})
		}, after: func(t *testing.T, _ *arena) {
			d := time.Now().Unix() - begun.Load()
			if n := short.Load(); n > burst+d*perSecond*5/4 {
				t.Errorf("%d MB went out in %d s", n>>20, d)
			}
			t.Logf("%d MB went out in %d s", short.Load()>>20, d)
		}},
		// Clients that ask and do not read.
		{name: "theft-unread", take: 40 * time.Second, do: func(ctx context.Context, a *arena) {
			f, err := a.run(ctx, attacker(a), "root", checkpt+"basename $(dirname $f)/; basename $f")
			if err != nil {
				a.t.Error(err)
				return
			}
			go silent(100, 6, 9000, fmt.Appendf(nil, bucketReq, "models/"+strings.Join(strings.Fields(f), "/"), ""), 0)(ctx, a)
			a.each(100, 4, func(from netip.Addr, _ int) {
				c, err := a.login(ctx, from, "root")
				if err != nil {
					return
				}
				defer c.Close()
				for range 5 {
					if s, err := c.NewSession(); err == nil {
						r, _ := s.StdoutPipe()
						_ = s.Start(checkpt + "cat $f")
						_, _ = r.Read(make([]byte, 10))
					}
				}
				<-ctx.Done()
			})
		}},
		// A little of each of many files, whose lists of tensors have to be made first, and sums of all of them.
		{name: "theft-shards", take: 60 * time.Second, do: func(ctx context.Context, a *arena) {
			var wg sync.WaitGroup
			wg.Go(func() {
				lines(5, 4, 2, "root", `find /raid -size +1G -type f | while read f; do head -c 9000 $f | md5sum; tail -c 9000 $f | md5sum; done; find /raid -size +1G | xargs -P 8 -n 1 sha256sum`)(ctx, a)
			})
			wg.Go(func() {
				a.each(20, 8, func(from netip.Addr, i int) {
					for ctx.Err() == nil {
						c, err := a.dial(ctx, from, 9000)
						if err != nil {
							time.Sleep(50 * time.Millisecond)
							continue
						}
						_, _ = fmt.Fprintf(c, bucketReq, "models?list-type=2", "Connection: close\r\n")
						_, _ = io.Copy(io.Discard, c)
						_ = c.Close()
					}
				})
			})
			wg.Wait()
		}},
	}
}

// carry runs a command and counts what it sends.
func (a *arena) carry(ctx context.Context, from netip.Addr, cmd string) (int64, error) {
	c, err := a.login(ctx, from, "root")
	if err != nil {
		select {
		case <-ctx.Done():
		case <-time.After(200 * time.Millisecond):
		}
		return 0, err
	}
	defer c.Close()
	s, err := c.NewSession()
	if err != nil {
		return 0, err
	}
	n := &count{}
	s.Stdout = n
	err = s.Run(cmd)
	return n.n.Load(), err
}

type count struct{ n atomic.Int64 }

func (c *count) Write(b []byte) (int, error) { c.n.Add(int64(len(b))); return len(b), nil }
