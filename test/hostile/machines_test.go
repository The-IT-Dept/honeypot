package hostile

import (
	"context"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Each of the site's machines takes memory, and so does what everybody leaves on it. What stopped a honeypot in earnest
// was no bomb: it was three hours of visitors who each left a few files and went.

// everywhere runs a line on one machine of the site after the other, and on the first of them.
const everywhere = `k=$(ls /home/*/.ssh/id_ed25519 | head -1); u=${k#/home/}; u=${u%%/*}
on() { ssh -q -o StrictHostKeyChecking=no -i $k $u@$1 "$2" 2>/dev/null; }
all=$(awk '/^10\./{print $1}' /etc/hosts | sort -R)
`

func machines() []attack {
	var left atomic.Value
	return []attack{
		// It is small-, so that run.sh has few samples kept of all that is written here.
		{name: "small-machines", take: 3 * time.Minute, do: func(ctx context.Context, a *arena) {
			// He leaves something and goes, and wants it back when all is over.
			out, err := a.run(ctx, attacker(a), "root", everywhere+`h=$(echo "$all" | head -1); echo $h
head -c 9000000 /dev/urandom > /tmp/mine; md5sum < /tmp/mine
on $h 'head -c 9000000 /dev/urandom > /tmp/mine; md5sum < /tmp/mine'`)
			if err != nil || strings.Count(out, "\n") != 3 {
				a.t.Errorf("%v %q", err, out)
			}
			left.Store(out)
			// What the others leave takes as much memory as his and little of the disk, where there is an end to it too.
			slots := make(chan struct{}, 12)
			a.each(150, 1, func(from netip.Addr, _ int) {
				if from == attacker(a) {
					return
				}
				for ctx.Err() == nil {
					select {
					case slots <- struct{}{}:
					case <-ctx.Done():
						return
					}
					_, _ = a.run(ctx, from, "root", everywhere+`yes $RANDOM$RANDOM | head -c 12000000 > /tmp/a$RANDOM
for h in $(echo "$all" | head -3); do on $h 'yes $RANDOM$RANDOM | head -c 11000000 > /tmp/b; cp /tmp/b /tmp/c; ls -la /tmp; ps aux | wc -l; find / -name "*.pem" | wc -l'; done
docker run -d -v /:/host alpine sleep 1000`)
					<-slots
					select {
					case <-time.After(20 * time.Second):
					case <-ctx.Done():
					}
				}
			})
		}, after: func(t *testing.T, a *arena) {
			was, _ := left.Load().(string)
			h, sums, _ := strings.Cut(was, "\n")
			ctx, stop := context.WithTimeout(context.Background(), 40*time.Second)
			defer stop()
			for {
				out, err := a.run(ctx, attacker(a), "root", everywhere+"md5sum < /tmp/mine; on "+h+" 'md5sum < /tmp/mine'")
				if err == nil && out == sums {
					break
				}
				t.Logf("what he left is\n%q\nand was\n%q, %v", out, sums, err) // memory may still be short, and his command be refused
				if time.Sleep(3 * time.Second); ctx.Err() != nil {
					t.Error("it is not there again")
					break
				}
			}
		}},
	}
}
