package sys

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/names"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
	"github.com/the-it-dept/honeypot/internal/world/miner"
)

func init() {
	shell.Known = mining
	box.PoolAt = func(p *shell.Proc, host string, port int) miner.Way { return poolAt(p, host, port) }
}

// mining acts out a miner that the visitor brought, and records what it was told to do. For one whose output nobody
// here knows that is all, and it goes on as any other program does.
func mining(p *shell.Proc, b shell.Brought) *shell.Play {
	r := miner.Look(minerHost(p, b), b.File, b.Data, b.Args)
	if r == nil {
		return nil
	}
	if !r.Asked() {
		record(p, r.Event(b.Sum, strings.Join(b.Args, " ")))
	}
	if r.Mute {
		return nil
	}
	return playOf(p, r)
}

// minerHost is what a miner finds here.
func minerHost(p *shell.Proc, b shell.Brought) miner.Host {
	cards := box.Cards(p, p.Now())
	h := miner.Host{Machine: p.Deps.Machine, Cards: box.Visible(p), Free: make([]int, len(cards)), Dir: p.Dir, Root: root(p), Colour: p.IsTTY(1), Now: p.Now(), Env: p.Getenv,
		Read: func(name string) ([]byte, bool) {
			if i, err := p.FS.Stat(name); err != nil || i.Size > maxSettings {
				return nil, false
			}
			d, err := p.FS.ReadFile(name)
			return d, err == nil
		},
		Reach: func(host string, port int) miner.Way { return poolAt(p, host, port) }}
	h.Cards = slices.DeleteFunc(h.Cards, func(i int) bool { return i >= len(cards) })
	for i, c := range cards {
		h.Free[i] = max(0, p.Deps.Machine.GPUMemMiB-world.AcceleratorOf(p.Deps.Machine).Kept-c.MemUsedMiB)
		h.Warm = append(h.Warm, [2]int{c.TempC, c.MemTempC})
	}
	return h
}

// maxSettings is how long a file with settings may be.
const maxSettings = 256 << 10

// playOf is what the shell needs to know of a miner.
func playOf(p *shell.Proc, r *miner.Run) *shell.Play {
	y := &shell.Play{Says: r.Says, Code: r.Code, Over: r.Ended(), Text: r.Text, Next: r.Next, Kept: r.Kept, Last: r.Last, Back: r.Back, CPU: 3.2, VSZ: 2_911_744, RSS: r.RSS, Threads: 7 + r.Procs + 4*len(r.Cards), Peer: r.Pool()}
	if y.Over {
		return y
	}
	switch {
	case !r.Works():
	case r.Procs > 0:
		y.CPU = float64(r.Procs) * 99.3
	default: // a thread that waits for the GPUs without sleeping, and the rest
		y.CPU, y.VSZ = 104+2.5*float64(len(r.Cards)), 18_911_744
	}
	if r.Log != "" {
		y.Logs = append(y.Logs, p.Path(r.Log))
	}
	if r.Works() && len(r.Cards) > 0 {
		y.Hold = func(pid int) {
			q := *p
			q.PID = pid
			box.Hold(&q, box.Grips(r))
		}
	}
	if r.API.Port() != 0 {
		y.API = shell.Ear{Addr: r.API, FD: 14, Backlog: 511}
		y.Call = func(c net.Conn, since time.Duration) { answers(c, r, since) }
	}
	return y
}

// answers has the API of a miner answer one caller.
func answers(c net.Conn, r *miner.Run, since time.Duration) {
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(time.Minute))
	q, err := http.ReadRequest(bufio.NewReader(io.LimitReader(c, 64<<10)))
	if err != nil {
		return
	}
	code, ctype, body := r.Answer(q.Method, q.URL.Path, q.Header.Get("Authorization"), since)
	if code == 0 { // nobody here knows what it would say
		return
	}
	size := len(body)
	if q.Method == http.MethodHead {
		body = ""
	}
	_, _ = fmt.Fprintf(c, "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", code, http.StatusText(code), ctype, size, body)
}

// poolAt is the way from here to the pool of a miner: what this machine's hosts file and the way out of it leave of the one
// that miner.Reach says. Whoever has a pool of his own at a place that is silent for everybody else has told his miner of
// it, and is the only one who knows better: there the miner finds it, unless a rule of the firewall is against that.
func poolAt(p *shell.Proc, host string, port int) miner.Way {
	host = strings.Trim(host, "[]")
	a, known := lookup(p, host)
	w := miner.Way{Addr: a, Trip: 300 * time.Microsecond}
	where := outside
	if known {
		where = locate(p, a)
	}
	switch where {
	case here:
		if _, ok := socketAt(p, a, port, false); !ok {
			w.Trouble = miner.Refused
		}
	case neighbour:
		w.Trouble = miner.Refused
	case nobody:
		w.Trouble = miner.TimedOut
	case outside:
		if w = miner.Reach(p.Deps, host, port); w.Trouble != miner.Fine {
			return w
		}
		if known {
			w.Addr = a
		}
		switch rule := rulesOut(p)(w.Addr, port); {
		case rule == "DROP":
			w.Trouble = miner.TimedOut
		case rule == "REJECT", names.Decide(p.Deps, w.Addr, port) == names.Refused && names.Mines(p.Deps, w.Addr):
			w.Trouble = miner.Refused
		}
	}
	return w
}
