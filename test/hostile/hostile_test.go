// Package hostile attacks a running copy of the honeypot in the lab the way people who want it dead or blind would, and
// measures the three numbers it is held to: the memory of the process, how long somebody else's login takes, and
// whether that login is in the log. run.sh starts the copy and a client box, and runs one attack in each pair. Without
// that lab the tests skip.
package hostile

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// What the process is held to on one CPU with 1600 MB.
const (
	maxMemory = 1200 << 20
	maxLogin  = 2 * time.Second
)

// attack is one way to go about it. It returns when ctx ends or when it has nothing more to do.
type attack struct {
	name string
	do   func(ctx context.Context, a *arena)
	take time.Duration // how long it goes on: 20 s if zero
	// after looks at what is left when the attack is over.
	after func(t *testing.T, a *arena)
}

// arena is the lab as the attack sees it.
type arena struct {
	t      *testing.T
	target string
	state  string       // the honeypot's state directory
	src    []netip.Addr // addresses of this box to attack from
	other  []netip.Addr // and to be somebody else from
	fails  atomic.Int64
}

func setup(t *testing.T) *arena {
	t.Helper()
	a := &arena{t: t, target: os.Getenv("HOSTILE_TARGET"), state: os.Getenv("HOSTILE_STATE")}
	if a.target == "" {
		t.Skip("HOSTILE_TARGET is not set: run.sh runs this in the lab")
	}
	l, err := addresses(260)
	if err != nil {
		t.Fatal("adding addresses: ", err)
	}
	a.src, a.other = l[:200], l[200:]
	return a
}

// dial connects from one of the box's addresses.
func (a *arena) dial(ctx context.Context, from netip.Addr, port int) (net.Conn, error) {
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: from.AsSlice()}, Timeout: 20 * time.Second}
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(a.target, strconv.Itoa(port)))
	if err != nil {
		a.fails.Add(1)
		return nil, err
	}
	context.AfterFunc(ctx, func() { _ = c.Close() })
	return c, nil
}

func (a *arena) login(ctx context.Context, from netip.Addr, user string) (*ssh.Client, error) {
	c, err := a.dial(ctx, from, 22)
	if err != nil {
		return nil, err
	}
	s, chans, reqs, err := ssh.NewClientConn(c, a.target, &ssh.ClientConfig{User: user, Auth: []ssh.AuthMethod{ssh.Password("hunter2")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 20 * time.Second})
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	return ssh.NewClient(s, chans, reqs), nil
}

// run logs in, runs a command and returns what it printed.
func (a *arena) run(ctx context.Context, from netip.Addr, user, cmd string) (string, error) {
	c, err := a.login(ctx, from, user)
	if err != nil {
		return "", err
	}
	defer c.Close()
	s, err := c.NewSession()
	if err != nil {
		return "", err
	}
	b, err := s.CombinedOutput(cmd)
	return string(b), err
}

// each runs f at the same time for the first n sources and k times for each.
func (a *arena) each(n, k int, f func(from netip.Addr, i int)) {
	var wg sync.WaitGroup
	for s := range n {
		for i := range k {
			wg.Go(func() { f(a.src[s], i) })
			time.Sleep(time.Millisecond)
		}
	}
	wg.Wait()
}

// lines has each of n sources keep k logins, with s sessions in each, busy with cmd until ctx ends.
func lines(n, k, s int, user, cmd string) func(context.Context, *arena) {
	return func(ctx context.Context, a *arena) {
		a.each(n, k, func(from netip.Addr, _ int) {
			for ctx.Err() == nil {
				c, err := a.login(ctx, from, user)
				if err != nil {
					time.Sleep(200 * time.Millisecond)
					continue
				}
				var wg sync.WaitGroup
				for range s {
					wg.Go(func() {
						if x, err := c.NewSession(); err == nil {
							_, _ = x.CombinedOutput(cmd)
						}
					})
				}
				wg.Wait()
				_ = c.Close()
			}
		})
	}
}

// once is lines for a command that is run one time by each source.
func once(n int, user, cmd string) func(context.Context, *arena) {
	return func(ctx context.Context, a *arena) {
		slots := make(chan struct{}, 8)
		a.each(n, 1, func(from netip.Addr, _ int) {
			slots <- struct{}{}
			defer func() { <-slots }()
			if out, err := a.run(ctx, from, user, cmd); err != nil && ctx.Err() == nil {
				a.t.Logf("%s: %v %.200q", from, err, out)
			}
		})
	}
}

// post sends the same request over k connections from each of n sources, and reads the answers slowly.
func post(n, k, port int, req []byte) func(context.Context, *arena) {
	return func(ctx context.Context, a *arena) {
		a.each(n, k, func(from netip.Addr, _ int) {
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
		})
	}
}

func request(path, ctype, body string) []byte {
	return fmt.Appendf(nil, "POST %s HTTP/1.1\r\nHost: t\r\nUser-Agent: curl/8\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n%s", path, ctype, len(body), body)
}

// silent opens k connections to a port from each of n sources, sends what is given and then keeps them.
func silent(n, k, port int, first []byte, later time.Duration) func(context.Context, *arena) {
	return func(ctx context.Context, a *arena) {
		a.each(n, k, func(from netip.Addr, _ int) {
			c, err := a.dial(ctx, from, port)
			if err != nil {
				return
			}
			_, _ = c.Write(first)
			for later > 0 && ctx.Err() == nil {
				time.Sleep(later)
				if _, err := c.Write([]byte{'X'}); err != nil {
					return
				}
			}
			<-ctx.Done()
		})
	}
}

// flood sends data over k connections from each of n sources as fast as it goes, connecting again when one is closed.
func flood(n, k, port int, data []byte) func(context.Context, *arena) {
	return func(ctx context.Context, a *arena) {
		a.each(n, k, func(from netip.Addr, _ int) {
			for ctx.Err() == nil {
				c, err := a.dial(ctx, from, port)
				if err != nil {
					time.Sleep(50 * time.Millisecond)
					continue
				}
				go func() { _, _ = io.Copy(io.Discard, c) }()
				_, _ = c.Write(data)
				time.Sleep(10 * time.Millisecond)
				_ = c.Close()
			}
		})
	}
}

// deny fails the test if the log has nothing of what was done from an address.
func recorded(from func(*arena) netip.Addr, what ...string) func(*testing.T, *arena) {
	return func(t *testing.T, a *arena) {
		ev := a.events()
		for _, w := range what {
			if a.running(w) { // it goes on without its visitor, and is in the log when it is over
				continue
			}
			if !slices.ContainsFunc(ev, func(e record) bool { return e.Src == from(a) && strings.Contains(e.line, w) }) {
				t.Errorf("nothing in the log from %s about %q", from(a), w)
			}
		}
	}
}

func victim(a *arena) netip.Addr   { return a.other[59] }
func attacker(a *arena) netip.Addr { return a.src[0] }

type record struct {
	Kind string     `json:"event"`
	Src  netip.Addr `json:"src_ip"`
	Cmd  string     `json:"command"`
	line string
}

// running looks for what in the list of what has begun, which outlives the process.
func (a *arena) running(what string) bool {
	b, _ := os.ReadFile(filepath.Join(a.state, "events", "running"))
	return slices.ContainsFunc(bytes.Split(b, []byte("\n")), func(l []byte) bool {
		l = bytes.TrimLeft(l, "\x00")
		return bytes.HasPrefix(l, []byte("{")) && bytes.Contains(l, []byte(what))
	})
}

// events reads the whole log.
func (a *arena) events() []record {
	var out []record
	dirs, _ := filepath.Glob(filepath.Join(a.state, "events", "*.jsonl*")) // a .tmp among them is a copy of what is still there
	for _, n := range dirs {
		f, err := os.Open(n)
		if errors.Is(err, fs.ErrNotExist) && strings.HasSuffix(n, ".jsonl") { // compressed since it was listed
			n += ".gz"
			f, err = os.Open(n)
		}
		if err != nil {
			continue
		}
		var r io.Reader = f
		if strings.HasSuffix(n, ".gz") {
			if r, err = gzip.NewReader(f); err != nil {
				_ = f.Close()
				continue
			}
		}
		s := bufio.NewScanner(r)
		s.Buffer(nil, 4<<20)
		for s.Scan() {
			var e record
			if json.Unmarshal(s.Bytes(), &e) == nil {
				e.line = s.Text()
				if len(e.line) > 4096 {
					e.line = e.line[:4096]
				}
				out = append(out, e)
			}
		}
		_ = f.Close()
	}
	return out
}

// memory is the resident set of the honeypot, which is process 1 of the namespace this box shares.
func memory() int64 {
	b, err := os.ReadFile("/proc/1/status")
	if err != nil {
		return 0
	}
	_, rest, _ := bytes.Cut(b, []byte("VmRSS:"))
	f := bytes.Fields(rest)
	if len(f) == 0 {
		return 0
	}
	n, _ := strconv.ParseInt(string(f[0]), 10, 64)
	return n << 10
}

// result is what run.sh prints of an attack.
type result struct {
	Attack   string  `json:"attack"`
	MemoryMB int64   `json:"memory_mb"`
	AfterMB  int64   `json:"after_mb"`
	Slowest  float64 `json:"slowest_login_s"`
	Median   float64 `json:"median_login_s"`
	Logins   int     `json:"logins"`
	Failed   int     `json:"failed"`
	Lost     int     `json:"lost"` // logins that worked and are not in the log
}

func TestHostile(t *testing.T) {
	a := setup(t)
	for _, x := range slices.Concat(attacks(), bombs(), thieves(), devices(), machines()) {
		t.Run(x.name, func(t *testing.T) { a.t = t; a.measure(t, x) })
	}
}

func (a *arena) measure(t *testing.T, x attack) {
	take := x.take
	if take == 0 {
		take = 20 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), take)
	defer cancel()
	r := result{Attack: x.name}
	var peak atomic.Int64
	stop := make(chan struct{})
	var watch sync.WaitGroup
	watch.Go(func() {
		for {
			select {
			case <-stop:
				return
			case <-time.After(50 * time.Millisecond):
				peak.Store(max(peak.Load(), memory()))
			}
		}
	})
	done := make(chan struct{})
	go func() { defer close(done); x.do(ctx, a) }()

	type probe struct {
		from netip.Addr
		mark string
		took time.Duration
	}
	var good []probe
	var times []time.Duration
	for i := 0; ctx.Err() == nil && i < 50; i++ {
		time.Sleep(max(700*time.Millisecond, take/50)) // spread over all of it
		from, mark := a.other[i], fmt.Sprintf("probe-%d-%d", i, time.Now().UnixNano())
		pctx, end := context.WithTimeout(context.Background(), 30*time.Second)
		start := time.Now()
		out, err := a.run(pctx, from, "root", "echo "+mark)
		end()
		took := time.Since(start)
		r.Logins++
		times = append(times, took)
		if err != nil || !strings.Contains(out, mark) {
			r.Failed++
			t.Logf("login %d: %v %.100q", i, err, out)
			continue
		}
		good = append(good, probe{from, mark, took})
	}
	cancel()
	select {
	case <-done:
	case <-time.After(40 * time.Second):
		t.Error("the attack did not stop")
	}
	time.Sleep(4 * time.Second)
	close(stop)
	watch.Wait()
	for end := time.Now().Add(20 * time.Second); ; time.Sleep(time.Second) { // a slow disk is late, which is not a loss
		ev := a.events()
		r.Lost = 0
		for _, p := range good {
			has := func(kind, text string) bool {
				return slices.ContainsFunc(ev, func(e record) bool { return e.Src == p.from && e.Kind == kind && strings.Contains(e.line, text) })
			}
			if !has("login", "hunter2") || !has("command", p.mark) {
				r.Lost++
			}
		}
		if r.Lost == 0 || time.Now().After(end) {
			break
		}
		t.Logf("%d of %d logins are not in the log yet", r.Lost, len(good))
	}
	t.Logf("logins took %v", times)
	slices.Sort(times)
	if n := len(times); n > 0 {
		r.Slowest, r.Median = times[n-1].Seconds(), times[n/2].Seconds()
	}
	r.MemoryMB, r.AfterMB = peak.Load()>>20, memory()>>20
	b, _ := json.Marshal(r)
	fmt.Printf("RESULT %s\n", b)
	if r.MemoryMB > maxMemory>>20 {
		t.Errorf("the process grew to %d MB", r.MemoryMB)
	}
	if r.Slowest > maxLogin.Seconds() || r.Failed > 0 {
		t.Errorf("somebody else's login took %.1f s, and %d of %d failed", r.Slowest, r.Failed, r.Logins)
	}
	if r.Lost > 0 || len(good) == 0 {
		t.Errorf("%d of %d logins are not in the log", r.Lost, len(good))
	}
	if x.after != nil {
		x.after(t, a)
	}
}
