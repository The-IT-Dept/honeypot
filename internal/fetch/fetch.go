// Package fetch downloads the files attackers ask the pretend machine to download, so they can be studied. It is the
// one place where an attacker's words make the honeypot open a connection, so it is off by default and strict: a plain
// GET for a plain URL, whose only query may be a token that chance has made, only to a public address, seldom, and never
// twice in an hour for the same thing. That makes it useless for attacking, scanning or flooding anybody.
package fetch

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/the-it-dept/honeypot/internal/svc"
)

const (
	agent    = "curl/8.5.0"
	maxHops  = 3 // redirects
	timeout  = 15 * time.Second
	parallel = 4
	window   = time.Hour
	keep     = 64 << 20 // bytes of bodies remembered, all together
)

// Options bound a Fetcher. Zero values mean 16 MiB, 10 and 60, as in the configuration.
type Options struct {
	MaxBytes  int64 // largest body
	PerSource int   // requests an hour for one source
	Total     int   // requests an hour for everybody
	// Own are the honeypot's public addresses. Those of its interfaces are added.
	Own []netip.Addr
	// Bait says whether a text has a credential in it that was planted here. An address with one is never asked for: it
	// would hand to somebody outside what only the pretend services are to see.
	Bait func(string) bool
	// Never says of an address that it is not for asking, whoever wants it and wherever a redirect came from: at some a
	// request is a message by itself, or tells its owner who asks.
	Never func(*url.URL) bool
	// Tells says of an address that whoever gets the request would learn something from it: of the pretend machine, or of
	// src, who wants it.
	Tells func(src netip.Addr, u *url.URL) bool
}

// Fetcher implements svc.Fetcher.
type Fetcher struct {
	o    Options
	own  map[netip.Addr]bool
	slot chan struct{}

	// Tests replace these to reach a local server.
	resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	allowed func(netip.AddrPort) bool
	port    func(uint16) bool
	now     func() time.Time
	roots   func(*http.Transport)

	mu    sync.Mutex
	pages map[string]*page        // by URL
	at    map[string]netip.Addr   // where each host was, the last time
	open  map[netip.AddrPort]bool // the servers that answered, and with port 0 their addresses
	shut  map[netip.AddrPort]bool // those that nobody got through to; true where they refused
	spent []*charge               // in the last hour, oldest first
	bytes int64
}

// charge is what a request took of the hour. One that got no answer counts for a third: a source that asks for what is
// not there leaves something for others.
type charge struct {
	at  time.Time
	src netip.Prefix
	n   int
}

const full = 3

// page is the answer to one request. It is remembered for an hour, failures too; done is closed when it is known.
type page struct {
	at       time.Time
	done     chan struct{}
	body     []byte
	ctype    string
	location string
	err      error
	answered bool // by a web server
	dropped  bool // the body was let go to make room
}

// New returns a Fetcher.
func New(o Options) *Fetcher {
	if o.MaxBytes <= 0 {
		o.MaxBytes = 16 << 20
	}
	if o.PerSource <= 0 {
		o.PerSource = 10
	}
	if o.Total <= 0 {
		o.Total = 60
	}
	f := &Fetcher{o: o, own: map[netip.Addr]bool{}, slot: make(chan struct{}, parallel), port: portOK, now: time.Now,
		pages: map[string]*page{}, at: map[string]netip.Addr{}, open: map[netip.AddrPort]bool{}, shut: map[netip.AddrPort]bool{}}
	for _, a := range o.Own {
		f.own[a.Unmap()] = true
	}
	if l, err := net.InterfaceAddrs(); err == nil {
		for _, a := range l {
			if p, err := netip.ParsePrefix(a.String()); err == nil {
				f.own[p.Addr().Unmap()] = true
			}
		}
	}
	f.resolve = func(ctx context.Context, host string) ([]netip.Addr, error) {
		return net.DefaultResolver.LookupNetIP(ctx, "ip", host+".") // the dot: no search domains
	}
	f.allowed = func(a netip.AddrPort) bool { return Public(a.Addr()) && !f.own[a.Addr().Unmap()] }
	return f
}

// Fetch implements svc.Fetcher. Redirects are followed, each one as a request of its own under the same rules.
func (f *Fetcher) Fetch(ctx context.Context, src netip.Addr, raw string) ([]byte, string, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	for range maxHops + 1 {
		u, err := f.check(src, raw)
		if err != nil {
			return nil, "", err
		}
		p, err := f.get(ctx, svc.Source(src), u)
		if err != nil {
			return nil, "", err
		}
		if p.location == "" {
			return p.body, p.ctype, nil
		}
		next, err := u.Parse(p.location)
		if err != nil {
			return nil, "", fmt.Errorf("%w: a redirect to nowhere", svc.ErrFetchRefused)
		}
		raw = next.String()
	}
	return nil, "", errors.New("too many redirects")
}

// get answers from memory, waits for the same request to finish, or makes it.
func (f *Fetcher) get(ctx context.Context, src netip.Prefix, u *url.URL) (*page, error) {
	key := u.String()
	f.mu.Lock()
	f.expire()
	p, known := f.pages[key]
	c := &charge{f.now(), src, full}
	if !known {
		if !f.affords(src) {
			f.mu.Unlock()
			return nil, fmt.Errorf("%w: the hour's budget is spent", svc.ErrFetchRefused)
		}
		f.spent = append(f.spent, c)
		p = &page{at: f.now(), done: make(chan struct{})}
		f.pages[key] = p
	}
	f.mu.Unlock()
	if !known {
		f.fill(ctx, p, u, c)
	}
	select {
	case <-p.done:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if p.dropped {
		return nil, fmt.Errorf("%w: fetched less than an hour ago", svc.ErrFetchRefused)
	}
	return p, p.err
}

// affords reports whether the hour has room for a request by src. The last third of everybody's is for sources that
// have had nothing yet. The caller holds the lock.
func (f *Fetcher) affords(src netip.Prefix) bool {
	one, all := 0, 0
	for _, c := range f.spent {
		if all += c.n; c.src == src {
			one += c.n
		}
	}
	most := f.o.Total * full
	if one > 0 {
		most -= most / 3
	}
	return one < f.o.PerSource*full && all < most
}

// fill makes the request for p. Whatever happens, p.done is closed.
func (f *Fetcher) fill(ctx context.Context, p *page, u *url.URL, c *charge) {
	var r page
	r.err = errors.New("the request did not finish")
	defer func() {
		f.mu.Lock()
		if !r.answered {
			c.n = full / 3
		}
		p.body, p.ctype, p.location, p.err = r.body, r.ctype, r.location, r.err
		f.bytes += int64(len(p.body))
		f.room(p)
		f.mu.Unlock()
		close(p.done)
	}()
	select {
	case f.slot <- struct{}{}:
		defer func() { <-f.slot }()
	case <-ctx.Done():
		r.err = ctx.Err()
		return
	}
	r.body, r.ctype, r.location, r.err = f.request(ctx, u, &r.answered)
}

// expire forgets what is over an hour old. The caller holds the lock.
func (f *Fetcher) expire() {
	old := f.now().Add(-window)
	for len(f.spent) > 0 && !f.spent[0].at.After(old) {
		f.spent = f.spent[1:]
	}
	for k, p := range f.pages {
		if !p.at.After(old) {
			f.bytes -= int64(len(p.body))
			delete(f.pages, k)
		}
	}
}

// room lets the oldest bodies go when too many are held, but not the one just made. The requests are still remembered,
// so they are not made again. The caller holds the lock.
func (f *Fetcher) room(but *page) {
	for f.bytes > keep {
		var oldest *page
		for _, p := range f.pages {
			if p != but && len(p.body) > 0 && (oldest == nil || p.at.Before(oldest.at)) {
				oldest = p
			}
		}
		if oldest == nil {
			return
		}
		f.bytes -= int64(len(oldest.body))
		oldest.body, oldest.dropped = nil, true
	}
}

// request makes one GET.
func (f *Fetcher) request(ctx context.Context, u *url.URL, answered *bool) (body []byte, ctype, location string, err error) {
	addrs, err := f.addresses(ctx, u.Hostname())
	if err != nil {
		return nil, "", "", err
	}
	t := &http.Transport{
		Proxy:                  nil, // never one from the environment
		DisableCompression:     true,
		TLSHandshakeTimeout:    8 * time.Second,
		ResponseHeaderTimeout:  10 * time.Second,
		MaxResponseHeaderBytes: 64 << 10,
		MaxIdleConns:           1,
		IdleConnTimeout:        time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			_, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			d := net.Dialer{Timeout: 8 * time.Second, Control: f.control}
			return d.DialContext(ctx, network, net.JoinHostPort(addrs[0].String(), port))
		},
	}
	if f.roots != nil {
		f.roots(t)
	}
	defer t.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, "", "", err
	}
	req.Header.Set("User-Agent", agent)
	res, err := t.RoundTrip(req) // not a Client: no cookies, no redirects
	if err != nil {
		if ctx.Err() == nil { // or it was only given too little time
			f.missed(addrs[0], u, err)
		}
		return nil, "", "", err
	}
	defer func() { _ = res.Body.Close() }()
	*answered = true
	f.answered(addrs[0], u)
	switch {
	case res.StatusCode >= 300 && res.StatusCode < 400 && res.Header.Get("Location") != "":
		return nil, "", res.Header.Get("Location"), nil
	case res.StatusCode != http.StatusOK:
		return nil, "", "", Status(res.StatusCode)
	case res.ContentLength > f.o.MaxBytes:
		return nil, "", "", errors.New("the file is too big")
	}
	body, err = io.ReadAll(io.LimitReader(res.Body, f.o.MaxBytes+1))
	if err != nil {
		return nil, "", "", err
	}
	if int64(len(body)) > f.o.MaxBytes {
		return nil, "", "", errors.New("the file is too big")
	}
	return body, res.Header.Get("Content-Type"), "", nil
}

// Status is the answer of a server that has not got what it was asked for.
type Status int

func (s Status) Error() string { return fmt.Sprintf("the server answered %d", int(s)) }

// Code is the HTTP status.
func (s Status) Code() int { return int(s) }

// at is where a request for u goes.
func at(a netip.Addr, u *url.URL) netip.AddrPort {
	port, err := strconv.ParseUint(u.Port(), 10, 16)
	if err != nil {
		if port = 80; u.Scheme == "https" {
			port = 443
		}
	}
	return netip.AddrPortFrom(a, uint16(port))
}

func (f *Fetcher) answered(a netip.Addr, u *url.URL) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.open) > 1000 {
		clear(f.open)
	}
	f.open[at(a, u)], f.open[netip.AddrPortFrom(a, 0)] = true, true
	delete(f.shut, at(a, u))
}

// missed remembers a server that there was no connection to. One that took it and then said nothing of use is there all
// the same.
func (f *Fetcher) missed(a netip.Addr, u *url.URL, err error) {
	var dial *net.OpError
	if errors.Is(err, svc.ErrFetchRefused) || errors.Is(err, context.Canceled) {
		return
	}
	if !errors.As(err, &dial) || dial.Op != "dial" {
		f.answered(a, u)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.shut) > 1000 {
		clear(f.shut)
	}
	if !f.open[at(a, u)] {
		f.shut[at(a, u)] = errors.Is(err, syscall.ECONNREFUSED)
	}
}

// Missed reports whether a server was asked for something and could not be reached, and whether that was because it
// refused. It asks nobody.
func (f *Fetcher) Missed(a netip.AddrPort) (refused, ok bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	refused, ok = f.shut[a]
	return refused, ok
}

// Reached reports whether a web server answered at a when it was asked for something, or with port 0 whether one did at
// that address. It asks nobody.
func (f *Fetcher) Reached(a netip.AddrPort) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.open[a]
}

// addresses resolves host. One private address among its answers condemns the name: that is how a name is made to
// point inwards on the second look.
func (f *Fetcher) addresses(ctx context.Context, host string) ([]netip.Addr, error) {
	l := []netip.Addr{}
	if a, err := netip.ParseAddr(host); err == nil {
		l = append(l, a)
	} else if l, err = f.resolve(ctx, host); err != nil {
		return nil, err
	}
	if len(l) == 0 {
		return nil, errors.New("no address")
	}
	for i, a := range l {
		l[i] = a.Unmap()
		if !f.allowed(netip.AddrPortFrom(l[i], 0)) {
			return nil, fmt.Errorf("%w: not a public address", svc.ErrFetchRefused)
		}
	}
	slices.SortStableFunc(l, func(a, b netip.Addr) int { return a.BitLen() - b.BitLen() }) // IPv4 first: a server always has it
	f.mu.Lock()
	if len(f.at) > 1000 {
		clear(f.at)
	}
	f.at[strings.ToLower(host)] = l[0]
	f.mu.Unlock()
	return l, nil
}

// At is the address that a host had when something was last fetched from it, for a client that prints it. It asks
// nobody.
func (f *Fetcher) At(host string) netip.Addr {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.at[strings.ToLower(host)]
}

// control runs on the socket just before it connects, so it sees the address really used.
func (f *Fetcher) control(_, address string, _ syscall.RawConn) error {
	a, err := netip.ParseAddrPort(address)
	if err != nil || !f.allowed(a) || !f.port(a.Port()) {
		return fmt.Errorf("%w: not a public address", svc.ErrFetchRefused)
	}
	return nil
}
