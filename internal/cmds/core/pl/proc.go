package pl

import (
	"encoding/binary"
	"net/netip"
	"strings"
	"syscall"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/cmds/core/unix"
)

func (in *Interp) environ() []string {
	l := make([]string, 0, 32)
	for _, e := range in.environs().ents {
		if e.c != nil {
			in.charge(32)
			l = append(l, e.k+"="+in.str(in.get(e.c)))
		}
	}
	return l
}

// needsShell says whether Perl gives a command to sh. Others it starts itself.
func needsShell(s string) bool {
	s = strings.TrimSpace(s)
	if strings.ContainsAny(s, "$&*(){}[]'\";\\|?<>~`\n") {
		return true
	}
	w, _, _ := strings.Cut(s, " ")
	return w == "exec" || w == "." || strings.Contains(w, "=")
}

// spawn starts a command beside the program.
// spawn starts a program: file, or the one that args begins with. whole is a command as sh reads it.
func (in *Interp) spawn(args []string, file string, whole bool, fds map[int]int) (int, error) {
	argv := args
	if whole {
		if needsShell(args[0]) {
			argv = []string{"sh", "-c", args[0]}
		} else {
			in.sized(len(args[0]))
			argv = strings.Fields(args[0])
		}
	}
	if len(argv) == 0 {
		return 0, syscall.ENOENT
	}
	env := in.environ()
	if file == "" {
		file = argv[0]
	}
	if whole && file == "sh" {
		file = "/bin/sh"
	} else {
		var err error
		if file, err = in.os.Find(file, env); err != nil {
			return 0, err
		}
	}
	return in.os.Start(unix.Program{File: file, Argv: argv, Env: env, Fds: fds})
}

func (in *Interp) texts(l []any) []string {
	out := make([]string, 0, 8)
	for _, v := range l {
		in.charge(16)
		out = append(out, in.str(v))
	}
	return out
}

func (in *Interp) setStatus(st int64) { in.set(in.glob("main::?").scalar(), st) }

// wait is waitpid. The status is as wait(2) has it.
func (in *Interp) wait(pid int, quick bool) (int, int64) {
	in.settle(!quick)
	for {
		got, st, sig, err := in.os.Wait(pid, quick)
		if in.os.Ctx.Err() != nil {
			panic(gone{130})
		}
		if err == syscall.EINTR { //nolint:errorlint // those of unix are not wrapped
			in.interrupted()
			continue
		}
		if err != nil {
			in.errno(err)
			return -1, -1
		}
		status := int64(st&255) << 8
		if sig != 0 {
			status = int64(sig)
		}
		if got > 0 && in.handler("CHLD") == "IGNORE" { // nobody can wait for them
			in.errn = 10
			return -1, -1
		}
		return got, status
	}
}

func (in *Interp) system(args []any, file string) any {
	in.flushAll()
	pid, err := in.spawn(in.texts(args), file, len(args) == 1 && file == "", in.os.Inherited())
	if err != nil {
		in.errno(err)
		in.setStatus(-1)
		return int64(-1)
	}
	_, st := in.wait(pid, false)
	in.setStatus(st)
	return st
}

// exec has another program go on in place of this one.
func (in *Interp) exec(args []any, file string) any {
	in.flushAll()
	pid, err := in.spawn(in.texts(args), file, len(args) == 1 && file == "", in.os.Inherited())
	if err != nil {
		in.errno(err)
		return ""
	}
	in.rest()
	_, st, sig, _ := in.os.Wait(pid, false)
	for in.os.Ctx.Err() == nil && st == 0 && sig == 0 {
		if _, s, g, err := in.os.Wait(pid, false); err != syscall.EINTR { //nolint:errorlint // those of unix are not wrapped
			if err == nil {
				st, sig = s, g
			}
			break
		}
	}
	if sig != 0 {
		st = 128 + sig
	}
	panic(gone{st})
}

func opBacktick(in *Interp, i *ins) {
	cmd := in.str(in.pop())
	want := in.want(i.b)
	in.flushAll()
	r, w, err := in.os.Pipe()
	if err != nil {
		in.errno(err)
		in.give(lst{}, want)
		return
	}
	fds := in.os.Inherited()
	fds[1] = w
	pid, err := in.spawn([]string{cmd}, "", true, fds)
	_ = in.os.Close(w)
	if err != nil {
		_ = in.os.Close(r)
		in.errno(err)
		in.setStatus(-1)
		in.give(lst{}, want)
		return
	}
	f := &file{fd: r, r: true}
	for in.fill(f) {
	}
	_ = in.os.Close(r)
	_, st := in.wait(pid, false)
	in.setStatus(st)
	f.fd, f.mem = -1, true
	if want == wList {
		in.lines(func() (string, bool) { return in.readLine(f) }, want)
		return
	}
	in.give(string(f.buf), want)
}

// openPipe starts a command whose output, or input, is the file. Without a command it forks.
func (in *Interp) openPipe(g *glob, reads bool, args []string, whole bool) bool {
	in.flushAll()
	r, w, err := in.os.Pipe()
	if err != nil {
		in.errno(err)
		return false
	}
	ours, theirs, std := r, w, 1
	if !reads {
		ours, theirs, std = w, r, 0
	}
	if len(args) == 1 && args[0] == "-" {
		pid, err := in.split(func(n *Interp) {
			_ = n.os.Dup2(theirs, std, true)
			_ = n.os.Close(ours)
			_ = n.os.Close(theirs)
			n.give(int64(0), wScalar)
		})
		_ = in.os.Close(theirs)
		if err != nil {
			_ = in.os.Close(ours)
			in.errno(err)
			return false
		}
		in.attach(g, &file{fd: ours, r: reads, w: !reads, pid: pid})
		in.forked = pid
		return true
	}
	fds := in.os.Inherited()
	fds[std] = theirs
	pid, err := in.spawn(args, "", whole, fds)
	_ = in.os.Close(theirs)
	if err != nil {
		_ = in.os.Close(ours)
		in.errno(err)
		return false
	}
	in.attach(g, &file{fd: ours, r: reads, w: !reads, pid: pid})
	in.forked, in.errn = pid, 29 // Perl asks a pipe where it is
	return true
}

// sleep waits, and says for how long it did.
func (in *Interp) sleep(d time.Duration, forever bool) time.Duration {
	from := time.Now()
	in.settle(d >= time.Second || forever)
	for d > 0 || forever {
		s := min(d, time.Minute)
		if forever {
			s = time.Minute
		}
		ok := in.os.Sleep(s)
		if budget.Rest(in.os.Ctx) != nil {
			panic(gone{130})
		}
		if !ok {
			break
		}
		d -= s
	}
	return time.Since(from)
}

// alarm is the clock that alarm sets.
type alarm struct {
	at   time.Time
	stop func()
}

func (in *Interp) setAlarm(d time.Duration) (left time.Duration) {
	if in.alarm != nil {
		in.alarm.stop()
		left = max(0, time.Until(in.alarm.at))
		in.alarm = nil
	}
	if d <= 0 {
		return left
	}
	over := make(chan struct{})
	os, ctx := in.os, in.os.Ctx
	os.Sh.Sess.Go(func() {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-t.C:
			_ = os.Kill(0, 14)
		case <-over:
		case <-ctx.Done():
		}
	})
	in.alarm = &alarm{at: time.Now().Add(d), stop: func() { close(over) }}
	return left
}

// Sockets.

func packAddr(a unix.Addr) string {
	switch {
	case a.Path != "" || !a.IsValid():
		b := make([]byte, 110)
		b[0] = unix.AFUnix
		copy(b[2:], a.Path)
		return string(b)
	case a.Addr().Unmap().Is4():
		b := make([]byte, 16)
		b[0] = unix.AFInet
		binary.BigEndian.PutUint16(b[2:], a.Port())
		x := a.Addr().Unmap().As4()
		copy(b[4:], x[:])
		return string(b)
	}
	b := make([]byte, 28)
	b[0] = unix.AFInet6
	binary.BigEndian.PutUint16(b[2:], a.Port())
	x := a.Addr().As16()
	copy(b[8:], x[:])
	return string(b)
}

func unpackAddr(s string) (a unix.Addr, ok bool) {
	if len(s) < 3 {
		return a, false
	}
	switch s[0] {
	case unix.AFUnix:
		a.Path, _, _ = strings.Cut(s[2:], "\x00")
		return a, a.Path != ""
	case unix.AFInet:
		if len(s) < 8 {
			return a, false
		}
		x, _ := netip.AddrFromSlice([]byte(s[4:8]))
		a.AddrPort = netip.AddrPortFrom(x, uint16(s[2])<<8|uint16(s[3]))
		return a, true
	case unix.AFInet6:
		if len(s) < 24 {
			return a, false
		}
		x, _ := netip.AddrFromSlice([]byte(s[8:24]))
		a.AddrPort = netip.AddrPortFrom(x, uint16(s[2])<<8|uint16(s[3]))
		return a, true
	}
	return a, false
}

// reached is told of each address that the program connects to, and tells the Host of it once.
func (in *Interp) reached(to netip.AddrPort) {
	in.told.Lock()
	s := to.String()
	if h := in.hosts[to.Addr().String()]; h != "" {
		s = h + s[strings.LastIndexByte(s, ':'):]
	}
	seen := in.calls[s] || len(in.calls) > 100
	in.calls[s] = true
	in.told.Unlock()
	if !seen && in.Fetch != nil && !to.Addr().IsLoopback() {
		in.Fetch(in.os.Ctx, "", s, nil, nil)
	}
}

// address finds the address for a name, and remembers the name.
func (in *Interp) lookup(name string) (netip.Addr, bool) {
	in.settle(false)
	l, err := in.os.Resolve("perl", name)
	if err != nil || len(l) == 0 {
		in.errno(err)
		return netip.Addr{}, false
	}
	a := l[0]
	for _, x := range l {
		if x.Is4() {
			a = x
			break
		}
	}
	in.told.Lock()
	if in.hosts == nil || len(in.hosts) > 1000 {
		in.hosts = map[string]string{}
	}
	if _, err := netip.ParseAddr(name); err != nil {
		in.hosts[a.String()] = name[:min(len(name), 255)]
	}
	in.told.Unlock()
	return a, true
}

func (in *Interp) socket(g *glob, family, typ int) bool {
	in.spare()
	fd, err := in.os.Socket(family, typ&0xf)
	if err != nil {
		in.errno(err)
		return false
	}
	in.attach(g, &file{fd: fd, r: true, w: true})
	return true
}

func (in *Interp) connect(f *file, to string) bool {
	a, ok := unpackAddr(to)
	if !ok {
		in.errn = 22
		return false
	}
	in.settle(true)
	err := in.os.Connect(f.fd, a)
	if in.os.Ctx.Err() != nil {
		panic(gone{130})
	}
	if err != nil {
		in.errno(err)
		return false
	}
	return true
}

func (in *Interp) accept(g *glob, f *file) any {
	in.spare()
	in.settle(true)
	fd, from, err := in.os.Accept(f.fd)
	if in.os.Ctx.Err() != nil {
		panic(gone{130})
	}
	if err != nil {
		in.errno(err)
		return ""
	}
	in.attach(g, &file{fd: fd, r: true, w: true})
	return packAddr(from)
}

// poll is select for descriptors: which of them can be read, or written.
func (in *Interp) poll(r, w []int, limit time.Duration) ([]int, []int, error) {
	in.settle(limit < 0 || limit >= time.Second)
	a, b, err := in.os.Poll(r, w, limit)
	if budget.Rest(in.os.Ctx) != nil {
		panic(gone{130})
	}
	return a, b, err
}

// selectBits is select with four arguments.
func (in *Interp) selectBits(a []any) any {
	limit := time.Duration(-1)
	if v := in.plain(a[3]); v != nil {
		limit = time.Duration(max(0, min(in.float(v), 1e9)) * 1e9)
	}
	var sets [3][]int
	any := false
	for i := range sets {
		s := in.str(a[i])
		for fd := range min(8*len(s), 4096) {
			if s[fd/8]>>(fd%8)&1 != 0 {
				sets[i] = append(sets[i], fd)
				any = true
			}
		}
	}
	if !any {
		if limit < 0 {
			in.sleep(0, true)
			in.errn = 4
			return int64(-1)
		}
		from := time.Now()
		if in.sleep(limit, false) < limit-time.Millisecond && time.Since(from) < limit-time.Millisecond {
			in.errn = 4
			return int64(-1)
		}
		return int64(0)
	}
	r, w, err := in.poll(sets[0], sets[1], limit)
	if err != nil {
		in.errno(err)
		return int64(-1)
	}
	for i, l := range [][]int{r, w, nil} {
		c, ok := a[i].(*cell)
		if !ok || in.get(c) == nil {
			continue
		}
		b := make([]byte, min(len(in.str(in.get(c))), 1024/8)) // as many as there are descriptors
		for _, fd := range l {
			b[fd/8] |= 1 << (fd % 8)
		}
		in.set(c, string(b))
	}
	return int64(len(r) + len(w))
}
