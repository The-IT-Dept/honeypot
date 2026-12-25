package rsync

import (
	"bufio"
	"bytes"
	"compress/flate"
	"context"
	"crypto/md5" //nolint:gosec // the protocol says so
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/access"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/quarantine"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/services/net/wire/wiretest"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/world"
)

// weights and ckpt are the modules of the machine that the tests have: one for everybody, and one with a password.
var weights, ckpt = func() (string, string) {
	d, _, stop := testkit.Deps()
	defer stop()
	l := world.Shares(d.Machine)
	return l[0].Name, l[1].Name
}()

// TestTheConfigurationSaysTheSame reads the modules, and the password of the closed ones, where an intruder would.
func TestTheConfigurationSaysTheSame(t *testing.T) {
	d, _, stop := testkit.Deps()
	t.Cleanup(stop)
	d.Access = access.New(access.Options{})
	s := wiretest.With(t, New, d)
	c := wiretest.Dial(t, s, "rsync")
	c.Send("@RSYNCD: 31.0 sha256 md5\n" + ckpt + "\n")
	c.Until("AUTHREQD ")
	challenge := strings.TrimSpace(c.Until("\n"))
	c.Ask("backup "+answer("sha256", world.RsyncPassword(d.Machine), challenge)+"\n", "@RSYNCD: OK\n")
	c.End()
}

func TestModules(t *testing.T) {
	s := wiretest.Make(t, New)
	c := wiretest.Dial(t, s, "rsync")
	c.Ask("@RSYNCD: 31.0 md5\n\n", greeting+fmt.Sprintf("%-15s\t", weights))
	if got := c.All(); !strings.HasSuffix(got, "@RSYNCD: EXIT\n") {
		t.Errorf("%q", got)
	}
	c.End()
	c = wiretest.Dial(t, s, "rsync")
	c.Ask("@RSYNCD: 31.0\nnope\n", greeting+"@ERROR: Unknown module 'nope'\n")
	c.End()
}

func TestLogin(t *testing.T) {
	c := wiretest.Dial(t, wiretest.Make(t, New), "rsync")
	c.Send("@RSYNCD: 31.0 sha256 md5\n" + ckpt + "\n")
	c.Until("AUTHREQD ")
	challenge := strings.TrimSpace(c.Until("\n"))
	c.Ask("backup "+answer("sha256", "changeme", challenge)+"\n", "@RSYNCD: OK\n")
	c.Send("--server\x00--sender\x00-logDtpre.iLsfxC\x00.\x00" + ckpt + "/run7\x00\x00\x04\x00\x00\x07\x00\x00\x00\x00")
	if got := c.Until("(2)\n"); !strings.Contains(got, `link_stat "/run7" (in `+ckpt+`) failed`) {
		t.Errorf("%q", got)
	}
	ev := c.End()
	if e := wiretest.Login(t, ev, "backup", "changeme"); e.Data["method"] != "rsync sha256" || e.Data["accepted"] != true {
		t.Errorf("%+v", e.Data)
	}
	wiretest.Find(t, ev, event.Command, func(e event.Event) bool { return strings.HasSuffix(e.Command, ckpt+"/run7") })
}

// begin speaks as the client up to the frames. That the two halves in proto.go agree says little by itself: they were
// checked against rsync 3.5.2, both ways, with and without -z.
func begin(t *testing.T, s any, module, args string) (*wiretest.Client, *in, *out) {
	t.Helper()
	c := wiretest.Dial(t, s, "rsync")
	c.Send("@RSYNCD: 31.0 sha256 md5\n" + module + "\n")
	if module != weights {
		c.Until("AUTHREQD ")
		c.Send("backup " + answer("sha256", "changeme", strings.TrimSpace(c.Until("\n"))) + "\n")
	}
	c.Until("@RSYNCD: OK\n")
	c.Send(strings.ReplaceAll(args, " ", "\x00") + "\x00\x00")
	c.Read(5)
	return c, &in{r: c.Conn, prev: -1}, &out{w: bufio.NewWriter(c), prev: -1}
}

// data is a file's content as a client sends it.
func (x *session) data(b []byte) {
	if x.o.zip {
		p := &pieces{w: x.w}
		z, _ := flate.NewWriter(p, 6)
		_, _ = z.Write(b)
		_ = z.Flush()
		p.end()
		x.w.add(0)
		return
	}
	x.w.int32(int32(len(b)))
	x.w.add(b...)
	x.w.int32(0)
}

// push sends one directory with a file in it, and returns what was recorded.
func push(t *testing.T, s any, args, dir, name, data string, zip bool) []event.Event {
	t.Helper()
	c, r, w := begin(t, s, ckpt, args)
	x := &session{w: w, r: r, o: flags{zip: zip}}
	if strings.Contains(args, "--delete") {
		w.int32(0)
	}
	at := time.Unix(1700000000, 0)
	w.list([]file{{name: dir, mode: modeDir | 0o755, at: at}, {name: dir + "/" + name, size: int64(len(data)), mode: modeFile | 0o755, at: at}}, flags{links: true, owner: true, ids: true})
	w.send()
	if n := r.index(); n != 1 {
		t.Fatalf("asked for %d", n)
	}
	r.bytes(2 + 16)
	w.index(1)
	w.int16(transfer)
	w.add(make([]byte, 16)...)
	x.data([]byte(data))
	w.add(make([]byte, 16)...)
	for range 4 {
		w.index(done)
	}
	w.send()
	for range 4 {
		if r.index() != done || r.err != nil {
			t.Fatal("no end", r.err)
		}
	}
	_ = c.Conn.(*net.TCPConn).CloseWrite() // the service answers before it has read it all
	_ = c.All()
	return c.End()
}

func pull(t *testing.T, s any, module, p string) (l []file, data string) {
	t.Helper()
	c, r, w := begin(t, s, module, "--server --sender -lre.iLsfxC . "+module+p)
	w.int32(0)
	w.send()
	l = r.list(flags{links: true})
	for i, f := range l {
		if f.mode&modeFormat != modeFile || f.size > 1<<20 {
			continue
		}
		w.index(int32(i))
		w.int16(transfer)
		w.add(make([]byte, 16)...)
		w.send()
		if n := r.index(); n != int32(i) {
			t.Fatalf("got %d instead of %d", n, i)
		}
		r.bytes(2 + 16)
		var b bytes.Buffer
		(&session{r: r}).content(&b)
		if h := md5.Sum(b.Bytes()); string(r.bytes(16)) != string(h[:]) {
			t.Error("the wrong sum")
		}
		data += b.String()
	}
	if r.err != nil {
		t.Fatal(r.err)
	}
	c.End()
	return l, data
}

func TestCopy(t *testing.T) {
	d, _, stop := testkit.Deps()
	t.Cleanup(stop)
	d.Quarantine = &quarantine.Store{Dir: t.TempDir()}
	s := wiretest.With(t, New, d)
	big := strings.Repeat("#!/bin/sh\n# 0123456789 not much to pack\n", 5000)
	for _, zip := range []bool{false, true} {
		args := map[bool]string{false: "--server -lore.iLsfxC . " + ckpt + "/", true: "--server -lorze.iLsfxC . " + ckpt + "/"}[zip]
		ev := push(t, s, args, "x", "miner.sh", big, zip)
		sum := sha256.Sum256([]byte(big))
		e := wiretest.Find(t, ev, event.FileUpload, nil)
		if e.SHA256 != hex.EncodeToString(sum[:]) || e.File != "/raid/ckpt/x/miner.sh" || e.Data["saved"] != true {
			t.Errorf("%+v", e)
		}
	}
	if l, got := pull(t, s, ckpt, "/x"); got != big || len(l) != 2 || l[1].name != "x/miner.sh" || l[1].at.Unix() != 1700000000 {
		t.Errorf("%+v, %d bytes", l, len(got))
	}
	// A copy of an empty directory over a full one is a way to wipe it.
	push(t, s, "--server -lore.iLsfxC --delete-during . "+ckpt+"/", "x", "note", "pay", false)
	if l, got := pull(t, s, ckpt, "/x/"); got != "pay" || len(l) != 2 {
		t.Errorf("%+v %q", l, got)
	}
}

// A client that has some of a file gets the rest: by --append, and by the sums of its blocks.
func TestTakenUpAgain(t *testing.T) {
	d, _, stop := testkit.Deps()
	t.Cleanup(stop)
	text := bytes.Repeat([]byte("0123456789abcdef"), 1000) // of 700 byte blocks there are 22 and a part of one
	fs := d.Homes.For("198.51.100.7").As(0, 0)
	if err := fs.WriteFile("/root/f", text, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		args string
		have int
		sum  []byte // of what follows
		gone int    // bytes that are sent
	}{{"", 0, text, 16000}, {"--append", 7300, text[7300:], 8700}, {"--append --append", 7300, text, 8700}, {"", 7300, text, 10100}, {"-c", 0, text, 16000}} {
		var said, got bytes.Buffer
		ask := &out{w: bufio.NewWriter(&said), prev: -1}
		ask.int32(0)
		ask.index(0)
		ask.int16(transfer)
		blocks := int32((c.have + 699) / 700)
		for _, n := range []int32{blocks, 700, 16, int32(c.have % 700)} {
			ask.int32(n)
		}
		for i := 0; i < c.have && !strings.Contains(c.args, "append"); i += 700 {
			b := bytes.Clone(text[i:min(i+700, c.have)])
			if i == 1400 || i == 6300 { // these are not right
				b[5]++
			}
			h := md5.Sum(append(b, 9, 0, 0, 0)) //nolint:gosec // the protocol says so
			ask.int32(0)
			ask.add(h[:]...)
		}
		for range 5 {
			ask.index(done)
		}
		ask.send()
		sess := svc.NewSession(d.Bus, "ssh", netip.MustParseAddrPort("198.51.100.7:40000"), 22)
		args := append(strings.Fields(c.args), "--sender", "-r", ".", "/root/f")
		o, _ := options(args)
		x := &session{service: &service{d}, sess: sess, o: o, args: args, paths: []string{"/root/f"}, r: &in{r: &said, prev: -1}, w: &out{w: bufio.NewWriter(&got), prev: -1}, fs: fs, ctx: t.Context(), seed: 9}
		x.give()
		x.w.send()
		r := &in{r: &got, prev: -1}
		if l := r.list(o); len(l) != 1 || l[0].size != 16000 {
			t.Fatalf("%+v", l)
		}
		r.index()
		r.bytes(2 + 16)
		all, gone := []byte(nil), 0
		if o.add > 0 {
			all = append(all, text[:c.have]...)
		}
		for r.err == nil {
			n := r.int32()
			if n == 0 {
				break
			} else if n > 0 {
				all, gone = append(all, r.bytes(int(n))...), gone+int(n)
			} else {
				at := int(-n-1) * 700
				all = append(all, text[at:min(at+700, c.have)]...)
			}
		}
		h := md5.Sum(c.sum) //nolint:gosec // the protocol says so
		if sum := r.bytes(16); r.err != nil || !bytes.Equal(all, text) || gone != c.gone || !bytes.Equal(sum, h[:]) {
			t.Errorf("%s with %d: %d bytes of which %d were sent, not %d; the sum is %x and not %x; %v", c.args, c.have, len(all), gone, c.gone, sum, h, r.err)
		}
	}
}

// TestOverSSH talks to the command that a client starts on the other side of its SSH, as somebody who may not write
// everywhere. That a real rsync agrees is tested with the SSH service.
func TestOverSSH(t *testing.T) {
	d, log, stop := testkit.Deps()
	t.Cleanup(stop)
	talk := func(user, args string, f func(r *in, w *out)) (string, int) {
		t.Helper()
		in1, to := io.Pipe()
		from, out1 := io.Pipe()
		var errs bytes.Buffer
		sh := shell.New(shell.Options{Deps: d, Sess: svc.NewSession(d.Bus, "ssh", netip.MustParseAddrPort("198.51.100.7:40000"), 22), User: user, Stdin: in1, Stdout: out1, Stderr: &errs})
		status := make(chan int, 1)
		go func() {
			st := sh.Run(context.Background(), "rsync --server "+args)
			_ = out1.Close()
			_ = in1.Close()
			status <- st
		}()
		if strings.Contains(args, " -s") {
			_, _ = io.WriteString(to, "rsync\x00.\x00/root/bots/x86\x00/root/a.out\x00\x00")
		}
		var head [9]byte
		_, _ = io.ReadFull(from, head[:4])
		_, _ = to.Write([]byte{32, 0, 0, 0})
		_, _ = io.ReadFull(from, head[4:])
		if head[0] != 31 || head[4] != 0 {
			t.Errorf("begins with %v", head)
		}
		f(&in{r: from, prev: -1}, &out{w: bufio.NewWriter(to), prev: -1})
		go func() { _, _ = io.Copy(io.Discard, from) }()
		_ = to.Close()
		return errs.String(), <-status
	}
	put := func(name, data string) func(r *in, w *out) {
		return func(r *in, w *out) {
			w.list([]file{{name: name, size: int64(len(data)), mode: modeFile | 0o755, at: time.Unix(1700000000, 0)}}, flags{links: true, owner: true, ids: true})
			w.send()
			if n := r.index(); n != 0 {
				t.Errorf("asked for %d", n)
			}
			r.bytes(2 + 16)
			w.index(0)
			w.int16(transfer)
			w.add(make([]byte, 16)...)
			(&session{w: w}).data([]byte(data))
			w.add(make([]byte, 16)...)
			for range 4 {
				w.index(done)
			}
			w.send()
		}
	}
	if errs, st := talk("root", "-lore.iLsfxC . bots/", put("x86", "\x7fELF and more")); st != 0 || errs != "" {
		t.Errorf("%d %q", st, errs)
	}
	if _, st := talk("root", "-lore.iLsfxC . a.out", put("a.out", "x")); st != 0 {
		t.Error(st)
	}
	if _, st := talk("deploy", "-lore.iLsfxC . /etc/", put("evil", "x")); st != 23 {
		t.Errorf("somebody without rights wrote to /etc: %d", st)
	}
	_, st := talk("root", "--sender -lre.iLsfxC . /root/bots", func(r *in, w *out) {
		w.int32(0)
		w.send()
		if l := r.list(flags{links: true}); len(l) != 2 || l[1].name != "bots/x86" {
			t.Errorf("%+v", l)
		}
		for range 5 {
			w.index(done)
		}
		w.send()
	})
	if st != 0 {
		t.Errorf("ends with %d", st)
	}
	// Names that come before the talk, rights and packers, and a rule: what the client has excluded it will not take.
	_, st = talk("root", "--sender -slAXre.iLsfxC --compress-choice=zstd", func(r *in, w *out) {
		w.int32(5)
		w.text("- a.*")
		w.int32(0)
		w.send()
		if l := r.list(flags{links: true}); len(l) != 1 || l[0].name != "x86" {
			t.Errorf("%+v", l)
			return
		}
		if b := r.bytes(4); !bytes.Equal(b, make([]byte, 4)) { // the list ended with the rights, for a reader who knows none
			t.Errorf("rights: %v", b)
		}
		w.index(0)
		w.int16(transfer)
		w.add(make([]byte, 16)...)
		w.send()
		if n := r.index(); n != 0 {
			t.Errorf("sent %d", n)
		}
		r.bytes(2 + 16)
		want := "\x40\x06\x28\xb5\x2f\xfd\x00\x58\x40\x10" + "\x68\x00\x00" + "\x7fELF and more" + "\x00"
		if got := r.text(len(want)); got != want {
			t.Errorf("%q", got)
		}
		r.bytes(16)
		for range 5 {
			w.index(done)
		}
		w.send()
	})
	if st != 0 {
		t.Errorf("ends with %d", st)
	}
	n := 0
	for _, e := range log.Events(event.FileUpload) {
		if e.File == "/root/bots/x86" && e.Data["via"] == "rsync" && e.Size == 13 {
			n++
		}
	}
	if n != 1 {
		t.Errorf("the upload is recorded %d times", n)
	}
}

func TestModels(t *testing.T) {
	s := wiretest.Make(t, New)
	if l, _ := pull(t, s, weights, "/"); len(l) < 3 || l[0].name != "." || !l[1].dir() {
		t.Errorf("%+v", l)
	}
	c, r, _ := begin(t, s, weights, "--server -lre.iLsfxC . "+weights+"/")
	if got := c.All(); !strings.Contains(got, "ERROR: module is read only\n") {
		t.Errorf("%q", got)
	}
	_ = r
	c.End()
}

func TestNumbers(t *testing.T) {
	var b bytes.Buffer
	w := &out{w: bufio.NewWriter(&b), prev: -1}
	longs := []int64{0, 1, 0x7f, 0x80, 0xffff, 0xffffff, 0x1000000, 140_429_556_184, 1 << 40, 1<<62 + 5}
	indexes := []int32{0, 1, 300, 299, 70000, done, 70001, 40_000_000}
	for _, n := range longs {
		w.varlong(n, 3)
	}
	for _, n := range indexes {
		w.index(n)
	}
	w.send()
	r := &in{r: &b, prev: -1}
	for _, n := range longs {
		if got := r.varlong(3); got != n {
			t.Errorf("%d became %d", n, got)
		}
	}
	for _, n := range indexes {
		if got := r.index(); got != n {
			t.Errorf("%d became %d", n, got)
		}
	}
	if r.err != nil {
		t.Error(r.err)
	}
}

func TestJunk(t *testing.T) {
	const in = "@RSYNCD: 31.0\nmodels\na b\n"
	wiretest.Junk(t, wiretest.Make(t, New), "@RSYNCD: 31.0\n", in, in+strings.Repeat("a\x00", 5000), in+strings.Repeat("a", 20000), "@RSYNCD: 31.0\nmodels\n\n\x00", "@RSYNCD: 9\n#x\n")
}

func FuzzServe(f *testing.F) {
	f.Add([]byte("@RSYNCD: 31.0 md5\nmodels\na b\n--server\x00--sender\x00.\x00models/x\x00\x00"))
	f.Add([]byte("@RSYNCD: 31.0\n#list\n"))
	f.Add([]byte("@RSYNCD: 31.0\nmodels\n--server\x00--sender\x00-lr\x00.\x00models/\x00\x00" + "\x18\x00\x00\x07\x00\x00\x00\x00\x02\x00\x80" + strings.Repeat("\x00", 16) + "\x00"))
	d, _, stop := testkit.Deps()
	f.Cleanup(stop)
	s, _ := New(d)
	f.Fuzz(func(t *testing.T, b []byte) { wiretest.Script(t, s, b) })
}

// FuzzTake is past the password, where the lists and files are read.
func FuzzTake(f *testing.F) {
	f.Add([]byte("\x15\x00\x00\x07\x01\x01a\x00\x01\x00\x00\x00\x00\x00\x00\xa4\x81\x00\x00\x00\x00\x00\x00\x00"), true)
	d, _, stop := testkit.Deps()
	f.Cleanup(stop)
	f.Fuzz(func(_ *testing.T, b []byte, zip bool) {
		sess := svc.NewSession(d.Bus, "rsync", netip.MustParseAddrPort("198.51.100.7:1"), 1)
		x := &session{service: &service{d: d}, sess: sess, m: world.Shares(d.Machine)[1], o: flags{zip: zip, links: true}, args: []string{"--delete"}, paths: []string{"/a/"},
			r: &in{r: bytes.NewReader(b), prev: -1}, w: &out{w: bufio.NewWriter(io.Discard), prev: -1}, fs: wire.FS(d, sess)}
		x.take(context.Background())
	})
}
