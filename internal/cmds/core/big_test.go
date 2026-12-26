package core

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/md5" //nolint:gosec // what thieves use
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"hash/crc32"
	"io"
	"net/netip"
	"path"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit/raced"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
)

// carry runs a script whose output is a connection, and passes that to w.
func (b *box) carry(w io.Writer, script string) int {
	b.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	s := shell.New(shell.Options{Deps: b.d, Sess: svc.NewSession(b.d.Bus, "ssh", netip.MustParseAddrPort("198.51.100.7:40000"), 22), User: "root", Stdin: strings.NewReader(""), Stdout: w, Stderr: w, Paced: true})
	return s.Run(ctx, script)
}

func (b *box) disk() *vfs.FS { return b.d.Homes.For("198.51.100.7").As(0, 0) }

// find is the first file of at least this size whose name ends so.
func (b *box) find(end string, least int64) (p string) {
	walk(b.t.Context(), b.disk(), "/raid", func(i vfs.Info, _ int) bool {
		if p == "" && strings.HasSuffix(i.Path, end) && i.Len() >= least {
			p = i.Path
		}
		return p == ""
	})
	if p == "" {
		b.t.Fatalf("no %s", end)
	}
	return p
}

func (b *box) part(p string, off, n int64) []byte {
	f, err := b.disk().Open(p)
	if err != nil {
		b.t.Fatal(err)
	}
	out := make([]byte, min(n, f.Size()-off))
	if _, err := f.ReadAt(out, off); err != nil && !errors.Is(err, io.EOF) {
		b.t.Fatal(err)
	}
	return out
}

func hashedAs(h hash.Hash, b []byte) string { _, _ = h.Write(b); return hex.EncodeToString(h.Sum(nil)) }

// Whatever takes a file, the same bytes come out.
func TestCarriedOff(t *testing.T) {
	defer func(r float64) { packRate = r }(packRate)
	packRate = 2e9
	b := newBox(t)
	b.d.Homes.Mark = world.Marks(b.d.Machine)
	small := b.find("/adapter_model.safetensors", 9<<20)
	f, _ := b.disk().Open(small)
	size := f.Size()
	all := b.part(small, 0, size)
	huge := b.find(".safetensors", 1<<30)
	h, _ := b.disk().Open(huge)
	total := h.Size()
	const m = 1 << 20
	for _, c := range []struct {
		script string
		want   []byte
	}{
		{"cat F", all},
		{"cat < F", all},
		{"head -c 10485760 F", all[:10<<20]},
		{"tail -c 9437184 F", all[size-9<<20:]},
		{"tail -c +12000001 F", all[12000000:]},
		{"head -c -1000000 F", all[:size-1000000]},
		{"dd if=F bs=1M count=16 2>/dev/null", all[:16<<20]},
		{"dd if=F bs=1M skip=8 count=8 status=none", all[8<<20 : 16<<20]},
		{"dd if=F bs=64K iflag=skip_bytes,count_bytes skip=10000001 count=9000001 status=none", all[10000001:19000002]},
		{"dd bs=1M skip=9 status=none < F", all[9<<20:]},
		{"tail -c +10000001 F | head -c 9000000", all[10000000:19000000]},
		{"python3 -c 'import sys; f=open(\"F\",\"rb\"); f.seek(10000000); sys.stdout.buffer.write(f.read(3000000))'", all[10000000:13000000]},
		{"python3 -c 'import sys,shutil; shutil.copyfileobj(open(\"F\",\"rb\"), sys.stdout.buffer)'", all},
		{"cp F /tmp/a; cat /tmp/a", all},
		{"python3 -c 'import shutil; shutil.copyfile(\"F\",\"/tmp/p\"); shutil.copy2(\"F\",\"/tmp/q\")'; cmp /tmp/p /tmp/q; cat /tmp/p", all},
		{"python3 -c 'import sys,mmap; f=open(\"F\",\"rb\"); m=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ); m.seek(5); w=sys.stdout.buffer.write; w(m[:5]); w(m.read(3000000)); w(m[3000005:9000000]); w(bytes([m[9000000]])); n=len(m); [w(m[i:min(i+4000000,n)]) for i in range(9000001,n,4000000)]'", all},
		{"cd /tmp && split -b 10M F x. && cat x.*", all},
		{"H=G; dd if=$H bs=1M skip=700 count=20 status=none", b.part(huge, 700*m, 20*m)},
		{"tail -c 9000000 G", b.part(huge, total-9000000, 9000000)},
		{"cd /tmp && split -b 1073741824 G y. && cat y.aa | head -c 12000000; cat y.ab | head -c 100; rm y.*", append(b.part(huge, 0, 12000000), b.part(huge, 1<<30, 100)...)},
	} {
		var out bytes.Buffer
		script := strings.NewReplacer("F", small, "G", huge).Replace(c.script)
		if st := b.carry(&out, script); st != 0 || !bytes.Equal(out.Bytes(), c.want) {
			t.Errorf("%s: status %d, %d bytes of %d; %.200q", c.script, st, out.Len(), len(c.want), out.Bytes())
		}
	}
	for script, want := range map[string]string{
		"md5sum < F":  hashedAs(md5.New(), all) + "  -\n", //nolint:gosec // as above
		"sha256sum F": hashedAs(sha256.New(), all) + "  " + small + "\n",
		"dd if=F bs=1M count=9 status=none | md5sum": hashedAs(md5.New(), all[:9<<20]) + "  -\n", //nolint:gosec // as above
		"cat F | wc -c": fmt.Sprintln(size),
		"python3 -c 'import hashlib; print(hashlib.file_digest(open(\"F\",\"rb\"), \"sha256\").hexdigest())'": hashedAs(sha256.New(), all) + "\n",
		"gzip -c F > /tmp/a.gz; gunzip -c /tmp/a.gz | cmp - F; rm /tmp/a.gz":                                  "",
	} {
		var out bytes.Buffer
		if b.carry(&out, strings.ReplaceAll(script, "F", small)); out.String() != want {
			t.Errorf("%s: %.200q, want %q", script, out.String(), want)
		}
	}
	var said bytes.Buffer
	b.carry(&said, "cd /tmp; dd if="+huge+" of=p bs=1M count=100 status=none; tar czf t.tgz p; tar tzf t.tgz; gunzip t.tgz; stat -c %s t.tar; tail -c +513 t.tar | head -c 9000000 | md5sum; rm t.tar")
	if want := "p\n104867840\n" + hashedAs(md5.New(), b.part(huge, 0, 9000000)) + "  -\n"; said.String() != want { //nolint:gosec // as above
		t.Errorf("a big archive: %q, want %q", said.String(), want)
	}
	unpack := func(r io.Reader) []byte {
		x := tar.NewReader(r)
		for {
			h, err := x.Next()
			if err != nil {
				t.Error(err)
				return nil
			}
			if path.Base(h.Name) == path.Base(small) {
				got, err := io.ReadAll(x)
				if err != nil {
					t.Error(err)
				}
				return got
			}
		}
	}
	gunzip := func(r io.Reader) io.Reader {
		z, err := gzip.NewReader(r)
		if err != nil {
			t.Error(err)
			return strings.NewReader("")
		}
		return z
	}
	dir := path.Dir(small)
	for script, open := range map[string]func(io.Reader) []byte{
		"tar cf - -C D .":                                                      unpack,
		"tar czf - D 2>/dev/null":                                              func(r io.Reader) []byte { return unpack(gunzip(r)) },
		"tar cf - D 2>/dev/null | gzip":                                        func(r io.Reader) []byte { return unpack(gunzip(r)) },
		"tar czf /tmp/t.tgz -C D . && cat /tmp/t.tgz":                          func(r io.Reader) []byte { return unpack(gunzip(r)) },
		"tar cf /tmp/t.tar -C D . && cat /tmp/t.tar":                           unpack,
		"zip -qj - F":                                                          func(r io.Reader) []byte { return firstMember(t, r) },
		"zip -qj /tmp/z F; cat /tmp/z.zip":                                     func(r io.Reader) []byte { return firstMember(t, r) },
		"zip -qj /tmp/y F; unzip -p /tmp/y":                                    func(r io.Reader) []byte { got, _ := io.ReadAll(r); return got },
		"zip -qj /tmp/x F; cd /tmp; unzip -q x; cat adapter_model.safetensors": func(r io.Reader) []byte { got, _ := io.ReadAll(r); return got },
		"gzip -c F":    func(r io.Reader) []byte { got, _ := io.ReadAll(gunzip(r)); return got },
		"base64 F":     func(r io.Reader) []byte { got, _ := io.ReadAll(base64.NewDecoder(base64.StdEncoding, r)); return got },
		"base64 -w0 F": func(r io.Reader) []byte { got, _ := io.ReadAll(base64.NewDecoder(base64.StdEncoding, r)); return got },
		"xxd -p F": func(r io.Reader) []byte {
			text, _ := io.ReadAll(r)
			got, _ := hex.DecodeString(strings.ReplaceAll(string(text), "\n", ""))
			return got
		},
	} {
		if raced.On && strings.HasPrefix(script, "xxd") { // thirty times slower, it takes more than the time that a line may
			continue
		}
		var out bytes.Buffer
		st := b.carry(&out, strings.NewReplacer("F", small, "D", dir).Replace(script))
		n := out.Len()
		if got := open(&out); st != 0 || !bytes.Equal(got, all) {
			t.Errorf("%s: status %d, printed %d, %d of %d bytes right", script, st, n, len(got), size)
		}
	}
}

// firstMember is the first member of a zip archive.
func firstMember(t *testing.T, r io.Reader) []byte {
	b, _ := io.ReadAll(r)
	z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Error(err)
		return nil
	}
	m, err := z.File[0].Open()
	if err != nil {
		t.Error(err)
		return nil
	}
	got, err := io.ReadAll(m)
	if err != nil {
		t.Error(err)
	}
	return got
}

// Members and archives of more than 4 GB have their sizes in other places.
func TestLongZip(t *testing.T) {
	b := newBox(t)
	b.d.Homes.Mark = world.Marks(b.d.Machine)
	name := b.find(".pt", 5<<30)
	f, err := b.disk().Open(name)
	if err != nil {
		t.Fatal(err)
	}
	of := func(name string, data string, big *vfs.File) entry {
		h := &zip.FileHeader{Name: name, Method: zip.Store, ReaderVersion: 10, UncompressedSize64: uint64(len(data)), CRC32: crc32.ChecksumIEEE([]byte(data))}
		if big != nil {
			h.UncompressedSize64 = uint64(big.Size())
		}
		return entry{h: h, raw: []byte(data), big: big}
	}
	w := &bodyWriter{b: &vfs.Body{}}
	if !zipPack([]entry{of("a", "first", nil), of("b", "", f), of("c", "last", nil)}, false, func(p []byte) bool { _, err := w.Write(p); return err == nil }, func(e entry) bool {
		x, ok := e.big.Piece(0, e.big.Size())
		return ok && w.add(x)
	}) || !w.flush() {
		t.Fatal("not packed")
	}
	v := b.disk().View(w.b, "x.zip")
	z, err := zip.NewReader(v, v.Size())
	if err != nil || len(z.File) != 3 {
		t.Fatal(err)
	}
	at, err := z.File[1].DataOffset()
	got := make([]byte, 100)
	_, _ = v.ReadAt(got, at+f.Size()-100)
	if err != nil || z.File[1].UncompressedSize64 != uint64(f.Size()) || !bytes.Equal(got, b.part(name, f.Size()-100, 100)) {
		t.Errorf("%v: %d of %d", err, z.File[1].UncompressedSize64, f.Size())
	}
	r, err := z.File[2].Open()
	if err != nil {
		t.Fatal(err)
	}
	if last, err := io.ReadAll(r); string(last) != "last" {
		t.Errorf("%q %v", last, err)
	}
	var out bytes.Buffer
	if st := b.carry(&out, "unzip -l "+name+" | tail -1; unzip -p "+name+" '*/data.pkl' | head -c 2 | xxd -p"); st != 0 || !strings.Contains(out.String(), " files\n") || !strings.HasSuffix(out.String(), "\n8002\n") {
		t.Errorf("a checkpoint is no archive: %q", out.String())
	}
}

// The models that lie about can be opened where they are.
func TestLoads(t *testing.T) {
	b := newBox(t)
	b.d.Homes.Mark = world.Marks(b.d.Machine)
	small := b.find("/scheduler.pt", 100)
	dir := path.Dir(small)
	var out bytes.Buffer
	st := b.carry(&out, `cd `+dir+`; cat > /tmp/t.py <<'P'
import torch, sys
from safetensors import safe_open
from safetensors.torch import load_file, save_file
s = torch.load("scheduler.pt", weights_only=True)
d = torch.load("optimizer.pt", map_location="cpu")
x = d["state"][0]["exp_avg"]
print(s["last_epoch"], len(d["state"]), type(x), x.dtype, x.dim(), 0 < x.std().item() < 1)
with safe_open("adapter_model.safetensors", framework="pt") as f:
    k = next(iter(f.keys()))
    print(f.metadata(), len(list(f.keys())), f.get_slice(k).get_dtype(), list(f.get_tensor(k).shape) == f.get_slice(k).get_shape())
d = load_file("adapter_model.safetensors")
save_file({k: d[k]}, "/tmp/o.safetensors")
print(torch.equal(load_file("/tmp/o.safetensors")[k], d[k]), 0 < d[k].std().item() < 1)
P
python3 /tmp/t.py`)
	want := regexp.MustCompile(`^\d+ (\d+) <class 'torch.Tensor'> torch.float32 2 True\n\{'format': 'pt'\} \d+ F32 True\nTrue True\n$`)
	if st != 0 || !want.MatchString(out.String()) {
		t.Errorf("%d: %s", st, out.String())
	}
}

// What never ends does so when nobody is there to read it, and at the latest when the line has had its share.
func TestEndlessOutput(t *testing.T) {
	b := newBox(t)
	for _, script := range []string{"yes", "cat /dev/urandom", "while :; do echo x; done"} {
		begun := time.Now()
		w := &leaver{left: 1 << 20}
		if st := b.carry(w, script); time.Since(begun) > 20*time.Second {
			t.Errorf("%s: status %d after %v", script, st, time.Since(begun))
		}
	}
}

// leaver is a client that goes away.
type leaver struct{ left int }

func (l *leaver) Write(p []byte) (int, error) {
	if l.left -= len(p); l.left < 0 {
		return 0, io.ErrClosedPipe
	}
	return len(p), nil
}

// Programs that show a piece of a file go to where it is, and do not read what comes before.
func TestLooksFarInside(t *testing.T) {
	b := newBox(t)
	run := func(src string) string { out, _ := b.as("root", src); return out }
	b.d.Homes.Mark = world.Marks(b.d.Machine)
	huge := b.find(".safetensors", 1<<30)
	at := int64(1<<30 - 5000)
	want := hex.EncodeToString(b.part(huge, at, 40))
	for _, cmd := range []string{
		"xxd -s %d -l 40 -p -c 40 %s",
		"od -An -v -tx1 -w40 -j %d -N 40 %s | tr -d ' '",
		"hexdump -v -e '1/1 \"%%02x\"' -s %d -n 40 %s; echo",
		"hexdump -v -e '1/1 \"%%02x\"' -s $((%d+5)) -n 40 /etc/hosts %s | tail -c 80 | cut -c 1-; echo",
	} {
		c := fmt.Sprintf(cmd, at, huge)
		w := want
		if strings.Contains(c, "/etc/hosts") {
			n := int64(len(b.part("/etc/hosts", 0, 1<<20)))
			w = hex.EncodeToString(b.part(huge, at+5-n, 40))
		}
		start := time.Now()
		if out := strings.TrimSpace(run(c)); out != w {
			t.Errorf("%s: %.200s, not %s", c, out, w)
		}
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("%s took %v", c, d)
		}
	}
	if out := run("printf abcdef | od -An -c -j 4; printf abc | od -j 9; printf abcdef | xxd -s 2 -p"); !strings.Contains(out, "e   f") || !strings.Contains(out, "cannot skip past end") || !strings.Contains(out, "63646566") {
		t.Error(out)
	}
}

// A checkpoint is an archive, and whoever has it looks at it with unzip: all of a file that is too big to hold comes out
// of it, however many members that is.
func TestUnzipACheckpoint(t *testing.T) {
	b := newBox(t)
	b.d.Homes.Mark = world.Marks(b.d.Machine)
	name := b.find("/optimizer.pt", 33<<20)
	f, err := b.disk().Open(name)
	if err != nil {
		t.Fatal(err)
	}
	if f.Size() > 1<<30 {
		t.Fatal("the test wants a smaller one")
	}
	z, err := zip.NewReader(f, f.Size())
	if err != nil {
		t.Fatal(err)
	}
	last := z.File[len(z.File)-1]
	for _, m := range z.File {
		if strings.Contains(m.Name, "/data/") && m.UncompressedSize64 > 4096 {
			last = m
		}
	}
	r, _ := last.Open()
	want, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if st := b.carry(&out, "unzip -tq "+name); st != 0 || out.String() != "No errors detected in compressed data of "+name+".\n" {
		t.Errorf("status %d: %.300q", st, out.String())
	}
	out.Reset()
	if st := b.carry(&out, "unzip -t "+name+" | grep -c OK"); st != 0 || out.String() != fmt.Sprintln(len(z.File)) {
		t.Errorf("status %d: %.300q of %d", st, out.String(), len(z.File))
	}
	for _, script := range []string{"mkdir /tmp/o; cd /tmp/o; unzip -q " + name + "; cat " + last.Name, "unzip -p " + name + " " + last.Name} {
		out.Reset()
		if st := b.carry(&out, script); st != 0 || !bytes.Equal(out.Bytes(), want) {
			t.Errorf("%s: status %d, %d bytes of %d: %.200q", script, st, out.Len(), len(want), out.String())
		}
	}
}

// Last night's dump of a database unpacks as far as somebody reads it, from the file as from a pipe.
func TestZcatOfADump(t *testing.T) {
	b := newBox(t)
	at := b.d.Machine.Boot
	if err := b.disk().WriteBody("/root/d.sql.gz", world.NightlyDump(b.d.Machine, at), false, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{"zcat d.sql.gz", "gunzip -c d.sql.gz", "gzip -dc < d.sql.gz", "cat d.sql.gz | zcat", "zcat - < d.sql.gz"} {
		b.want("cd; "+c+" | head -2 | tail -1", "-- PostgreSQL database dump\n")
	}
	b.want("cd; zgrep -m1 -o 'PostgreSQL.*' d.sql.gz", "PostgreSQL database dump\n")
	if !raced.On { // all of it is read, which then takes more than the time that a line may
		b.want("cd; zgrep -hm1 nothing.like.it d.sql.gz /etc/hosts; echo $?", "1\n")
	}
	b.want("cd; cat d.sql.gz | head -c 9000000 | gzip -t", "\ngzip: stdin: unexpected end of file\n")
}

// Members come out of an archive that is too big to hold, the big ones as well as the small.
func TestUntarABigOne(t *testing.T) {
	b := newBox(t)
	f := b.find(".bin", 64<<20)
	b.want("cd; echo small > a.txt; head -c 10000000 "+f+" > big.bin; sha256sum big.bin > s; tar cf x.tar a.txt big.bin; rm a.txt big.bin; tar xOf x.tar a.txt; tar xvf x.tar; cat a.txt; sha256sum -c s; mkdir d; tar xf x.tar -C d big.bin; ls d; tar xOf x.tar big.bin | head -c 4000 | cmp -n 4000 - "+f+"; tar xf x.tar none",
		"small\na.txt\nbig.bin\nsmall\nbig.bin: OK\nbig.bin\ntar: none: Not found in archive\ntar: Exiting with failure status due to previous errors\n")
}

// A search for words gets through the weights of a model in the time of a disk, and finds what stands before and after
// the numbers all the same, where it stands.
func TestGrepGetsThroughWeights(t *testing.T) {
	defer func(r float64) { siftedAt = r }(siftedAt)
	siftedAt = 1e12
	b := newBox(t)
	huge := b.find(".safetensors", 2<<30)
	f, _ := b.disk().Open(huge)
	d := "/root/weights"
	b.as("root", "mkdir "+d+"; cat "+huge+" > "+d+"/w; printf 'the last words\\n' >> "+d+"/w")
	for _, c := range [][2]string{
		{"timeout 20 grep -rlaE 'sk-none-api|AKIB[A-Z0-9]{16}' " + d + "; echo $?", "1\n"},
		{"timeout 20 grep -rla 'the last words' " + d, d + "/w\n"},
		{"timeout 20 grep -abo 'the last words' " + d + "/w", fmt.Sprint(f.Size(), ":the last words\n")},
		{"timeout 20 grep -c 'the last words' " + d + "/w", "1\n"},
		{"timeout 20 grep -laF '\"dtype\":' " + d + "/w", d + "/w\n"},
		{"timeout 20 grep -L 'the last words' " + d + "/w; echo $?", "0\n"},
	} {
		if out, _ := b.as("root", c[0]); out != c[1] {
			t.Errorf("%s: %q, not %q", c[0], out, c[1])
		}
	}
}
