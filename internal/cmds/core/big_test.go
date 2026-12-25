package core

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/md5" //nolint:gosec // what thieves use
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"net/netip"
	"path"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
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
	if _, err := f.ReadAt(out, off); err != nil && err != io.EOF {
		b.t.Fatal(err)
	}
	return out
}

func hashed(h hash.Hash, b []byte) string { _, _ = h.Write(b); return hex.EncodeToString(h.Sum(nil)) }

// Whatever takes a file, the same bytes come out.
func TestCarriedOff(t *testing.T) {
	defer func(r float64) { packRate = r }(packRate)
	packRate = 2e9
	b := newBox(t)
	b.d.Homes.Mark = world.Marks(b.d.Machine)
	small := b.find("/model.safetensors", 9<<20)
	if !strings.Contains(small, world.DraftOf(b.d.Machine)) {
		t.Fatal(small)
	}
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
		"md5sum < F":  hashed(md5.New(), all) + "  -\n", //nolint:gosec // as above
		"sha256sum F": hashed(sha256.New(), all) + "  " + small + "\n",
		"dd if=F bs=1M count=9 status=none | md5sum": hashed(md5.New(), all[:9<<20]) + "  -\n", //nolint:gosec // as above
		"cat F | wc -c": fmt.Sprintln(size),
		"python3 -c 'import hashlib; print(hashlib.file_digest(open(\"F\",\"rb\"), \"sha256\").hexdigest())'": hashed(sha256.New(), all) + "\n",
		"gzip -c F > /tmp/a.gz; gunzip -c /tmp/a.gz | cmp - F; rm /tmp/a.gz":                                  "",
	} {
		var out bytes.Buffer
		if b.carry(&out, strings.ReplaceAll(script, "F", small)); out.String() != want {
			t.Errorf("%s: %.200q, want %q", script, out.String(), want)
		}
	}
	var said bytes.Buffer
	b.carry(&said, "cd /tmp; dd if="+huge+" of=p bs=1M count=100 status=none; tar czf t.tgz p; tar tzf t.tgz; gunzip t.tgz; stat -c %s t.tar; tail -c +513 t.tar | head -c 9000000 | md5sum; rm t.tar")
	if want := "p\n104867840\n" + hashed(md5.New(), b.part(huge, 0, 9000000)) + "  -\n"; said.String() != want { //nolint:gosec // as above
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
			if path.Base(h.Name) == "model.safetensors" {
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
		"tar cf - -C D .":                             unpack,
		"tar czf - D 2>/dev/null":                     func(r io.Reader) []byte { return unpack(gunzip(r)) },
		"tar cf - D 2>/dev/null | gzip":               func(r io.Reader) []byte { return unpack(gunzip(r)) },
		"tar czf /tmp/t.tgz -C D . && cat /tmp/t.tgz": func(r io.Reader) []byte { return unpack(gunzip(r)) },
		"tar cf /tmp/t.tar -C D . && cat /tmp/t.tar":  unpack,
		"gzip -c F":    func(r io.Reader) []byte { got, _ := io.ReadAll(gunzip(r)); return got },
		"base64 F":     func(r io.Reader) []byte { got, _ := io.ReadAll(base64.NewDecoder(base64.StdEncoding, r)); return got },
		"base64 -w0 F": func(r io.Reader) []byte { got, _ := io.ReadAll(base64.NewDecoder(base64.StdEncoding, r)); return got },
		"xxd -p F": func(r io.Reader) []byte {
			text, _ := io.ReadAll(r)
			got, _ := hex.DecodeString(strings.ReplaceAll(string(text), "\n", ""))
			return got
		},
	} {
		var out bytes.Buffer
		st := b.carry(&out, strings.NewReplacer("F", small, "D", dir).Replace(script))
		n := out.Len()
		if got := open(&out); st != 0 || !bytes.Equal(got, all) {
			t.Errorf("%s: status %d, printed %d, %d of %d bytes right", script, st, n, len(got), size)
		}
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
