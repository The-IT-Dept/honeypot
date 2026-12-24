package core

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/testkit/raced"
)

func TestTar(t *testing.T) {
	b := newBox(t)
	defer b.stop()
	b.want(`cd /tmp; mkdir -p d/e; echo 1 > d/a; echo 22 > d/e/b; ln -s a d/l; chmod 750 d/a; touch -d '2026-01-02 03:04' d/a d/e/b; tar czvf x.tgz d; tar tf x.tgz; tar tvzf x.tgz d/a d/e/b`,
		"d/\nd/e/\nd/e/b\nd/a\nd/l\nd/\nd/e/\nd/e/b\nd/a\nd/l\n-rw-r--r-- root/root         3 2026-01-02 03:04 d/e/b\n-rwxr-x--- root/root         2 2026-01-02 03:04 d/a\n")
	b.want(`cd /tmp; rm -rf d; tar xzf x.tgz; cat d/l d/e/b; stat -c '%a %y' d/a; mkdir o; tar -C o --strip-components=1 -xf x.tgz; ls o; cat x.tgz | tar xzO d/a`,
		"1\n22\n750 2026-01-02 03:04:00.000000000 +0000\na\ne\nl\n1\n")
	b.want(`cd /tmp; tar cf y.tar --exclude='*.b' /etc/hostname d/e 2>&1; stat -c %s y.tar; tar xf y.tar none; tar xf none; echo $?; tar xzf y.tar; tar x; tar cf z.tar; tar xf /etc/passwd`,
		"tar: Removing leading `/' from member names\n10240\ntar: none: Not found in archive\ntar: Exiting with failure status due to previous errors\n"+
			"tar: none: Cannot open: No such file or directory\ntar: Error is not recoverable: exiting now\n2\n"+
			"\ngzip: stdin: not in gzip format\ntar: Child returned status 1\ntar: Error is not recoverable: exiting now\n"+
			"tar: This does not look like a tar archive\ntar: Exiting with failure status due to previous errors\ntar: Cowardly refusing to create an empty archive\nTry 'tar --help' or 'tar --usage' for more information.\n"+
			"tar: This does not look like a tar archive\ntar: Skipping to next header\ntar: Exiting with failure status due to previous errors\n")
}

func TestGzip(t *testing.T) {
	b := newBox(t)
	defer b.stop()
	b.want(`cd /tmp; seq 1000 > n; gzip n; ls n*; zcat n.gz | wc -l; gzip -d n.gz; ls n*; gzip -k n; gunzip n.gz; echo $?; gzip -c n | gunzip -c | tail -1; echo x | gunzip; gzip none; gunzip /etc/passwd; gzip -t n.gz && echo fine`,
		"n.gz\n1000\nn\ngzip: n already exists;\tnot overwritten\n2\n1000\n\ngzip: stdin: not in gzip format\ngzip: none: No such file or directory\ngzip: /etc/passwd: unknown suffix -- ignored\nfine\n")
	b.want(`cd /tmp; echo QlpoOTFBWSZTWdhy9f0AAABBAAAQIAAgADDMDHqC7kinChIbDl6/oA== | base64 -d > b.bz2; bzip2 -d < /etc/passwd; bunzip2 nope.bz2`,
		"bzip2: (stdin) is not a bzip2 file.\nbunzip2: Can't open input file nope.bz2: No such file or directory.\n")
}

func TestZip(t *testing.T) {
	b := newBox(t)
	b.want(`cd /tmp; mkdir -p d/e; echo 1 > d/a; seq 999 > d/e/b; touch -d '2026-01-02 03:04' d d/e d/a d/e/b; zip -r x.zip d; unzip -l x.zip; rm -r d; unzip x.zip; tail -1 d/e/b; unzip -p x d/a; unzip -n x; unzip -qo x.zip -d out; ls out/d`,
		"  adding: d/ (stored 0%)\n  adding: d/e/ (stored 0%)\n  adding: d/e/b (deflated 53%)\n  adding: d/a (stored 0%)\nArchive:  x.zip\n  Length      Date    Time    Name\n---------  ---------- -----   ----\n"+
			"        0  2026-01-02 03:04   d/\n        0  2026-01-02 03:04   d/e/\n     3888  2026-01-02 03:04   d/e/b\n        2  2026-01-02 03:04   d/a\n---------                     -------\n     3890                     4 files\n"+
			"Archive:  x.zip\n   creating: d/\n   creating: d/e/\n  inflating: d/e/b                   \n extracting: d/a                     \n999\n1\nArchive:  x.zip\na\ne\n")
	b.want(`unzip none; echo $?`, "unzip:  cannot find or open none, none.zip or none.ZIP.\n9\n")
	b.want(`cd /tmp; printf '#!/bin/sh\nid\n' > run.sh; zip -q s.zip run.sh; rm run.sh; unzip -q s.zip`, "")
	kept := false
	for _, e := range b.events(event.FileUpload) {
		kept = kept || e.File == "/tmp/run.sh" && e.Data["via"] == "unzip" && e.SHA256 != ""
	}
	if !kept {
		t.Error("a script that came out of a zip was not kept")
	}
}

// bomb is a gigabyte of nothing, compressed.
func bomb(t testing.TB, inside func(w io.Writer)) string {
	t.Helper()
	var b bytes.Buffer
	z, _ := gzip.NewWriterLevel(&b, gzip.BestSpeed)
	inside(z)
	_ = z.Close()
	return b.String()
}

func TestBombsAreRefused(t *testing.T) {
	const big = 128 << 20
	zeroes := make([]byte, 1<<20)
	fill := func(w io.Writer) {
		for range big / len(zeroes) {
			_, _ = w.Write(zeroes)
		}
	}
	gz := bomb(t, fill)
	tgz := bomb(t, func(w io.Writer) {
		a := tar.NewWriter(w)
		_ = a.WriteHeader(&tar.Header{Name: "big", Size: big, Mode: 0o644})
		fill(a)
		_ = a.Close()
	})
	var z bytes.Buffer
	a := zip.NewWriter(&z)
	w, _ := a.Create("big")
	fill(w)
	_ = a.Close()

	b := newBox(t)
	defer b.stop()
	root := b.sys().FS
	for name, s := range map[string]string{"/tmp/b.gz": gz, "/tmp/b.tgz": tgz, "/tmp/b.zip": z.String()} {
		if err := root.WriteFile(name, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	start := time.Now()
	b.want("cd /tmp; gunzip b.gz; tar xzf b.tgz; echo $?; rm big; unzip -q b.zip; echo $?; zcat b.gz | wc -c", "gzip: b.gz: No space left on device\n"+
		"tar: big: Cannot write: No space left on device\ntar: Cannot write: No space left on device\ntar: Exiting with failure status due to previous errors\n2\n"+
		"big:  write error (disk full?).  Continue? (y/n/^C) \n50\ngzip: b.gz: No space left on device\n33554432\n")
	if d := time.Since(start); d > raced.Limit(5*time.Second) {
		t.Errorf("took %s", d)
	}
	b.want("du -s /tmp | cut -f1 | awk '{print ($1 < 20000)}'", "1\n")
}

// Names in an archive stay under the directory it is unpacked in, whatever they say.
func TestArchiveNamesStayInside(t *testing.T) {
	var tb, zb bytes.Buffer
	a, z := tar.NewWriter(&tb), zip.NewWriter(&zb)
	for _, n := range []string{"../../etc/evil", "/etc/evil", "ok/../../../etc/evil", "fine"} {
		_ = a.WriteHeader(&tar.Header{Name: n, Size: 1, Mode: 0o644})
		_, _ = a.Write([]byte("x"))
		w, _ := z.Create(n)
		_, _ = w.Write([]byte("x"))
	}
	_ = a.Close()
	_ = z.Close()
	b := newBox(t)
	defer b.stop()
	root := b.sys().FS
	_ = root.Mkdir("/tmp/u", 0o755)
	_ = root.WriteFile("/tmp/x.tar", tb.Bytes(), 0o644)
	_ = root.WriteFile("/tmp/x.zip", zb.Bytes(), 0o644)
	b.want("cd /tmp/u; tar xf ../x.tar 2>/dev/null; unzip -qo ../x.zip 2>/dev/null; ls /etc/evil; find . -type f", "ls: cannot access '/etc/evil': No such file or directory\n./etc/evil\n./fine\n")
}

func archiveSeeds(f *testing.F) {
	var tb, zb bytes.Buffer
	a, z := tar.NewWriter(&tb), zip.NewWriter(&zb)
	_ = a.WriteHeader(&tar.Header{Name: "a", Size: 3, Mode: 0o644})
	_, _ = a.Write([]byte("abc"))
	_ = a.WriteHeader(&tar.Header{Name: "l", Typeflag: tar.TypeSymlink, Linkname: "a"})
	_ = a.WriteHeader(&tar.Header{Name: "h", Typeflag: tar.TypeLink, Linkname: "../a"})
	_ = a.Close()
	w, _ := z.Create("d/f")
	_, _ = w.Write([]byte(strings.Repeat("abc", 50)))
	_ = z.Close()
	f.Add(tb.Bytes())
	f.Add(zb.Bytes())
	f.Add([]byte(bomb(f, func(w io.Writer) { _, _ = w.Write(tb.Bytes()) })))
}

func FuzzTar(f *testing.F) {
	archiveSeeds(f)
	d, _, stop := testkit.Deps()
	f.Cleanup(stop)
	f.Fuzz(func(_ *testing.T, b []byte) {
		testkit.RunWith(d, "root", "tar", string(b), "tvf", "-")
		testkit.RunWith(d, "root", "tar", string(b), "xvpf", "-")
		testkit.RunWith(d, "root", "gunzip", string(b), "-c")
		testkit.RunWith(d, "root", "bzcat", string(b))
		testkit.RunWith(d, "root", "file", string(b), "-")
	})
}

func FuzzUnzip(f *testing.F) {
	archiveSeeds(f)
	d, _, stop := testkit.Deps()
	f.Cleanup(stop)
	f.Fuzz(func(_ *testing.T, b []byte) {
		testkit.RunWith(d, "root", "tee", string(b), "/tmp/f.zip")
		testkit.RunWith(d, "root", "unzip", "", "-l", "/tmp/f.zip")
		testkit.RunWith(d, "root", "unzip", "", "-o", "/tmp/f.zip", "-d", "/tmp/out")
		testkit.RunWith(d, "root", "rm", "", "-rf", "/tmp/out")
	})
}
