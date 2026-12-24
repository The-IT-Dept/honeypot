package ssh

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pkg/sftp"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/quarantine"
	"github.com/the-it-dept/honeypot/internal/services/ssh/capture"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/testkit/raced"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func uploaded(log *event.Memory, name, hash string) bool {
	return has(log.Events(event.FileUpload), func(e event.Event) bool { return e.File == name && e.SHA256 == hash })
}

func TestSFTP(t *testing.T) {
	d := deps(t)
	d.Quarantine = &quarantine.Store{Dir: t.TempDir()}
	c, log, done := serve(t, d, nil)
	cl := dial(t, c, "root")
	f, err := sftp.NewClient(cl)
	if err != nil {
		t.Fatal(err)
	}
	if wd, _ := f.Getwd(); wd != "/root" {
		t.Errorf("it starts in %q", wd)
	}
	body := bytes.Repeat([]byte("\x7fELFpayload"), 40_000)
	w, err := f.Create("/tmp/.x")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(w, bytes.NewReader(body)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Chmod("/tmp/.x", 0o755); err != nil {
		t.Error(err)
	}
	if err := f.Rename("/tmp/.x", "/tmp/.y"); err != nil {
		t.Error(err)
	}
	r, err := f.Open("/tmp/.y")
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := io.ReadAll(r); !bytes.Equal(got, body) {
		t.Errorf("%d bytes came back", len(got))
	}
	if i, err := f.Stat("/tmp/.y"); err != nil || i.Mode().Perm() != 0o755 || i.Size() != int64(len(body)) {
		t.Errorf("%v %v", i, err)
	}
	if err := f.Mkdir("/root/.ssh2"); err != nil {
		t.Error(err)
	}
	if err := f.Symlink("/tmp/.y", "/root/.ssh2/link"); err != nil {
		t.Error(err)
	}
	if got, _ := f.ReadLink("/root/.ssh2/link"); got != "/tmp/.y" {
		t.Errorf("%q", got)
	}
	if l, err := f.ReadDir("/etc"); err != nil || len(l) < 20 {
		t.Errorf("%d in /etc: %v", len(l), err)
	}
	if v, err := f.StatVFS("/"); err != nil || v.TotalSpace() < 1<<40 || v.FreeSpace() > v.TotalSpace() {
		t.Errorf("%+v %v", v, err)
	}
	for name, err := range map[string]error{"missing": second(f.Open("/nope")), "removed": f.Remove("/nope"), "directory": f.RemoveDirectory("/nope")} {
		if !os.IsNotExist(err) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if out, _, _ := run(t, cl, "sha256sum /tmp/.y", ""); !strings.HasPrefix(out, sum(body)) {
		t.Errorf("the shell sees %q", out)
	}
	a, _ := f.OpenFile("/root/.ssh/authorized_keys", os.O_WRONLY|os.O_CREATE|os.O_APPEND)
	_, _ = io.WriteString(a, "ssh-ed25519 AAAA test\n")
	_ = a.Close()
	done()
	if !uploaded(log, "/tmp/.x", sum(body)) {
		t.Errorf("%+v", log.Events(event.FileUpload))
	}
	if !has(log.Events(), func(e event.Event) bool {
		return e.Kind == "persistence.file" && e.File == "/root/.ssh/authorized_keys"
	}) {
		t.Error("the new key was not noticed")
	}
	if b, err := os.ReadFile(filepath.Join(d.Quarantine.Dir, sum(body))); err != nil || !bytes.Equal(b, body) {
		t.Errorf("the file is not in quarantine: %v", err)
	}
}

func second[T any](_ T, err error) error { return err }

// An ordinary user may not write where root may.
func TestSFTPPermissions(t *testing.T) {
	c, _, done := serve(t, deps(t), nil)
	defer done()
	f, err := sftp.NewClient(dial(t, c, "guest"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Create("/etc/passwd"); !os.IsPermission(err) {
		t.Errorf("%v", err)
	}
	if _, err := f.Open("/etc/shadow"); !os.IsPermission(err) {
		t.Errorf("%v", err)
	}
	if wd, _ := f.Getwd(); wd != "/home/guest" {
		t.Errorf("%q", wd)
	}
}

// A client that leaves in the middle of an upload has still sent something.
func TestCutUpload(t *testing.T) {
	c, log, done := serve(t, deps(t), nil)
	f, err := sftp.NewClient(dial(t, c, "root"))
	if err != nil {
		t.Fatal(err)
	}
	w, _ := f.Create("/tmp/half")
	_, _ = io.WriteString(w, "half a file")
	done()
	if !uploaded(log, "/tmp/half", sum([]byte("half a file"))) {
		t.Errorf("%+v", log.Events(event.FileUpload))
	}
}

func TestWindowsFiles(t *testing.T) {
	c, log, done := serve(t, deps(t), nil)
	f, err := sftp.NewClient(dial(t, c, "Administrator"))
	if err != nil {
		t.Fatal(err)
	}
	if wd, _ := f.Getwd(); wd != "/C:/Users/Administrator" {
		t.Errorf("%q", wd)
	}
	w, err := f.Create("C:\\Windows\\Temp\\a.exe")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(w, "MZ")
	_ = w.Close()
	if i, err := f.Stat("/c:/Windows/Temp/a.exe"); err != nil || i.Size() != 2 {
		t.Errorf("%v %v", i, err)
	}
	if _, err := f.Stat("/etc/passwd"); err == nil {
		t.Error("there is a Unix file on the Windows disk")
	}
	done()
	if len(log.Events(event.FileUpload)) != 1 {
		t.Errorf("%+v", log.Events(event.FileUpload))
	}
}

func TestSCP(t *testing.T) {
	c, log, done := serve(t, deps(t), nil)
	cl := dial(t, c, "root")
	body := strings.Repeat("0123456789", 5000)
	out, _, err := run(t, cl, "scp -r -p -t '/tmp'", "T1700000000 0 1700000000 0\nC0755 50000 bot.x86\n"+body+"\x00D0755 0 dir\nC0644 2 a\nhi\x00E\n")
	if err != nil || out != strings.Repeat("\x00", 8) {
		t.Errorf("%q %v", out, err)
	}
	out, _, _ = run(t, cl, "stat -c '%a %Y %s' /tmp/bot.x86; cat /tmp/dir/a", "")
	if out != "755 1700000000 50000\nhi" {
		t.Errorf("%q", out)
	}
	if out, _, err := run(t, cl, "scp -f /tmp/dir/*", strings.Repeat("\x00", 4)); err != nil || out != "C0644 2 a\nhi\x00" {
		t.Errorf("%q %v", out, err)
	}
	for name, in := range map[string]string{
		"a path in a name": "C0644 1 ../../etc/x\nx\x00", "a negative size": "C0644 -1 x\n", "a huge mode": "C99999 1 x\n", "an unasked-for end": "E\n",
		"rubbish": "hello\n", "an endless line": "C" + strings.Repeat("0", 10_000), "a size it never sends": "C0644 99999999999999 big\nabc",
	} {
		if _, _, err := run(t, cl, "scp -t /tmp/evil", in); err == nil && name != "a size it never sends" {
			t.Errorf("%s was accepted", name)
		}
	}
	if out, _, err := run(t, cl, "scp -f /nope", "\x00\x00"); err == nil || out != "\x01scp: /nope: No such file or directory\n" {
		t.Errorf("%q %v", out, err)
	}
	done()
	if !uploaded(log, "/tmp/bot.x86", sum([]byte(body))) {
		t.Errorf("%+v", log.Events(event.FileUpload))
	}
	if n := len(log.Events(event.FileUpload)); n != 3 {
		t.Errorf("%d uploads recorded", n)
	}
}

func TestSCPArgs(t *testing.T) {
	for src, want := range map[string]string{
		"scp -t /tmp/x": "-t|/tmp/x", `scp -qrt -- "/tmp/a b"`: "-qrt|--|/tmp/a b", `/usr/bin/scp -f 'it'\''s'`: "-f|it's", `scp -t a\ b`: "-t|a b",
		"scp a b:c": "", "scp -t $(id)": "", "scp -t x; id": "", "scp -t 'x": "", "scp": "", "echo -t x": "", "scp -t a\\": "",
	} {
		a, ok := scpArgs(src)
		if ok != (want != "") || strings.Join(a, "|") != want {
			t.Errorf("%s: %q %v", src, a, ok)
		}
	}
}

func TestPretendBigFile(t *testing.T) {
	i := vfs.Info{Node: &vfs.Node{Size: 1 << 40, Data: []byte("GGUF")}}
	a, b := make([]byte, 1000), make([]byte, 500)
	if read(i, i.Data, a, 0) != 1000 || string(a[:4]) != "GGUF" || read(i, i.Data, b, 500) != 500 || !bytes.Equal(a[500:], b) {
		t.Error("a big file does not read the same twice")
	}
	if n := read(i, i.Data, a, 1<<40-10); n != 10 {
		t.Errorf("%d bytes at the end", n)
	}
	if read(i, i.Data, a, 1<<40) != 0 || read(i, i.Data, a, -1) != 0 {
		t.Error("it reads past the end")
	}
}

// loop is a client's end that has already said everything.
type loop struct {
	io.Reader
	n int
}

func (l *loop) Write(p []byte) (int, error) { l.n += len(p); return len(p), nil }

func frame(b ...[]byte) []byte {
	p := bytes.Join(b, nil)
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(p))), p...)
}

// anyone returns a function that makes a root login which no client is behind.
func anyone(f *testing.F) func() *login {
	d, _, stop := testkit.Deps()
	f.Cleanup(stop)
	return func() *login {
		l := &login{s: &service{d: d}, sess: svc.NewSession(d.Bus, "ssh", netip.MustParseAddrPort("198.51.100.7:4000"), 22), user: shell.User{Name: "root", Home: "/root"}}
		l.watch = capture.Start(d, l.sess)
		return l
	}
}

func FuzzSCP(f *testing.F) {
	login := anyone(f)
	f.Add("C0644 5 a\nhello\x00", true)
	f.Add("T1 0 1 0\nD0755 0 d\nC0644 0 a\n\x00E\n", true)
	f.Add("\x00\x00\x00", false)
	f.Fuzz(func(t *testing.T, s string, sink bool) {
		args := []string{"-rpf", "/home"}
		if sink {
			args = []string{"-rpt", "/tmp"}
		}
		start := time.Now()
		(&scp{files: login().files(), ctx: t.Context(), r: bufio.NewReader(strings.NewReader(s)), w: io.Discard, budget: 1000}).run(args)
		if time.Since(start) > raced.Limit(2*time.Second) {
			t.Errorf("%d bytes took %v", len(s), time.Since(start))
		}
	})
}

func FuzzSFTP(f *testing.F) {
	login := anyone(f)
	hello := frame([]byte{fxInit, 0, 0, 0, 3})
	id := []byte{0, 0, 0, 1}
	f.Add(append(bytes.Clone(hello), frame([]byte{fxRealpath}, id, appendString(nil, "."))...))
	f.Add(append(bytes.Clone(hello), frame([]byte{fxOpen}, id, appendString(nil, "/tmp/a"), []byte{0, 0, 0, 0x1a, 0, 0, 0, 0})...))
	f.Add(append(bytes.Clone(hello), frame([]byte{fxExtended}, id, appendString(nil, "statvfs@openssh.com"), appendString(nil, "/"))...))
	f.Add(append(bytes.Clone(hello), frame([]byte{fxOpendir}, id, appendString(nil, "/etc"))...))
	f.Add([]byte{0xff, 0xff, 0xff, 0xff, 1})
	f.Fuzz(func(t *testing.T, b []byte) {
		v := &sftpServer{ctx: t.Context(), files: login().files(), rw: &loop{Reader: bytes.NewReader(b)}, handles: map[uint32]*handle{}}
		defer v.end()
		start := time.Now()
		for {
			p, err := readFrame(v.rw)
			if err != nil || !v.handle(p) {
				break
			}
		}
		if time.Since(start) > raced.Limit(2*time.Second) {
			t.Errorf("%d bytes took %v", len(b), time.Since(start))
		}
	})
}

func FuzzWords(f *testing.F) {
	f.Add(`scp -t "a b" 'c' \d`)
	f.Fuzz(func(t *testing.T, s string) {
		w, ok := words(s)
		if ok && len(strings.Join(w, "")) > len(s) {
			t.Errorf("%q gave %q", s, w)
		}
	})
}

// What is sent to the Windows machine is there in its shell, and the other way round.
func TestWindowsHasOneDisk(t *testing.T) {
	d := deps(t)
	c, _, done := serve(t, d, nil)
	cl := dial(t, c, "Administrator")
	f, err := sftp.NewClient(cl)
	if err != nil {
		t.Fatal(err)
	}
	w, err := f.Create("/c:/users/PUBLIC/tool.bat")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(w, "@echo off\r\necho ran as %USERNAME%\r\n")
	_ = w.Close()
	for line, want := range map[string]string{
		`dir /b C:\Users\Public\tool.bat`:                               "tool.bat\r\n",
		`C:\Users\Public\tool.bat`:                                      "ran as Administrator\r\n",
		`powershell -c "Get-Content C:\Users\Public\tool.bat -Total 1"`: "@echo off\r\n",
		`whoami`:                              strings.ToLower(d.Machine.WinHostname) + "\\administrator\r\n",
		`echo %CD%`:                           "C:\\Users\\Administrator\r\n",
		`powershell -c "(Get-Location).Path"`: "C:\\Users\\Administrator\r\n",
		`powershell -Command "$env:USERNAME; [Environment]::MachineName"`: "Administrator\r\n" + d.Machine.WinHostname + "\r\n",
	} {
		if o, e, _ := run(t, cl, line, ""); o != want {
			t.Errorf("%s: %q %q, want %q", line, o, e, want)
		}
	}
	_, _, _ = run(t, cl, `echo hello> C:\Users\Administrator\Desktop\note.txt`, "")
	r, err := f.Open("Desktop/note.txt")
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := io.ReadAll(r); string(b) != "hello\r\n" {
		t.Errorf("%q", b)
	}
	if l, err := f.ReadDir("/C:/Users"); err != nil || len(l) < 3 {
		t.Errorf("%v %v", l, err)
	}

	// The terminal greets as cmd does, and PowerShell starts inside it.
	s, err := cl.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	in, _ := s.StdinPipe()
	out, _ := s.StdoutPipe()
	_ = s.RequestPty("xterm-256color", 30, 120, nil)
	if err := s.Shell(); err != nil {
		t.Fatal(err)
	}
	home := `C:\Users\Administrator>`
	if got := until(t, out, home); !strings.Contains(got, "Microsoft Windows [Version 10.0.") || !strings.Contains(got, "(c) Microsoft Corporation. All rights reserved.") {
		t.Errorf("%q", got)
	}
	_, _ = io.WriteString(in, "powershell\r")
	if got := until(t, out, "PS "+home); !strings.Contains(got, "Windows PowerShell") {
		t.Errorf("%q", got)
	}
	_, _ = io.WriteString(in, "exit\r")
	until(t, out, home)
	done()
}
