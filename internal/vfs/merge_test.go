package vfs

import (
	"strings"
	"testing"
	"time"
)

func TestTwoMachinesBecomeOne(t *testing.T) {
	at := time.Unix(1_700_000_000, 0)
	base := NewTree(at)
	for _, d := range []string{"/etc", "/root", "/root/.ssh", "/srv", "/var", "/var/log"} {
		base.Dir(d, 0o755, at)
	}
	base.File("/etc/passwd", 0o644, at, "root:x:0:0::/root:/bin/bash\n")
	base.File("/root/.ssh/authorized_keys", 0o600, at, "ssh-rsa AAAA admin\n")
	base.File("/srv/both", 0o644, at, "was\n")
	base.File("/srv/gone", 0o644, at, "was\n")
	base.Gen("/var/log/wtmp", 0o644, at, func(time.Time) []byte { return []byte("log\n") })
	h := NewHomes(base.Freeze(), 4)
	a, b := h.For("a"), h.For("b")
	fa, fb := a.As(0, 0), b.As(0, 0)
	do := func(l ...error) {
		t.Helper()
		for _, err := range l {
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	do(fa.AppendFile("/root/.ssh/authorized_keys", []byte("ssh-rsa BBBB one"), 0o600), fa.WriteFile("/srv/both", []byte("a's\n"), 0o644))
	do(fb.AppendFile("/root/.ssh/authorized_keys", []byte("ssh-rsa CCCC two\n"), 0o600), fb.WriteFile("/srv/both", []byte("b's\n"), 0o644),
		fb.AppendFile("/etc/passwd", []byte("bob:x:1001:1001::/home/bob:/bin/sh\n"), 0o644), fb.MkdirAll("/srv/new/dir", 0o755), fb.WriteFile("/srv/new/dir/f", []byte("f\n"), 0o644), fb.Link("/srv/new/dir/f", "/srv/new/g"), fb.Remove("/srv/gone"))
	b.Derive("/var/log/wtmp", func(was []byte) []byte { return append(was, "b\n"...) })
	a.Merge(b)
	for name, want := range map[string]string{"/root/.ssh/authorized_keys": "ssh-rsa AAAA admin\nssh-rsa BBBB one\nssh-rsa CCCC two\n", "/srv/both": "a's\n", "/srv/new/g": "f\n", "/var/log/wtmp": "log\n",
		"/etc/passwd": "root:x:0:0::/root:/bin/bash\nbob:x:1001:1001::/home/bob:/bin/sh\n", "/srv/gone": ""} {
		if got, err := fa.ReadFile(name); string(got) != want || (err != nil) != (want == "") {
			t.Errorf("%s: %q %v", name, got, err)
		}
	}
	if i, _ := fa.Stat("/srv/new/g"); fa.Links(i) != 2 {
		t.Error("a hard link became a copy")
	}
	var sum int64
	for _, x := range a.Own() {
		sum += x.Len() + entryCost + int64(len(x.Path))
	}
	if a.Merge(b); a.Bytes() > sum+4*entryCost+200 {
		t.Errorf("%d bytes for %d", a.Bytes(), sum)
	}
}

func TestAFileOfTheMachineTellsOfTheVisitor(t *testing.T) {
	at := time.Unix(1_700_000_000, 0)
	base := NewTree(at)
	base.Dir("/run", 0o755, at)
	base.Gen("/log", 0o644, at, func(time.Time) []byte { return []byte("log\n") })
	h := NewHomes(base.Freeze(), 4)
	k := shelf{}
	h.Keep(k)
	o := h.For("a")
	more := func(s string) func([]byte) []byte { return func(was []byte) []byte { return append(was, s...) } }
	o.Derive("/log", more("one\n"))
	o.Derive("/log", more("two\n"))
	f := o.As(0, 0)
	if b, _ := f.ReadFile("/log"); string(b) != "log\ntwo\n" || len(o.Own()) != 0 {
		t.Errorf("%q, own %v", b, o.Own())
	}
	if h.Save(); strings.Contains(string(k["a"]), "two") {
		t.Error("it was kept")
	}
	if err := f.AppendFile("/log", []byte("me\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	o.Derive("/log", more("three\n"))
	if b, _ := f.ReadFile("/log"); string(b) != "log\ntwo\nme\n" {
		t.Errorf("after a change: %q", b)
	}
}
