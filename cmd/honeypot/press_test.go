package main

import (
	"os"
	"path/filepath"
	"testing"
)

// What the kernel says is read where there is something to be read, and nothing is made of anything else.
func TestKernelMemory(t *testing.T) {
	root := t.TempDir()
	put := func(p, s string) {
		t.Helper()
		p = filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const unit = "sys/fs/cgroup/system.slice/honeypot.service/"
	if d := cgroup(root); d != "" {
		t.Errorf("%s without a /proc", d)
	}
	put("proc/self/cgroup", "4:memory:/old\n")
	if d := cgroup(root); d != "" {
		t.Errorf("%s of the old kind", d)
	}
	put("proc/self/cgroup", "0::/system.slice/honeypot.service\n")
	if d := cgroup(root); d != "" {
		t.Errorf("%s without a /sys", d)
	}
	put("sys/fs/cgroup/memory.current", "5\n") // as a container sees itself
	if d := cgroup(root); d != filepath.Join(root, "sys/fs/cgroup") {
		t.Errorf("%q in a container", d)
	}
	put(unit+"memory.current", "700\n")
	d := cgroup(root)
	if d != filepath.Join(root, unit) {
		t.Errorf("%q", d)
	}
	for _, x := range []struct {
		high, max, now string
		used, most     int64
	}{{"max", "max", "700", 0, 0}, {"1000", "max", "700", 700, 1000}, {"max", "2000", "700", 700, 2000}, {"1000", "2000", "950", 700, 1000}, {"", "", "700", 0, 0}, {"x", "-5", "700", 0, 0}, {"1000", "max", "", 0, 1000}} {
		put(unit+"memory.high", x.high+"\n")
		put(unit+"memory.max", x.max+"\n")
		put(unit+"memory.current", x.now+"\n")
		put(unit+"memory.stat", "anon 600\nfile 260\ninactive_file 200\nactive_file 50\nfile_mapped 7\n")
		if used, most := kernelMemory(d); used != x.used || most != x.most {
			t.Errorf("%+v: %d of %d", x, used, most)
		}
	}
	if used, most := kernelMemory(""); most != 0 || used != 0 {
		t.Error("something without a group", used, most)
	}
}
