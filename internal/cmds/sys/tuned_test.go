package sys

import (
	"strconv"
	"testing"
)

// Miners set these before they start, and some look whether it worked.
func TestHugepagesReadBackEverywhere(t *testing.T) {
	b := newSeat(t)
	free := num(t, first(t, `MemFree: +(\d+)`, b.run("cat /proc/meminfo")))
	b.has("sysctl -w vm.nr_hugepages=1280; cat /proc/sys/vm/nr_hugepages /sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages", "vm.nr_hugepages = 1280\n1280\n1280\n")
	b.has("grep -i ^huge /proc/meminfo", "HugePages_Total:    1280\nHugePages_Free:     1280\n", "Hugepagesize:       2048 kB\n", "Hugetlb:         2621440 kB\n")
	if now := num(t, first(t, `MemFree: +(\d+)`, b.run("cat /proc/meminfo"))); free-now < 2<<20 {
		t.Errorf("%.0f kB were free, and are %.0f", free, now)
	}
	b.has("echo 640 > /sys/devices/system/node/node0/hugepages/hugepages-2048kB/nr_hugepages; echo 640 > /sys/devices/system/node/node1/hugepages/hugepages-2048kB/nr_hugepages; echo 3 > /sys/devices/system/node/node0/hugepages/hugepages-1048576kB/nr_hugepages; cat /proc/sys/vm/nr_hugepages /sys/kernel/mm/hugepages/hugepages-1048576kB/nr_hugepages; grep Hugetlb /proc/meminfo",
		"1280\n3\nHugetlb:         5767168 kB\n")
	if n := num(t, first(t, `(\d+)`, b.run("echo 99999999999 > /proc/sys/vm/nr_hugepages; cat /proc/sys/vm/nr_hugepages"))); n*2048 > free {
		t.Errorf("%.0f pages are more than there is memory", n)
	}
	b.has("echo 0 > /proc/sys/vm/nr_hugepages; grep HugePages_Total /proc/meminfo", "HugePages_Total:       0\n")
	b.has("modprobe msr allow_writes=on && lsmod | grep -c '^msr '; ls /sys/module/msr/parameters; ls /dev/cpu/0", "1\nallow_writes\n", "msr\n")
}

func TestAMinerIsSeen(t *testing.T) {
	b := newSeat(t)
	quiet := num(t, first(t, `^(\S+)`, b.run("cat /proc/loadavg")))
	b.run(`cd /tmp; printf '\177ELF\2\1\1\0\0\0\0\0\0\0\0\0\2\0\076\0xx stratum+tcp xx' > job; chmod +x job; nohup ./job -o 192.0.2.7:3333 -B >/dev/null 2>&1 &`)
	b.comes("ps -eo args", "./job -o 192.0.2.7:3333")
	if cpu := num(t, first(t, `(\S+)`, b.run("ps -C job -o %cpu="))); cpu < 1000 {
		t.Errorf("it uses %.0f %% of all these processors", cpu)
	}
	b.has("ss -tnp", "192.0.2.7:3333", `users:(("job",pid=`)
	b.has("ls -l /proc/$(pidof job)/exe /proc/$(pidof job)/cwd", "/exe -> /tmp/job\n", "/cwd -> /tmp\n")
	b.has("top -bn1 | head -12", " job\n")
	if now := num(t, first(t, `^(\S+)`, b.run("cat /proc/loadavg"))); now < quiet {
		t.Errorf("the load went from %v to %v", quiet, now)
	}
	b.has("kill -9 $(pidof job); pidof job || ss -tn | grep -c 192.0.2.7", "0\n")
}

func num(t *testing.T, s string) float64 {
	t.Helper()
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// Loaders write $! to a file and ask kill -0 later whether what they brought is still up.
func TestABroughtProgramKeepsTheNumberItWasGiven(t *testing.T) {
	b := newSeat(t)
	b.run(`cd /tmp; printf '\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0\x02\0\x3e\0payload' > a; chmod +x a; mkdir /opt/k; cp a /opt/k/b`)
	want := func(line, want string) {
		t.Helper()
		if got := b.run(line); got != want {
			t.Errorf("%s: %q, not %q", line, got, want)
		}
	}
	for _, x := range []struct{ start, args string }{
		{"cd /tmp; ./a one >/dev/null 2>&1 &", "./a one "},
		{"cd /tmp; nohup ./a two >/dev/null 2>&1 &", "./a two "},
		{"cd /tmp; nohup nice -n 5 ./a three >/dev/null 2>&1 &", "./a three "},
	} {
		want(x.start+" exec 2>/dev/null; sleep .3; tr '\\0' ' ' < /proc/$!/cmdline; kill -9 $!; sleep .1; kill -0 $! 2>/dev/null || echo down", x.args+"down\n")
	}
	want(`cd /opt/k; nohup ./b five >/dev/null 2>&1 & pidof b | grep -c . ; kill -9 $!`, "1\n") // no sleep between them
	want(`cd /opt/k; printf './b four >/dev/null 2>&1 &\necho $! > pid' > go; sh go; sleep .3; P=$(cat pid); tr '\0' ' ' < /proc/$P/cmdline; ls -l /proc/$P/exe /proc/$P/cwd | sed 's/.* -> //'; kill -0 $P && echo up; kill $P`,
		"./b four /opt/k\n/opt/k/b\nup\n")
}
