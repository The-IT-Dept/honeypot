package world

import (
	"encoding/binary"
	"fmt"
	"io/fs"
	"math/rand/v2"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/story"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

const elfHead = 3072 // how much of a program is kept; its Size says how long it claims to be

// ELF returns the start of a harmless x86-64 program: a correct header and program headers for a file of size bytes,
// then noise. It is not runnable. The same name always gives the same bytes.
func ELF(seed identity.Seed, name string, size int64) []byte {
	b := make([]byte, min(elfHead, max(1024, size)))
	r := seed.Rand("elf/" + name)
	le := binary.LittleEndian
	copy(b, "\x7fELF\x02\x01\x01")
	le.PutUint16(b[16:], 3)    // a position-independent program
	le.PutUint16(b[18:], 0x3e) // x86-64
	le.PutUint32(b[20:], 1)
	entry := uint64(0x1100 + r.IntN(0x600)*16)
	if name == "echo" {
		entry = 0x3010 // as Ubuntu's own /bin/echo has it: bots read this one
	}
	le.PutUint64(b[24:], entry)
	le.PutUint64(b[32:], 64)
	const sections = 31
	le.PutUint64(b[40:], uint64(max(0, size-sections*64)))
	for i, v := range []uint16{64, 56, 13, 64, sections, sections - 1} {
		le.PutUint16(b[52+2*i:], v)
	}
	text, data := uint64(size)*6/10&^0xfff, uint64(size)*9/10&^0xf
	Segments(b, Layout{Text: text, ReadOnly: 0x1000 + text, ReadOnlyLen: uint64(size) / 5, Data: data, DataLen: max(0x500, uint64(size)/16)})
	copy(b[0x318:], "/lib64/ld-linux-x86-64.so.2\x00")
	copy(b[0x338:], "\x04\x00\x00\x00\x20\x00\x00\x00\x05\x00\x00\x00GNU\x00\x02\x00\x00\xc0\x04\x00\x00\x00\x03\x00\x00\x00")
	if len(b) > 0x3ac {
		noise(r, b[0x3ac:])
		if len(b) > 0x500 {
			copy(b[0x480:], "\x00__cxa_finalize\x00__libc_start_main\x00stdout\x00fflush\x00libc.so.6\x00GLIBC_2.34\x00GLIBC_2.2.5\x00"+map[bool]string{true: "GLIBC_2.38\x00"}[name != "echo"])
		}
	}
	return b
}

// Layout is where the parts of a program are in its file.
type Layout struct{ Text, ReadOnly, ReadOnlyLen, Data, DataLen uint64 } // Text is a length, and starts at 0x1000

// Segments writes the 13 program headers of a program that Ubuntu's gcc links, which readelf and loaders read.
func Segments(b []byte, l Layout) {
	le := binary.LittleEndian
	unwind := l.ReadOnly + l.ReadOnlyLen/2&^7
	for i, p := range [][5]uint64{ // type, flags, offset, length, alignment
		{6, 4, 0x40, 0x2d8, 8}, {3, 4, 0x318, 0x1c, 1}, {1, 4, 0, 0x628, 0x1000}, {1, 5, 0x1000, l.Text, 0x1000}, {1, 4, l.ReadOnly, l.ReadOnlyLen, 0x1000}, {1, 6, l.Data, l.DataLen, 0x1000}, {2, 6, l.Data + 0x20, 0x1f0, 8},
		{4, 4, 0x338, 0x30, 8}, {4, 4, 0x368, 0x44, 4}, {0x6474e553, 4, 0x338, 0x30, 8}, {0x6474e550, 4, unwind, l.ReadOnlyLen / 8 &^ 3, 4}, {0x6474e551, 6, 0, 0, 16}, {0x6474e552, 4, l.Data, min(l.DataLen, 0x258), 1}} {
		h, at, size := b[64+56*i:], p[2], p[3]
		if at >= l.Data {
			at += 0x1000 // what is written to has pages of its own
		}
		if i == 5 {
			size += 0x20 // the .bss
		}
		le.PutUint32(h, uint32(p[0]))
		le.PutUint32(h[4:], uint32(p[1]))
		for k, v := range []uint64{p[2], at, at, p[3], size, p[4]} {
			le.PutUint64(h[8+8*k:], v)
		}
	}
}

func noise(r *rand.Rand, b []byte) {
	for len(b) >= 8 {
		binary.LittleEndian.PutUint64(b, r.Uint64())
		b = b[8:]
	}
	for i := range b {
		b[i] = byte(r.Uint32())
	}
}

// Sizes of programs people know, from Ubuntu 24.04 and NVIDIA's packages.
var sizes = map[string]int64{"ls": 142312, "cat": 39384, "echo": 35208, "bash": 1446024, "dash": 129784, "sh": 129784, "cp": 141848, "mv": 137720, "rm": 59912,
	"mkdir": 76600, "chmod": 59912, "ps": 144752, "top": 127944, "find": 204264, "grep": 187664, "sed": 113336, "tar": 432112, "gzip": 85304, "curl": 301320, "wget": 535352,
	"ssh": 846888, "scp": 187608, "sftp": 203992, "sshd": 921416, "sudo": 277936, "su": 55680, "passwd": 64152, "mount": 51584, "umount": 39296, "ip": 775456, "ss": 137952,
	"python3": 8020928, "python3.12": 8020928, "perl": 4019752, "vim": 4126400, "vi": 4126400, "nano": 279040, "git": 4011336, "docker": 41869632, "dockerd": 79892480,
	"containerd": 41103488, "containerd-shim-runc-v2": 8302744, "docker-proxy": 2074616, "nvidia-smi": 1155480, "nvidia-persistenced": 59088, "nv-hostengine": 7205032, "nv-fabricmanager": 2391048,
	"nvidia-ctk": 9871360, "nvidia-container-cli": 61520, "dcgmi": 6120448, "kubectl": 60563640, "helm": 58720256, "kubelet": 78872576, "systemctl": 1504632, "journalctl": 84848, "busybox": 2172376,
	"openssl": 1001528, "gcc": 1023000, "make": 236336, "nc": 43808, "nmap": 2905672, "node_exporter": 21954560, "systemd": 100080, "iptables": 224016, "tmux": 1111512}

// wares are programs that were not in a package, but fetched from whoever makes them: their size, and the day of the
// release that they are of.
var wares = map[string]struct {
	size int64
	day  string
}{"geth": {58_724_608, ""}, "bitcoind": {15_847_432, "20261028"}, "bitcoin-cli": {2_291_880, "20261028"}, "agave-validator": {96_318_472, "20261216"}, "solana": {47_190_640, "20261216"}, "solana-keygen": {10_427_616, "20261216"}, "monero-wallet-rpc": {21_063_216, "20261207"},
	"cast": {63_905_776, "20261217"}, "xmrig": {8_462_344, "20261123"}}

// ware is a program that was fetched on the day after its release, or with the machine if that is younger.
func ware(m *identity.Machine, name string) (size int64, at time.Time) {
	x := wares[name]
	if name == "geth" {
		x.day = story.GethBuilds[m.Story.Release("geth").Version][1]
	}
	at, _ = time.Parse("20060102", x.day)
	if at = at.Add(20 * time.Hour); at.Before(m.Installed) {
		at = m.Installed.Add(time.Hour)
	}
	return x.size, at.Add(time.Duration(m.Seed.Int("ware/"+name, 9*3600)) * time.Second)
}

// binSize is how long a program claims to be.
func binSize(seed identity.Seed, name string) int64 {
	if n := sizes[name]; n > 0 {
		return n
	}
	return 14488 + int64(seed.Int("binsize/"+name, 22000))*8
}

// Binary returns the node of an installed program.
func Binary(m *identity.Machine, name string) *vfs.Node {
	at := time.Date(2024, 3, 31, 8, 1, 30, 0, time.UTC).Add(time.Duration(m.Seed.Int("bindate/"+name, 760*24*3600)) * time.Second)
	n := &vfs.Node{Mode: 0o755, MTime: at, Size: binSize(m.Seed, name)}
	if wares[name].size > 0 {
		n.Size, n.MTime = ware(m, name)
	}
	switch name {
	case "sudo", "su", "passwd", "mount", "umount", "chsh", "newgrp", "gpasswd":
		n.Mode |= fs.ModeSetuid
	case "crontab":
		n.Mode, n.GID = n.Mode|fs.ModeSetgid, 997
	case "chage", "expiry", "unix_chkpwd":
		n.Mode, n.GID = n.Mode|fs.ModeSetgid, 42
	}
	n.Data = ELF(m.Seed, name, n.Size)
	return n
}

// Real maps the old top-level directories to where they really are.
func Real(p string) string {
	for _, d := range []string{"/bin/", "/sbin/", "/lib/", "/lib64/"} {
		if strings.HasPrefix(p, d) {
			return "/usr" + p
		}
	}
	return p
}

// services are programs that run but that nobody can start from the shell.
var services = []string{"/usr/sbin/sshd", "/usr/bin/dockerd", "/usr/bin/docker-proxy", "/usr/bin/containerd", "/usr/bin/containerd-shim-runc-v2", "/usr/bin/runc", "/usr/bin/kubelet", "/usr/bin/kubeadm",
	"/usr/bin/nvidia-persistenced", "/usr/bin/nv-fabricmanager", "/usr/bin/nv-hostengine", "/usr/bin/nvsm_core", "/usr/bin/nvsm_api_gateway", "/usr/bin/nvidia-modprobe",
	"/usr/bin/nvidia-bug-report.sh", "/usr/bin/nvidia-debugdump", "/usr/bin/nvidia-cuda-mps-control", "/usr/bin/nvidia-cuda-mps-server", "/usr/bin/nvidia-container-runtime", "/usr/bin/nvidia-container-runtime-hook",
	"/opt/nvidia/nvlsm/sbin/nvlsm", "/usr/local/bin/node_exporter", "/usr/sbin/cron", "/usr/sbin/rsyslogd", "/usr/sbin/irqbalance", "/usr/sbin/mosquitto", "/usr/sbin/munged", "/usr/sbin/slurmd", "/usr/sbin/rshim", "/usr/sbin/rpcbind", //nolint:misspell // the broker
	"/usr/sbin/agetty", "/usr/bin/dbus-daemon", "/usr/lib/systemd/systemd", "/usr/lib/systemd/systemd-journald", "/usr/lib/systemd/systemd-udevd", "/usr/lib/systemd/systemd-resolved", "/usr/lib/systemd/systemd-timesyncd",
	"/usr/lib/systemd/systemd-networkd", "/usr/lib/systemd/systemd-logind", "/usr/bin/bash", "/usr/bin/dash", "/usr/bin/cat", "/usr/bin/ls", "/usr/bin/echo", "/usr/bin/python3.12"}

// entryPoint is the script that pip makes for a command.
func entryPoint(name string) string {
	from := strings.ReplaceAll(name, "-", "_") + ".cli"
	if name == "ray" {
		from = "ray.scripts.scripts"
	}
	return "#!/usr/bin/python3\n# -*- coding: utf-8 -*-\nimport re\nimport sys\nfrom " + from + " import main\nif __name__ == '__main__':\n    sys.argv[0] = re.sub(r'(-script\\.pyw|\\.exe)?$', '', sys.argv[0])\n    sys.exit(main())\n"
}

// jvm is where Ubuntu's package of Java puts it.
const jvm = "/usr/lib/jvm/java-21-openjdk-amd64/bin/java"

// binaries installs a program for every command the shell knows, and links for its other names.
func (b *builder) binaries() {
	t := b.t
	for _, p := range services {
		t.Add(p, Binary(b.m, path.Base(p)))
	}
	for _, x := range behind(b.m, serving(b.m, nil)) {
		if p := path.Clean(Exe(x.args)); p == "/usr/bin/java" || p == jvm {
			t.Add(jvm, Binary(b.m, "java"))
			t.Link("/etc/alternatives/java", jvm, b.m.Installed)
			t.Link("/usr/bin/java", "/etc/alternatives/java", b.m.Installed)
		} else if !strings.HasPrefix(p, "/usr/bin/python3") {
			t.Add(p, Binary(b.m, path.Base(p)))
		}
		for _, c := range x.children() {
			t.Add(Exe(c.args), Binary(b.m, path.Base(Exe(c.args))))
		}
		switch p := Exe(x.exec); p { // what the unit starts is there too, though ps shows something else
		case "":
		case "/usr/sbin/lightdm", "/usr/sbin/nginx", "/usr/sbin/postfix", "/usr/sbin/php-fpm8.3", "/usr/bin/redis-server", "/usr/sbin/grafana-server":
			t.Add(p, Binary(b.m, path.Base(p)))
		default:
			if !t.Has(p) {
				t.File(p, 0o755, b.m.Installed, "#!/bin/sh\nset -e\n\nexec "+x.args+"\n")
			}
		}
		if f := strings.Fields(x.args); len(f) > 1 && strings.HasPrefix(x.args, python) {
			t.File(f[1], 0o755, b.m.Installed, entryPoint(path.Base(f[1])))
		}
		if f := strings.Fields(x.args); len(f) > 1 && f[0] == "/usr/bin/node" && strings.HasPrefix(f[1], "/usr/local/bin/") {
			t.File(f[1], 0o755, b.m.Installed, "#!/usr/bin/env node\nrequire('../lib/node_modules/"+path.Base(f[1])+"/bin/cli.js')\n")
		}
		for service, name := range map[string]string{"ray": "ray", "jupyter": "jupyter"} {
			if slices.Contains(strings.Fields(x.services), service) {
				t.File("/usr/local/bin/"+name, 0o755, b.m.Installed, entryPoint(name))
			}
		}
	}
	all := shell.Programs()
	for _, name := range sortedKeys(all) {
		p := Real(all[name].Path)
		if p == "" {
			continue
		}
		if base := path.Base(p); base != name {
			t.Link(path.Join(path.Dir(p), name), base, time.Date(2024, 4, 8, 14, 20, 0, 0, time.UTC))
			continue
		}
		t.Add(p, Binary(b.m, name))
	}
	b.wheels()
	b.ray()
	b.python()
	b.authorities()
	if _, ok := all["python3"]; ok {
		t.Link("/usr/bin/python3", "python3.12", time.Date(2024, 8, 7, 17, 44, 0, 0, time.UTC))
	}
	lib := "/usr/lib/x86_64-linux-gnu/"
	link := func(name, to string) { t.Link(lib+name, to, b.m.Installed) }
	so := func(name string, size int64) {
		n := &vfs.Node{Mode: 0o644, MTime: InstalledOTA(b.m).Add(-40 * time.Hour), Size: size, Data: ELF(b.m.Seed, name, size)}
		t.Add(lib+name, n)
	}
	v := b.m.Versions.Driver
	for _, l := range []struct {
		n string
		s int64
	}{{"libcuda.so", 96_310_904}, {"libnvidia-ml.so", 2_270_984}, {"libnvidia-ptxjitcompiler.so", 38_120_416}, {"libnvidia-opencl.so", 77_310_216}, {"libnvidia-nvvm.so", 80_104_520}, {"libnvidia-cfg.so", 398_968}, {"libcudadebugger.so", 11_010_472}, {"libnvcuvid.so", 12_801_120}, {"libnvidia-encode.so", 279_136}, {"libnvidia-gpucomp.so", 66_304_120}} {
		so(l.n+"."+v, l.s)
		link(l.n+".1", l.n+"."+v)
	}
	link("libcuda.so", "libcuda.so.1")
	for n, s := range map[string]int64{"libc.so.6": 2125328, "libm.so.6": 952616, "libstdc++.so.6.0.33": 2592224, "libssl.so.3": 696512, "libcrypto.so.3": 5305304, "libpthread.so.0": 14408, "libdl.so.2": 14408, "libdcgm.so.4.6.1": 9120448, "libibverbs.so.1.14.50.0": 134720, "libmlx5.so.1.25.50.0": 528120, "libselinux.so.1": 174472, "libpam.so.0.85.1": 67888, "libsqlite3.so.0.8.6": 1409048} {
		so(n, s)
	}
	link("libstdc++.so.6", "libstdc++.so.6.0.33")
	link("libsqlite3.so.0", "libsqlite3.so.0.8.6")
	link("libdcgm.so.4", "libdcgm.so.4.6.1")
	link("libibverbs.so.1", "libibverbs.so.1.14.50.0")
	t.Add("/usr/lib64/ld-linux-x86-64.so.2", &vfs.Node{Mode: 0o755, MTime: b.m.Installed, Size: 236616, Data: ELF(b.m.Seed, "ld.so", 236616)})
	k := "/usr/lib/modules/" + b.m.Versions.Kernel
	for _, mod := range []string{"nvidia", "nvidia-uvm", "nvidia-modeset", "nvidia-drm", "nvidia-peermem", "nvidia-fs"} {
		s := map[string]int64{"nvidia": 15_120_408, "nvidia-uvm": 4_310_872, "nvidia-modeset": 1_924_104}[mod]
		s = max(s, 174_216)
		t.Add(k+"/updates/dkms/"+mod+".ko.zst", &vfs.Node{Mode: 0o644, MTime: InstalledOTA(b.m), Size: s, Data: []byte(fmt.Sprintf("\x28\xb5\x2f\xfd%s", b.m.Seed.Hex("ko/"+mod, 60)))})
	}
	t.File(k+"/modules.dep", 0o644, b.m.Installed, "updates/dkms/nvidia.ko.zst:\nupdates/dkms/nvidia-uvm.ko.zst: updates/dkms/nvidia.ko.zst\n")
	t.File("/usr/lib/firmware/nvidia/"+v+"/gsp_ga10x.bin", 0o644, b.m.Installed, "\x7fELF\x02\x01\x01")
}

// Libraries are what programs that people look at are linked with, besides the C library.
var Libraries = map[string][]string{"ls": {"libselinux.so.1", "libpcre2-8.so.0"}, "bash": {"libtinfo.so.6"}, "sshd": {"libcrypt.so.1", "libaudit.so.1", "libpam.so.0", "libsystemd.so.0", "libcrypto.so.3", "libz.so.1"}, "ssh": {"libselinux.so.1", "libgssapi_krb5.so.2", "libcrypto.so.3", "libz.so.1"},
	"curl": {"libcurl.so.4", "libz.so.1"}, "ps": {"libproc2.so.0", "libsystemd.so.0"}, "top": {"libproc2.so.0", "libtinfo.so.6"}, "sudo": {"libaudit.so.1", "libselinux.so.1", "libutil.so.1"}, "nvidia-smi": {"libpthread.so.0", "libm.so.6", "libdl.so.2", "librt.so.1"}, "python3.12": {"libm.so.6", "libz.so.1", "libexpat.so.1"}, "python3": {"libm.so.6", "libz.so.1", "libexpat.so.1"}}
