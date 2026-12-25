package py

import (
	"net/netip"
	"strconv"
	"strings"
	"syscall"
)

// This file is the part of psutil that is in C. The rest of it reads /proc, as it does on any other machine.

func init() {
	text := func(t *Thread, file string) string {
		b, _ := t.fileText(file)
		return strings.TrimSpace(b)
	}
	alive := func(t *Thread, v Value) string {
		dir := t.cat("/proc/", strconv.FormatInt(t.index(v), 10))
		if _, err := t.in.os.FS().Stat(dir); err != nil {
			t.check(syscall.ESRCH)
		}
		return dir
	}

	m := library("psutil._psutil_linux", nil)
	m.ints(map[string]int64{"version": 598, "DUPLEX_HALF": 0, "DUPLEX_FULL": 1, "DUPLEX_UNKNOWN": 255})
	m.fn("set_debug", "value, /", func(*Thread, []Value) Value { return None })
	m.fn("check_pid_range", "pid, /", func(t *Thread, a []Value) Value { t.index(a[0]); return None })
	m.fn("disk_partitions", "path, /", func(t *Thread, a []Value) Value {
		out := &List{}
		for l := range strings.Lines(text(t, t.fsText(a[0]))) {
			if f := t.fields(l); len(f) > 3 {
				out.l = t.push(out.l, NewTuple(f[0], t.replaced(f[1], `\040`, " ", -1), f[2], f[3]))
			}
		}
		return out
	})
	m.fn("users", "", func(t *Thread, _ []Value) Value {
		out, sh := &List{}, t.in.os.Sh
		if sh.TTY != "" {
			host := "localhost"
			if sh.Sess != nil {
				host = sh.Sess.Src.Addr().Unmap().String()
			}
			out.l = append(out.l, NewTuple(sh.User.Name, sh.TTY, host, float64(sh.Start.Unix()), int64(t.in.os.Parent())))
		}
		return out
	})
	m.fn("net_if_duplex_speed", "name, /", func(t *Thread, a []Value) Value {
		dir := t.cat("/sys/class/net/", t.fsText(a[0]))
		if _, err := t.in.os.FS().Stat(dir); err != nil {
			t.check(syscall.ENODEV)
		}
		speed, err := strconv.Atoi(text(t, t.cat(dir, "/speed")))
		duplex := map[string]int64{"half": 0, "full": 1}
		kind, ok := duplex[text(t, t.cat(dir, "/duplex"))]
		if err != nil || speed < 0 || !ok {
			return NewTuple(int64(255), int64(0))
		}
		return NewTuple(kind, int64(speed))
	})
	m.fn("proc_cpu_affinity_get", "pid, /", func(t *Thread, a []Value) Value {
		alive(t, a[0])
		return NewList(t.list(t.method(t.importAll("os"), "sched_getaffinity", int64(0)))...)
	})
	m.fn("proc_cpu_affinity_set", "pid, cpus, /", func(t *Thread, a []Value) Value { alive(t, a[0]); return None })
	m.fn("proc_ioprio_get", "pid, /", func(t *Thread, a []Value) Value { alive(t, a[0]); return NewTuple(int64(0), int64(4)) })
	m.fn("proc_ioprio_set", "pid, class, value, /", func(t *Thread, a []Value) Value { alive(t, a[0]); return None })

	m = library("psutil._psutil_posix", nil)
	m.fn("getpagesize", "", func(*Thread, []Value) Value { return int64(4096) })
	m.fn("getpriority", "pid, /", func(t *Thread, a []Value) Value {
		s := text(t, t.cat(alive(t, a[0]), "/stat"))
		if f := t.fields(s[strings.LastIndexByte(s, ')')+1:]); len(f) > 16 {
			n, _ := strconv.ParseInt(f[16], 10, 64)
			return n
		}
		return int64(0)
	})
	m.fn("setpriority", "pid, value, /", func(t *Thread, a []Value) Value { alive(t, a[0]); return None })
	link := func(t *Thread, v Value) (string, int) {
		name := t.fsText(v)
		x := t.in.os.Interface(name)
		if x.MTU == 0 {
			t.check(syscall.ENODEV)
		}
		return name, x.MTU
	}
	m.fn("net_if_mtu", "name, /", func(t *Thread, a []Value) Value { _, n := link(t, a[0]); return int64(n) })
	m.fn("net_if_is_running", "name, /", func(t *Thread, a []Value) Value {
		name, _ := link(t, a[0])
		return name == "lo" || text(t, t.cat("/sys/class/net/", name, "/operstate")) == "up"
	})
	m.fn("net_if_flags", "name, /", func(t *Thread, a []Value) Value {
		name, _ := link(t, a[0])
		if name == "lo" {
			return NewList("up", "loopback", "running")
		}
		out := NewList("up", "broadcast")
		if text(t, t.cat("/sys/class/net/", name, "/operstate")) == "up" {
			out.l = append(out.l, "running")
		}
		out.l = append(out.l, "multicast")
		return out
	})
	m.fn("net_if_addrs", "", func(t *Thread, _ []Value) Value {
		out := &List{}
		var mac []Value
		for _, pair := range t.list(t.method(t.importAll("socket"), "if_nameindex")) {
			name := t.str(pair.(*Tuple).l[1])
			x := t.in.os.Interface(name)
			for _, p := range x.Addrs {
				family, whole := int64(2), 32
				if p.Addr().Is6() {
					family, whole = 10, 128
				}
				mask := t.zeros(whole / 8)
				for i := range p.Bits() {
					mask[i/8] |= 0x80 >> (i % 8)
				}
				net, _ := netip.AddrFromSlice(mask)
				broadcast := None
				if name != "lo" && whole == 32 {
					b := p.Addr().As4()
					for i := range b {
						b[i] |= ^mask[i]
					}
					broadcast = netip.AddrFrom4(b).String()
				}
				out.l = t.push(out.l, NewTuple(name, family, p.Addr().String(), net.String(), broadcast, None))
			}
			hw, all := make([]string, 0, 6), make([]string, 0, 6)
			for _, b := range push(t, x.MAC, t.zeros(max(0, 6-len(x.MAC)))...) {
				hw, all = push(t, hw, hex2(b)), push(t, all, "ff")
			}
			broadcast := None
			if name != "lo" {
				broadcast = t.joinedBy(all, ":")
			}
			mac = t.push(mac, NewTuple(name, int64(17), t.joinedBy(hw, ":"), None, broadcast, None))
		}
		out.l = t.push(out.l, mac...)
		return out
	})
}

func hex2(b byte) string {
	const d = "0123456789abcdef"
	return d[b>>4:][:1] + d[b&15:][:1]
}
