package core

import (
	"bytes"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/shell"
)

// relay passes on what an applet prints, each line in busybox's layout as it comes.
type relay struct {
	w    io.Writer
	line []byte
	turn func(string) string // of a line with its end, or "" for one that busybox does not print
}

func (r *relay) Write(b []byte) (int, error) {
	n := len(b)
	for {
		l, rest, ok := bytes.Cut(b, []byte("\n"))
		if !ok {
			break
		}
		b = rest
		_, err := io.WriteString(r.w, r.turn(string(append(r.line, l...))+"\n"))
		if r.line = r.line[:0]; err != nil {
			return 0, err
		}
	}
	r.line = append(r.line, b...)
	return n, nil
}

func (r *relay) flush() {
	_, _ = r.w.Write(r.line)
	r.line = nil
}

var (
	pingBegins = regexp.MustCompile(`^(PING .*\)) (\d+)\(\d+\) bytes of data\.`)
	pingReply  = regexp.MustCompile(`^(\d+ bytes from )(?:\S+ \((.*)\)|(\S+)): icmp_seq=(\d+)( ttl=\d+ time=)([\d.]+)`)
	pingEnds   = regexp.MustCompile(`(\d+) received, (?:\+\d+ errors, )?(\S+% packet loss), time .*`)
	pingTimes  = regexp.MustCompile(`^rtt min/avg/max/mdev = ([\d.]+/[\d.]+/[\d.]+)/[\d.]+ ms`)
	ipExtras   = regexp.MustCompile(` group \S+| link-netnsid \d+| noprefixroute| proto \w+| master \S+`)
	wholeSize  = regexp.MustCompile(`^(\d+)([KMGT])\t`)
)

// layout is how busybox prints what the program called name does, or nil if that is the same. It may take an option out
// of q.Args and do itself what that asks for.
func layout(q *shell.Proc, name string) func(string) string {
	switch name {
	case "df":
		return diskFree(q)
	case "free":
		human := takeFlag(q, 'h')
		return func(l string) string {
			head, rest, ok := strings.Cut(l, ":")
			if !ok {
				return strings.TrimPrefix(l, " ")
			}
			s := head + ":"
			for i, f := range strings.Fields(rest) {
				if human {
					f = busySize(f)
				}
				w := 12
				if i == 0 {
					w = 19 - len(s)
				}
				s += fmt.Sprintf("%*s", w, f)
			}
			return s + "\n"
		}
	case "du":
		return func(l string) string { return wholeSize.ReplaceAllString(l, "$1.0$2\t") }
	case "uptime":
		return func(l string) string { return strings.Replace(l, " user,", " users,", 1) }
	case "ip", "ipaddr", "iplink", "iproute":
		return func(l string) string {
			l = strings.Replace(ipExtras.ReplaceAllString(l, ""), " scope link src ", " scope link  src ", 1)
			if strings.Contains(l, "@if") {
				l = strings.Replace(l, "LOWER_UP>", "LOWER_UP,M-DOWN>", 1)
			}
			if l[0] != ' ' && !strings.Contains(l, "qlen") {
				l = strings.TrimRight(l, " \n") + " \n"
			}
			return l
		}
	case "ping", "ping6":
		return func(l string) string {
			if m := pingReply.FindStringSubmatch(l); m != nil {
				seq, _ := strconv.Atoi(m[4])
				ms, _ := strconv.ParseFloat(m[6], 64)
				return fmt.Sprintf("%s%s: seq=%d%s%.3f ms\n", m[1], m[2]+m[3], seq-1, m[5], ms)
			}
			l = pingBegins.ReplaceAllString(l, "$1: $2 data bytes")
			l = pingEnds.ReplaceAllString(l, "$1 packets received, $2")
			return pingTimes.ReplaceAllString(l, "round-trip min/avg/max = $1 ms")
		}
	case "netstat":
		return func(l string) string {
			if strings.HasPrefix(l, "Proto Recv-Q") {
				return strings.Replace(l, "State      \n", "State       \n", 1)
			}
			if r, ok := strings.CutPrefix(l, "tcp6 "); ok {
				return "tcp  " + r
			}
			return l
		}
	case "ifconfig":
		return ifconfigLayout()
	}
	return nil
}

// takeFlag takes a letter out of the options, saying whether it was there.
func takeFlag(q *shell.Proc, c byte) (found bool) {
	var args []string
	for _, a := range q.Args {
		if len(a) > 1 && a[0] == '-' && a[1] != '-' && strings.IndexByte(a, c) > 0 {
			found = true
			if a = strings.ReplaceAll(a, string(c), ""); a == "-" {
				continue
			}
		}
		args = append(args, a)
	}
	if found {
		q.Args = args
	}
	return found
}

// busySize is a number of kilobytes in busybox's words: 53.3G, and 0 without a unit.
func busySize(kb string) string {
	v, err := strconv.ParseFloat(kb, 64)
	if err != nil || v == 0 {
		return kb
	}
	for _, u := range "KMGT" {
		if v < 1024 || u == 'T' {
			return fmt.Sprintf("%.1f%c", v, u)
		}
		v /= 1024
	}
	return kb
}

func diskFree(q *shell.Proc) func(string) string {
	human := takeFlag(q, 'h')
	return func(l string) string {
		f := strings.Fields(l)
		if strings.HasPrefix(l, "Filesystem") {
			switch {
			case human:
				return "Filesystem                Size      Used Available Use% Mounted on\n"
			case strings.Contains(l, "1K-blocks"):
				return "Filesystem           1K-blocks      Used Available Use% Mounted on\n"
			}
			return l
		}
		if len(f) != 6 {
			return l
		}
		if human {
			f[1], f[2], f[3] = busySize(f[1]), busySize(f[2]), busySize(f[3])
		}
		if len(f[0]) > 20 { // a long name has a line of its own
			f[0] += "\n" + strings.Repeat(" ", 20)
		}
		return fmt.Sprintf("%-20s %9s %9s %9s %4s %s\n", f[0], f[1], f[2], f[3], f[4], f[5])
	}
}

var (
	linkFlags = regexp.MustCompile(`^(\S+): flags=\d+<(.*)>  mtu (\d+)`)
	linkCount = regexp.MustCompile(`^\s+([RT]X) packets (\d+)  bytes (\d+)`)
	linkInet  = regexp.MustCompile(`^\s+inet (\S+)  netmask (\S+)(?:  broadcast (\S+))?`)
	linkInet6 = regexp.MustCompile(`^\s+inet6 (\S+)  prefixlen (\d+)  scopeid 0x\w+<(\w+)>`)
	linkEther = regexp.MustCompile(`^\s+ether (\S+)  txqueuelen (\d+)`)
)

// ifconfigLayout is the layout that ifconfig had in every distribution of twenty years ago. Each interface is printed
// when its last line has come.
func ifconfigLayout() func(string) string {
	var name, flags, mtu, kind, addrs, queue string
	n := map[string]string{}
	return func(l string) string {
		if m := linkFlags.FindStringSubmatch(l); m != nil {
			name, flags, mtu, kind, addrs, queue = m[1], strings.ReplaceAll(m[2], ",", " "), m[3], "Local Loopback  ", "", "1000"
			return ""
		}
		if m := linkInet.FindStringSubmatch(l); m != nil {
			if addrs = "          inet addr:" + m[1]; m[3] != "" {
				addrs += "  Bcast:" + m[3]
			}
			addrs += "  Mask:" + m[2] + "\n"
			return ""
		}
		if m := linkInet6.FindStringSubmatch(l); m != nil {
			addrs += "          inet6 addr: " + m[1] + "/" + m[2] + " Scope:" + strings.ToUpper(m[3][:1]) + m[3][1:] + "\n"
			return ""
		}
		if m := linkEther.FindStringSubmatch(l); m != nil {
			kind, queue = "Ethernet  HWaddr "+strings.ToUpper(m[1])+"  ", m[2]
			return ""
		}
		if m := linkCount.FindStringSubmatch(l); m != nil {
			n[m[1]], n[m[1]+"b"] = m[2], m[3]
			return ""
		}
		if name == "" || strings.TrimSpace(l) != "" {
			return ""
		}
		bytes := func(k string) string {
			v, _ := strconv.ParseFloat(n[k], 64)
			unit := "B"
			for _, u := range []string{"KiB", "MiB", "GiB", "TiB"} {
				if v < 1024 {
					break
				}
				v, unit = v/1024, u
			}
			return fmt.Sprintf("%s (%.1f %s)", n[k], v, unit)
		}
		s := fmt.Sprintf("%-9s Link encap:%s\n%s          %s  MTU:%s  Metric:1\n          RX packets:%s errors:0 dropped:0 overruns:0 frame:0\n          TX packets:%s errors:0 dropped:0 overruns:0 carrier:0\n          collisions:0 txqueuelen:%s \n          RX bytes:%s  TX bytes:%s\n\n",
			name, kind, addrs, flags, mtu, n["RX"], n["TX"], queue, bytes("RXb"), bytes("TXb"))
		name = ""
		return s
	}
}
