package winshell

import (
	"crypto/md5"  //nolint:gosec // certutil -hashfile MD5
	"crypto/sha1" //nolint:gosec // certutil -hashfile, whose default it is
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/names"
)

func init() {
	maps.Copy(programs, map[string]program{"ipconfig": ipConfig, "netstat": netStat, "arp": arp, "route": route, "ping": ping, "tracert": traceRt, "pathping": traceRt, "nslookup": nsLookup,
		"getmac": func(c *call) int {
			c.print("\nPhysical Address    Transport Name                                            \n=================== ==========================================================\n" + dashes(c.m.WinMAC) + `   \Device\Tcpip_{` + strings.ToUpper(c.m.Seed.UUID("win/nic")) + "}\n")
			return 0
		},
		"certutil": certUtil, "bitsadmin": bitsAdmin, "curl": curl, "mshta": loader, "rundll32": loader, "regsvr32": loader, "msiexec": loader, "cscript": script, "wscript": script, "netsh": netSh, "ftp": ftp})
}

func ipConfig(c *call) int {
	m := c.m
	a := strings.ToLower(strings.Join(c.args, " "))
	c.print("\nWindows IP Configuration\n\n")
	switch {
	case a == "/flushdns":
		c.print("Successfully flushed the DNS Resolver Cache.\n")
		return 0
	case a == "/displaydns":
		c.print("    " + strings.ToLower(m.FQDN()) + "\n    ----------------------------------------\n    Record Name . . . . . : " + m.FQDN() + "\n    Record Type . . . . . : 1\n    Time To Live  . . . . : 41208\n    Data Length . . . . . : 4\n    Section . . . . . . . : Answer\n    A (Host) Record . . . : " + m.PrivateIP.String() + "\n\n\n")
		return 0
	case strings.HasPrefix(a, "/re"):
		c.print("The operation failed as no adapter is in the state permissible for \nthis operation.\n")
		return 1
	}
	all := a == "/all"
	// Labels are filled up with dots in the even columns: "IPv4 Address. . . . . . . . . . . : ".
	row := func(k, v string) {
		if strings.HasSuffix(k, "Suffix") {
			k += "  "
		}
		for len(k) < 34 {
			k += string(". "[len(k)%2])
		}
		c.print("   " + k + ": " + v + "\n")
	}
	if all {
		row("Host Name", m.WinHostname)
		row("Primary Dns Suffix", Domain(m))
		row("Node Type", "Hybrid")
		row("IP Routing Enabled", "No")
		row("WINS Proxy Enabled", "No")
		row("DNS Suffix Search List", Domain(m))
		c.print("\n")
	}
	c.print("Ethernet adapter Ethernet:\n\n")
	row("Connection-specific DNS Suffix", "")
	pref := ""
	if all {
		pref = "(Preferred) "
		row("Description", nicName)
		row("Physical Address", dashes(m.WinMAC))
		row("DHCP Enabled", "No")
		row("Autoconfiguration Enabled", "Yes")
	}
	row("Link-local IPv6 Address", linkLocal(m)+"%6"+pref)
	row("IPv4 Address", m.WinIP.String()+pref)
	row("Subnet Mask", "255.255.255.0")
	row("Default Gateway", m.Gateway.String())
	if all {
		row("DNS Servers", m.Gateway.String())
		row("NetBIOS over Tcpip", "Enabled")
	}
	return 0
}

func (f *frame) pidOf(name string) int {
	f.h.mu.Lock()
	defer f.h.mu.Unlock()
	for _, p := range f.h.procs {
		if strings.EqualFold(p.name, name) {
			return p.pid
		}
	}
	return 4
}

func (f *frame) servicePID(name string) int {
	f.h.mu.Lock()
	defer f.h.mu.Unlock()
	for _, s := range f.h.services {
		if s.name == name {
			return s.pid
		}
	}
	return 0
}

func netStat(c *call) int {
	opts := strings.ToLower(strings.Join(c.args, " "))
	pid := strings.Contains(opts, "o")
	all := strings.Contains(opts, "a")
	m := c.m
	c.print("\nActive Connections\n\n  Proto  Local Address          Foreign Address        State")
	if pid {
		c.print("           PID")
	}
	c.print("\n")
	row := func(proto, a, b, state string, p int) {
		s := fmt.Sprintf("  %-6s %-22s %-22s", proto, a, b)
		if pid {
			s += fmt.Sprintf(" %-15s %d", state, p)
		} else {
			s += " " + state
		}
		c.print(s + "\n")
	}
	me := m.WinIP.String()
	if all {
		for _, x := range []struct {
			port int
			svc  string
		}{{22, "sshd"}, {135, "RpcSs"}, {445, ""}, {1433, "MSSQLSERVER"}, {3389, "TermService"}, {5900, "uvnc_service"}, {5985, ""}, {5986, ""}, {47001, ""}} {
			p := 4
			if x.svc != "" {
				if p = c.servicePID(x.svc); p == 0 {
					continue
				}
			}
			row("TCP", fmt.Sprintf("0.0.0.0:%d", x.port), "0.0.0.0:0", "LISTENING", p)
		}
		row("TCP", me+":139", "0.0.0.0:0", "LISTENING", 4)
	}
	src := c.sess.Src
	port := int(c.sess.DstPort)
	owner := 4
	switch port {
	case 22:
		owner = c.servicePID("sshd")
	case 1433:
		owner = c.servicePID("MSSQLSERVER")
	case 3389:
		owner = c.servicePID("TermService")
	case 5900:
		owner = c.servicePID("uvnc_service")
	}
	if src.Addr().Is4() && port != 0 {
		row("TCP", fmt.Sprintf("%s:%d", me, port), src.String(), "ESTABLISHED", owner)
	}
	if py := c.pidOf("python.exe"); py != 4 {
		row("TCP", me+":49822", fmt.Sprintf("%s:1433", me), "ESTABLISHED", py)
	}
	if all {
		for _, x := range [][2]string{{"[::]:22", "sshd"}, {"[::]:135", "RpcSs"}, {"[::]:445", ""}, {"[::]:3389", "TermService"}, {"[::]:5985", ""}} {
			p := 4
			if x[1] != "" {
				p = c.servicePID(x[1])
			}
			row("TCP", x[0], "[::]:0", "LISTENING", p)
		}
		row("UDP", "0.0.0.0:123", "*:*", "", c.servicePID("EventLog")+8)
		row("UDP", "0.0.0.0:3389", "*:*", "", c.servicePID("TermService"))
		row("UDP", me+":137", "*:*", "", 4)
		row("UDP", me+":138", "*:*", "", 4)
	}
	return 0
}

func arp(c *call) int {
	m := c.m
	c.print("\nInterface: " + m.WinIP.String() + " --- 0x6\n  Internet Address      Physical Address      Type\n")
	base := m.WinIP.As4()
	base[3] = 255
	for _, x := range [][3]string{{m.Gateway.String(), strings.ToLower(dashes(m.Seed.MAC("mac/gw", "00:1c:73"))), "dynamic"}, {m.PrivateIP.String(), strings.ToLower(dashes(m.MAC)), "dynamic"},
		{netip.AddrFrom4(base).String(), "ff-ff-ff-ff-ff-ff", "static"}, {"224.0.0.22", "01-00-5e-00-00-16", "static"}, {"224.0.0.251", "01-00-5e-00-00-fb", "static"}} {
		c.print(fmt.Sprintf("  %-22s%-22s%-10s\n", x[0], x[1], x[2]))
	}
	return 0
}

func route(c *call) int {
	if len(c.args) == 0 || !strings.EqualFold(c.args[0], "print") {
		if len(c.args) > 0 && (strings.EqualFold(c.args[0], "add") || strings.EqualFold(c.args[0], "delete")) {
			c.print(" OK!\n")
			return 0
		}
		return c.fail("\nManipulates network routing tables.\n\nROUTE [-f] [-p] [-4|-6] command [destination]\n                  [MASK netmask]  [gateway] [METRIC metric]  [IF interface]\n")
	}
	m := c.m
	me := m.WinIP.String()
	n, b := m.WinIP.As4(), m.WinIP.As4()
	n[3], b[3] = 0, 255
	const bar = "===========================================================================\n"
	c.print(bar + "Interface List\n  6..." + strings.ReplaceAll(strings.ToLower(m.WinMAC), ":", " ") + " ......" + nicName + "\n  1...........................Software Loopback Interface 1\n" + bar + "\nIPv4 Route Table\n" + bar + "Active Routes:\nNetwork Destination        Netmask          Gateway       Interface  Metric\n")
	for _, r := range [][5]string{{"0.0.0.0", "0.0.0.0", m.Gateway.String(), me, "271"}, {netip.AddrFrom4(n).String(), "255.255.255.0", "On-link", me, "271"}, {me, "255.255.255.255", "On-link", me, "271"},
		{netip.AddrFrom4(b).String(), "255.255.255.255", "On-link", me, "271"}, {"127.0.0.0", "255.0.0.0", "On-link", "127.0.0.1", "331"}, {"127.0.0.1", "255.255.255.255", "On-link", "127.0.0.1", "331"},
		{"127.255.255.255", "255.255.255.255", "On-link", "127.0.0.1", "331"}, {"224.0.0.0", "240.0.0.0", "On-link", me, "271"}, {"255.255.255.255", "255.255.255.255", "On-link", me, "271"}} {
		c.print(fmt.Sprintf("%17s%17s%17s%17s%7s\n", r[0], r[1], r[2], r[3], r[4]))
	}
	c.print(bar + "Persistent Routes:\n  Network Address          Netmask  Gateway Address  Metric\n" + fmt.Sprintf("%17s%17s%17s%9s\n", "0.0.0.0", "0.0.0.0", m.Gateway, "Default") + bar)
	return 0
}

// address resolves a name for the program tool: the hosts file first, which visitors change, then DNS.
func (s *Shell) address(tool, name string) (names.Answer, error) {
	if s.isMe(name) && !strings.EqualFold(name, "localhost") && !strings.HasPrefix(name, "127.") {
		return names.Answer{V4: []netip.Addr{s.m.WinIP}, Local: true}, nil
	}
	if isController(s.m, name) {
		_, a := controller(s.m)
		return names.Answer{V4: []netip.Addr{a}, Local: true}, nil
	}
	if b, err := s.disk.Read(`C:\Windows\System32\drivers\etc\hosts`); err == nil {
		for l := range strings.Lines(decodeText(b[:min(len(b), 64<<10)])) {
			l, _, _ = strings.Cut(l, "#")
			w := strings.Fields(l)
			if len(w) < 2 || !slices.ContainsFunc(w[1:], func(n string) bool { return strings.EqualFold(n, name) }) {
				continue
			}
			if a, err := netip.ParseAddr(w[0]); err == nil && a.Is4() {
				return names.Answer{V4: []netip.Addr{a}, Local: a.IsPrivate() || a.IsLoopback()}, nil
			}
		}
	}
	return names.Lookup(s.d, s.sess, tool, name)
}

func ping(c *call) int {
	n, host, forever := 4, "", false
	size := 32
	for i := 0; i < len(c.args); i++ {
		a := strings.ToLower(c.args[i])
		switch {
		case (a == "-n" || a == "/n") && i+1 < len(c.args):
			i++
			n, _ = strconv.Atoi(c.args[i])
		case (a == "-l" || a == "/l") && i+1 < len(c.args):
			i++
			size, _ = strconv.Atoi(c.args[i])
		case a == "-w" || a == "-i" || a == "/w" || a == "/i" || a == "-s":
			i++
		case a == "-t" || a == "/t":
			forever = true
		case a[:min(1, len(a))] == "-" || a[:min(1, len(a))] == "/":
		default:
			host = c.args[i]
		}
	}
	if host == "" {
		return c.fail("\nUsage: ping [-t] [-a] [-n count] [-l size] [-f] [-i TTL] [-v TOS]\n            [-r count] [-s count] [[-j host-list] | [-k host-list]]\n            [-w timeout] [-R] [-S srcaddr] [-c compartment] [-p]\n            [-4] [-6] target_name\n")
	}
	if n < 1 || size < 0 || size > 65500 {
		return c.fail("Bad value for option -n, valid range is from 1 to 4294967295.\n")
	}
	r, err := c.address("ping", host)
	a, local := r.First(), r.Local
	if err != nil {
		return c.fail("Ping request could not find host " + host + ". Please check the name and try again.\n")
	}
	shown := a.String()
	if shown != host {
		shown = host + " [" + shown + "]"
	}
	c.print(fmt.Sprintf("\nPinging %s with %d bytes of data:\n", shown, size))
	base := 0
	if !local {
		base = 8 + c.m.Seed.Int("win/ping/"+a.String(), 180)
	}
	lo, hi, sum := 1<<30, 0, 0
	for i := 0; i < n || forever; i++ {
		if i > 0 {
			c.b.sleep(time.Second)
		}
		c.b.sleep(time.Duration(base) * time.Millisecond)
		ms := base + int(c.now().UnixNano()/1000%3)*min(base, 1)
		lo, hi, sum = min(lo, ms), max(hi, ms), sum+ms
		t, ttl := fmt.Sprintf("=%dms", ms), 128
		if a == c.m.PrivateIP || a == c.m.Gateway { // which are no Windows machines
			ttl = 64
		}
		if ms == 0 {
			t = "<1ms"
		}
		if !local {
			ttl = 53
		}
		c.print(fmt.Sprintf("Reply from %s: bytes=%d time%s TTL=%d\n", a, size, t, ttl))
	}
	c.print(fmt.Sprintf("\nPing statistics for %s:\n    Packets: Sent = %d, Received = %d, Lost = 0 (0%% loss),\nApproximate round trip times in milli-seconds:\n    Minimum = %dms, Maximum = %dms, Average = %dms\n", a, n, n, lo, hi, sum/n))
	return 0
}

func traceRt(c *call) int {
	_, rest := flags(c.args)
	if len(rest) == 0 {
		return c.fail("\nUsage: tracert [-d] [-h maximum_hops] [-j host-list] [-w timeout]\n               [-R] [-S srcaddr] [-4] [-6] target_name\n")
	}
	host := rest[len(rest)-1]
	r, err := c.address("tracert", host)
	a, local := r.First(), r.Local
	if err != nil {
		return c.fail("Unable to resolve target system name " + host + ".\n")
	}
	c.print(fmt.Sprintf("\nTracing route to %s [%s]\nover a maximum of 30 hops:\n\n", host, a))
	hop := func(n int, ms int, who string) {
		c.b.sleep(300 * time.Millisecond)
		t := "   <1 ms"
		if ms > 0 {
			t = fmt.Sprintf("%5d ms", ms)
		}
		c.print(fmt.Sprintf("%3d %s %s %s  %s\n", n, t, t, t, who))
	}
	if !local {
		hop(1, 0, c.m.Gateway.String())
		for n := 2; n < 5; n++ {
			c.b.sleep(1500 * time.Millisecond)
			c.print(fmt.Sprintf("%3d     *        *        *     Request timed out.\n", n))
		}
		hop(5, 8+c.m.Seed.Int("win/ping/"+a.String(), 180), a.String())
	} else {
		hop(1, 0, a.String())
	}
	c.print("\nTrace complete.\n")
	return 0
}

func nsLookup(c *call) int {
	_, rest := flags(c.args)
	server := "Server:  UnKnown\nAddress:  " + c.m.Gateway.String() + "\n\n"
	if len(rest) == 0 {
		c.print("Default Server:  UnKnown\nAddress:  " + c.m.Gateway.String() + "\n\n")
		for {
			c.print("> ")
			l, err := readLine(c)
			l = strings.TrimSpace(l)
			if err != nil || strings.EqualFold(l, "exit") {
				return 0
			}
			if l != "" && !strings.HasPrefix(strings.ToLower(l), "set ") {
				c.print(server)
				c.lookup(l)
			}
			c.tick()
		}
	}
	c.print(server)
	return c.lookup(rest[0])
}

func (c *call) lookup(name string) int {
	if a, err := netip.ParseAddr(name); err == nil {
		n := names.Reverse(c.d, a)
		if n == "" {
			return c.fail("*** UnKnown can't find " + name + ": Non-existent domain\n")
		}
		c.print("Name:    " + n + "\nAddress:  " + name + "\n\n")
		return 0
	}
	r, err := c.address("nslookup", name)
	if err != nil {
		why := "Non-existent domain"
		if errors.Is(err, names.ErrUnreachable) {
			why = "Server failed"
		}
		return c.fail("*** UnKnown can't find " + name + ": " + why + "\n")
	}
	if !r.Local {
		c.print("Non-authoritative answer:\n")
	}
	shown, all := name, append(slices.Clone(r.V6), r.V4...)
	if r.CNAME != "" {
		shown = r.CNAME
	}
	c.print("Name:    " + shown + "\n")
	for i, a := range all {
		switch {
		case i > 0:
			c.print("\t  " + a.String() + "\n")
		case len(all) > 1:
			c.print("Addresses:  " + a.String() + "\n")
		default:
			c.print("Address:  " + a.String() + "\n")
		}
	}
	if r.CNAME != "" {
		c.print("Aliases:  " + name + "\n")
	}
	c.print("\n")
	return 0
}

// certUtil does the three things attackers want of it.
// hashOf is a digest in hexadecimal, or "" for an algorithm Windows does not have.
func hashOf(alg string, b []byte) string {
	h := map[string]func() hash.Hash{"MD5": md5.New, "SHA1": sha1.New, "SHA256": sha256.New, "SHA384": sha512.New384, "SHA512": sha512.New}[alg]
	if h == nil {
		return ""
	}
	x := h()
	_, _ = x.Write(b)
	return hex.EncodeToString(x.Sum(nil))
}

func certUtil(c *call) int {
	sw, rest := flags(c.args)
	has := func(k string) bool { _, ok := sw[k]; return ok }
	const failed = "CertUtil: -%s command FAILED: %s\nCertUtil: %s\n"
	switch {
	case has("urlcache") || has("verifyctl") || slices.ContainsFunc(rest, func(a string) bool { return strings.HasPrefix(strings.ToLower(a), "http") }):
		if len(rest) == 0 {
			c.print("CertUtil: -URLCache command completed successfully.\n")
			return 0
		}
		file := path.Base(rest[0])
		if len(rest) > 1 {
			file = rest[1]
		}
		c.print("****  Online  ****\n")
		b, _, err := c.download(rest[0], "certutil", file, "GET")
		if errors.Is(err, errNoName) {
			return c.fail(fmt.Sprintf(failed, "URLCache", "0x80072ee7 (WinHttp: 12007 ERROR_WINHTTP_NAME_NOT_RESOLVED)", "The server name or address could not be resolved"))
		}
		if err != nil {
			return c.fail(fmt.Sprintf(failed, "URLCache", "0x80072ee2 (WinHttp: 12002 ERROR_WINHTTP_TIMEOUT)", "The operation timed out"))
		}
		if err := c.saveFile(file, b); err != nil {
			return c.fail(fmt.Sprintf(failed, "URLCache", "0x80070003 (WIN32: 3 ERROR_PATH_NOT_FOUND)", winError(err)))
		}
		c.print("****  Online  ****\nCertUtil: -URLCache command completed successfully.\n")
		return 0
	case has("hashfile"):
		if len(rest) == 0 {
			return c.fail("Expected at least 1 args, received 0\nCertUtil: Missing argument\n")
		}
		alg := "SHA1"
		if len(rest) > 1 {
			alg = strings.ToUpper(rest[1])
		}
		b, err := c.disk.Read(c.path(rest[0]))
		if err != nil {
			return c.fail(fmt.Sprintf(failed, "hashfile", "0x80070002 (WIN32: 2 ERROR_FILE_NOT_FOUND)", winError(err)))
		}
		sum := hashOf(alg, b)
		if sum == "" {
			return c.fail(fmt.Sprintf(failed, "hashfile", "0xd00000bb (-805306181)", "The request is not supported."))
		}
		c.print(alg + " hash of " + rest[0] + ":\n" + sum + "\nCertUtil: -hashfile command completed successfully.\n")
		return 0
	case has("decode") || has("decodehex") || has("encode"):
		if len(rest) < 2 {
			return c.fail("Expected at least 2 args, received " + strconv.Itoa(len(rest)) + "\nCertUtil: Missing argument\n")
		}
		b, err := c.disk.Read(c.path(rest[0]))
		if err != nil {
			return c.fail(fmt.Sprintf(failed, "decode", "0x80070002 (WIN32: 2 ERROR_FILE_NOT_FOUND)", winError(err)))
		}
		var out []byte
		verb := "decode"
		switch {
		case has("encode"):
			verb = "encode"
			e := base64.StdEncoding.EncodeToString(b[:min(len(b), maxDiskBytes/2)])
			var sb strings.Builder
			sb.WriteString("-----BEGIN CERTIFICATE-----\r\n")
			for ; len(e) > 64; e = e[64:] {
				sb.WriteString(e[:64] + "\r\n")
			}
			sb.WriteString(e + "\r\n-----END CERTIFICATE-----\r\n")
			out = []byte(sb.String())
		case has("decodehex"):
			verb = "decodehex"
			out, err = hex.DecodeString(strings.Join(strings.Fields(string(b)), ""))
		default:
			var sb strings.Builder
			for _, l := range strings.Split(string(b), "\n") {
				if l = strings.TrimSpace(l); !strings.HasPrefix(l, "-----") {
					sb.WriteString(l)
				}
			}
			out, err = base64.StdEncoding.DecodeString(sb.String())
		}
		if err != nil {
			return c.fail(fmt.Sprintf(failed, verb, "0x8007000d (WIN32: 13 ERROR_INVALID_DATA)", "The data is invalid."))
		}
		p, err := c.disk.Write(c.path(rest[1]), out, false)
		if err != nil {
			return c.fail(fmt.Sprintf(failed, verb, "0x80070003 (WIN32: 3 ERROR_PATH_NOT_FOUND)", winError(err)))
		}
		c.wroteFile(p, "certutil "+verb)
		c.print(fmt.Sprintf("Input Length = %d\nOutput Length = %d\nCertUtil: -%s command completed successfully.\n", len(b), len(out), verb))
		return 0
	}
	c.print("CertUtil: -dump command completed successfully.\n")
	return 0
}

func bitsAdmin(c *call) int {
	c.print("\nBITSADMIN version 3.0\nBITS administration utility.\n(C) Copyright Microsoft Corp.\n\n")
	link, file := "", ""
	for i, a := range c.args {
		if l := strings.ToLower(a); link == "" && (strings.HasPrefix(l, "http://") || strings.HasPrefix(l, "https://")) {
			link = a
			if i+1 < len(c.args) {
				file = c.args[i+1]
			}
		}
	}
	if link == "" {
		if len(c.args) > 0 && strings.EqualFold(c.args[0], "/create") {
			c.print("Created job {" + strings.ToUpper(c.m.Seed.UUID("win/bits")) + "}.\n")
		}
		return 0
	}
	b, _, err := c.download(link, "bitsadmin", file, "GET")
	if err == nil {
		if err = c.saveFile(file, b); err == nil {
			c.print("Transfer complete.\n")
			return 0
		}
	}
	code := "0x80072ee2"
	if errors.Is(err, errNoName) {
		code = "0x80072ee7"
	}
	return c.fail("Unable to complete transfer.\n\nERROR FILE:    " + link + " -> " + file + "\nERROR CODE:    " + code + "\nERROR CONTEXT: 0x00000005 - The error occurred while the remote file was being processed.\n")
}

// curl is the one Windows comes with.
func curl(c *call) int {
	link, out, method, upload := "", "", "", ""
	quiet, remote, head := false, false, false
	sent, fields, header := []byte(nil), (*form)(nil), http.Header{}
	read := func(name string) []byte {
		if c.tick(); len(sent) >= maxSent || fields != nil && fields.b.Len() >= maxSent {
			return nil // it has all that will be held of it
		}
		b, err := c.disk.Read(c.path(name))
		if err != nil {
			_ = c.fail("curl: cannot open '" + name + "'\n")
		}
		return b
	}
	for i := 0; i < len(c.args); i++ {
		a := c.args[i]
		val := func() string {
			if i+1 < len(c.args) {
				i++
				return c.args[i]
			}
			return ""
		}
		switch {
		case a == "--version" || a == "-V":
			c.print("curl 8.16.0 (Windows) libcurl/8.16.0 Schannel zlib/1.3.1 WinIDN\nRelease-Date: 2025-09-10\nProtocols: dict file ftp ftps http https imap imaps ipfs ipns mqtt pop3 pop3s smb smbs smtp smtps telnet tftp ws wss\nFeatures: alt-svc AsynchDNS HSTS HTTPS-proxy IDN IPv6 Kerberos Largefile libz NTLM SPNEGO SSL SSPI threadsafe Unicode UnixSockets\n")
			return 0
		case a == "-o" || a == "--output":
			out = val()
		case a == "-O" || a == "--remote-name":
			remote = true
		case a == "-X" || a == "--request":
			method = val()
		case a == "-d" || a == "--data" || strings.HasPrefix(a, "--data-"):
			v := val()
			b := []byte(v)
			if name, is := strings.CutPrefix(v, "@"); is && a != "--data-raw" {
				if b = read(name); a != "--data-binary" {
					b = []byte(strings.NewReplacer("\r", "", "\n", "").Replace(string(b)))
				}
			} else if k, x, ok := strings.Cut(v, "="); ok && a == "--data-urlencode" {
				b = []byte(k + "=" + url.QueryEscape(x))
			}
			if sent != nil {
				sent = append(sent, '&')
			}
			if sent = append(sent, b[:min(len(b), max(0, maxSent-len(sent)))]...); header.Get("Content-Type") == "" {
				header.Set("Content-Type", "application/x-www-form-urlencoded")
			}
		case a == "-F" || a == "--form" || a == "--form-string":
			if fields == nil {
				fields = newForm()
			}
			k, v, _ := strings.Cut(val(), "=")
			if name, is := strings.CutPrefix(v, "@"); is && a != "--form-string" {
				name, _, _ = strings.Cut(name, ";")
				name = strings.Trim(name, `"`)
				fields.file(k, name, read(name))
			} else {
				fields.field(k, v)
			}
		case a == "-T" || a == "--upload-file":
			name := val()
			if sent = read(name); method == "" {
				method = "PUT"
			}
			upload = path.Base(strings.ReplaceAll(name, `\`, "/"))
		case a == "-H" || a == "--header":
			if k, v, ok := strings.Cut(val(), ":"); ok {
				header.Set(strings.TrimSpace(k), strings.TrimSpace(v))
			}
		case a == "-A" || a == "-u" || a == "-e" || a == "-b" || a == "-x" || a == "-m" || a == "--connect-timeout":
			_ = val()
		case a == "--url":
			link = val()
		case a == "-I" || a == "--head":
			head = true
		case strings.HasPrefix(a, "-"):
			quiet = quiet || a == "--silent" || !strings.HasPrefix(a, "--") && strings.Contains(a, "s")
			if !strings.HasPrefix(a, "--") {
				if strings.HasSuffix(a, "o") {
					out = val()
				}
				remote = remote || strings.Contains(a, "O")
			}
		default:
			link = a
		}
	}
	if link == "" {
		return c.fail("curl: try 'curl --help' or 'curl --manual' for more information\n") + 1
	}
	if !strings.Contains(link, "://") {
		link = "http://" + link
	}
	u, err := url.Parse(link)
	if err != nil || u.Host == "" {
		return c.fail("curl: (3) URL rejected: Malformed input to a URL function\n") + 2
	}
	if remote && out == "" {
		out = path.Base(u.Path)
	}
	if upload != "" && strings.HasSuffix(link, "/") {
		link += url.PathEscape(upload)
	}
	if fields != nil {
		sent = fields.done(header)
	}
	if method == "" {
		method = map[bool]string{true: "POST", false: "GET"}[sent != nil]
	}
	at := time.Now()
	b, _, err := c.request(link, "curl", out, method, header, sent)
	if answered(err) {
		err = nil // it shows what the server says to it
	}
	if errors.Is(err, errNoName) {
		if quiet {
			return 6
		}
		return c.fail("curl: (6) Could not resolve host: "+u.Hostname()+"\n") + 5
	}
	if err != nil {
		if quiet {
			return 28
		}
		return c.fail(fmt.Sprintf("curl: (28) Failed to connect to %s port %s after %d ms: Could not connect to server\n", u.Hostname(), map[string]string{"http": "80", "https": "443"}[u.Scheme]+u.Port(), time.Since(at).Milliseconds())) + 27
	}
	if head {
		c.print(fmt.Sprintf("HTTP/1.1 200 OK\nContent-Length: %d\n\n", len(b)))
		return 0
	}
	if out == "" {
		_, _ = c.out.Write(b)
		return 0
	}
	if !quiet {
		_ = c.fail(fmt.Sprintf("  %% Total    %% Received %% Xferd  Average Speed   Time    Time     Time  Current\n                                 Dload  Upload   Total   Spent    Left  Speed\n100 %5d  100 %5d    0     0  %5d      0 --:--:-- --:--:-- --:--:-- %5d\n", len(b), len(b), len(b)*7, len(b)*7))
	}
	if err := c.saveFile(out, b); err != nil {
		return c.fail("curl: (23) Failure writing output to destination\n") + 22
	}
	return 0
}

// loader stands for the programs that fetch and run something named on their command line. It only records.
func loader(c *call) int {
	c.fetchAll(c.raw, c.name)
	low := lower(c.raw)
	if c.name == "rundll32" && strings.Contains(low, "comsvcs") {
		c.miniDump()
	}
	if c.name == "mshta" || strings.Contains(low, "javascript:") || strings.Contains(low, "vbscript:") {
		c.scriptEvent(strings.TrimSpace(c.raw), c.name, "")
	}
	return 0
}

func script(c *call) int {
	_, rest := flags(c.args)
	if len(rest) == 0 {
		return c.fail("Microsoft (R) Windows Script Host Version 5.812\nCopyright (C) Microsoft Corporation. All rights reserved.\n\nUsage: CScript scriptname.extension [option...] [arguments...]\n")
	}
	i, ok := c.which(rest[0], []string{""})
	if !ok {
		return c.fail("Input Error: Can not find script file \"" + c.path(rest[0]) + "\".\n")
	}
	if c.name == "cscript" && !strings.Contains(strings.ToLower(c.raw), "/nologo") {
		c.print("Microsoft (R) Windows Script Host Version 5.812\nCopyright (C) Microsoft Corporation. All rights reserved.\n\n")
	}
	return c.runFile(i)
}

// ftp reads a script of commands, which is how droppers use it, and records what it would fetch.
func ftp(c *call) int {
	host, file := "", ""
	for _, a := range c.args {
		if v, ok := strings.CutPrefix(lower(a), "-s:"); ok {
			file = a[len(a)-len(v):]
		} else if a != "" && a[0] != '-' {
			host = a
		}
	}
	in := c.in
	if file != "" {
		b, err := c.disk.Read(c.path(file))
		if err != nil {
			return c.fail("Error opening script file " + file + ".\n")
		}
		in = strings.NewReader(string(b))
	}
	r := &call{frame: c.frame, stdio: stdio{in, c.out, c.err}}
	user := ""
	for {
		c.tick()
		c.print("ftp> ")
		l, err := readLine(r)
		w := strings.Fields(l)
		if err != nil && len(w) == 0 {
			return 0
		}
		if len(w) == 0 {
			continue
		}
		w = append(w, "")
		switch strings.ToLower(w[0]) {
		case "open":
			host = w[1]
		case "user":
			user = w[1]
		case "get", "recv", "mget":
			_, _, _ = c.download("ftp://"+user+"@"+host+"/"+w[1], "ftp", w[len(w)-2], "GET")
			c.print("Not connected.\n")
		case "put", "send", "mput":
			if err := c.put(host, w[1]); err != nil {
				c.print(w[1] + ": File not found\n")
				continue
			}
			c.print("Not connected.\n")
		case "bye", "quit":
			return 0
		}
	}
}

func netSh(c *call) int {
	a := strings.ToLower(strings.Join(c.args, " "))
	switch {
	case strings.Contains(a, "show") && strings.Contains(a, "profile"):
		if strings.HasPrefix(a, "wlan") {
			return c.fail("The Wireless AutoConfig Service (wlansvc) is not running.\n")
		}
		state := map[bool]string{true: "ON", false: "OFF"}[c.h.firewallOn()]
		for _, p := range []string{"Domain", "Private", "Public"} {
			c.print("\n" + p + " Profile Settings: \n----------------------------------------------------------------------\nState                                 " + state + "\nFirewall Policy                       BlockInbound,AllowOutbound\nLocalFirewallRules                    N/A (GPO-store only)\nLocalConSecRules                      N/A (GPO-store only)\nInboundUserNotification               Disable\nRemoteManagement                      Disable\nUnicastResponseToMulticast            Enable\n")
		}
		c.print("Ok.\n\n")
	case strings.Contains(a, "state off") || strings.Contains(a, "opmode disable") || strings.Contains(a, "opmode mode=disable"):
		c.h.setFirewall(false)
		c.sess.Tag("defence-evasion")
		c.print("Ok.\n\n")
	case strings.Contains(a, "state on"):
		c.h.setFirewall(true)
		c.print("Ok.\n\n")
	case strings.HasPrefix(a, "interface portproxy add"):
		c.log(event.Event{Kind: event.Forward, Data: map[string]any{"target": strings.Join(c.args, " "), "type": "netsh portproxy"}})
		c.print("\n")
	case strings.HasPrefix(a, "interface portproxy"), a == "":
		c.print("\n")
	case strings.HasPrefix(a, "winhttp show proxy"):
		c.print("\nCurrent WinHTTP proxy settings:\n\n    Direct access (no proxy server).\n\n")
	case strings.Contains(a, "firewall add") || strings.Contains(a, "firewall delete"):
		if strings.Contains(a, "delete") {
			c.print("\nDeleted 1 rule(s).\n")
		}
		c.print("Ok.\n\n")
	case strings.Contains(a, "firewall show rule"):
		c.print("\nRule Name:                            Remote Desktop - User Mode (TCP-In)\n----------------------------------------------------------------------\nEnabled:                              Yes\nDirection:                            In\nProfiles:                             Domain,Private,Public\nGrouping:                             Remote Desktop\nLocalIP:                              Any\nRemoteIP:                             Any\nProtocol:                             TCP\nLocalPort:                            3389\nRemotePort:                           Any\nEdge traversal:                       No\nAction:                               Allow\nOk.\n\n")
	case strings.HasPrefix(a, "interface ip") || strings.HasPrefix(a, "interface ipv4 show"):
		c.print("\nConfiguration for interface \"Ethernet\"\n    DHCP enabled:                         No\n    IP Address:                           " + c.m.WinIP.String() + "\n    Subnet Prefix:                        " + netip.PrefixFrom(c.m.WinIP, 24).Masked().String() + " (mask 255.255.255.0)\n    Default Gateway:                      " + c.m.Gateway.String() + "\n    Gateway Metric:                       256\n    InterfaceMetric:                      15\n\n")
	default:
		return c.fail("The following command was not found: " + strings.Join(c.args, " ") + ".\n")
	}
	return 0
}

func (h *host) firewallOn() bool    { h.mu.Lock(); defer h.mu.Unlock(); return h.firewall }
func (h *host) setFirewall(on bool) { h.mu.Lock(); h.firewall = on; h.mu.Unlock() }
