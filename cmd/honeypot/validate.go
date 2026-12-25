package main

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/the-it-dept/honeypot/internal/admin"
	"github.com/the-it-dept/honeypot/internal/config"
	"github.com/the-it-dept/honeypot/internal/fetch"
	"github.com/the-it-dept/honeypot/internal/world/bmc"
)

// validate finds what is wrong with a configuration as a whole, which no part of it shows alone. Both run and check go
// by it, so what check passes will run. A warning is about what works and may not be meant.
func validate(cfg *config.Config) (p *passive, warnings []string, err error) {
	var errs []error
	fail := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	warn := func(format string, a ...any) { warnings = append(warnings, fmt.Sprintf(format, a...)) }

	if len(cfg.Listeners) == 0 {
		fail("the configuration has no listeners")
	}
	if cfg.Admin.Addr != "" {
		if err := admin.Check(cfg.Admin.Addr, cfg.Admin.Token); err != nil {
			errs = append(errs, err)
		}
	}
	if p, err = newPassive(cfg.PassivePorts); err != nil {
		errs = append(errs, err)
	}
	if a, b, err := portRange("visitor_ports", cfg.VisitorPorts, "8000-8999"); err != nil {
		errs = append(errs, err)
	} else if a > 0 && p != nil && a <= p.last && p.first <= b {
		fail("visitor_ports and passive_ports have ports in common")
	}
	has := map[string]bool{}
	names, asked := false, map[uint16]string{} // whether anybody can ask the name server, and what listens on each TCP port
	var sockets []socket
	open := func(who, proto, addr string) {
		at, err := address(addr)
		if err != nil || at.Port() == 0 {
			return // build says what is wrong
		}
		x := socket{who, proto, at}
		for _, y := range sockets {
			if y.clashes(x) {
				fail("%s and %s are both on %s %s", y.who, who, proto, addr)
			}
		}
		sockets = append(sockets, x)
		if n := int(at.Port()); p != nil && proto == "tcp" && n >= p.first && n <= p.last {
			fail("passive_ports: %s has port %d, on which %s listens", cfg.PassivePorts, n, who)
		}
	}
	if cfg.Admin.Addr != "" {
		open("the dashboard", "tcp", cfg.Admin.Addr)
	}
	for _, l := range cfg.Listeners {
		has[l.Service] = true
		if l.Proto != "udp" {
			open(l.Service, "tcp", l.Addr)
			if at, err := address(l.Addr); err == nil {
				asked[at.Port()] = l.Service
			}
		}
		if l.Proto != "tcp" {
			open(l.Service, "udp", l.Addr)
			names = names || l.Service == "dns"
		}
	}
	if has["ftp"] && p == nil {
		warn("there are no passive_ports, so FTP refuses every listing and transfer")
	}
	if n := len(cfg.Seed); n > 0 && n < 20 {
		warn("seed: %d characters can be guessed, and whoever does knows every name, key and serial number of this machine: leave it empty, or take the output of: openssl rand -hex 32", n)
	}

	switch a := cfg.PublicIP.Unmap(); {
	case !a.IsValid() && len(cfg.Zones) > 0 && has["dns"]:
		fail("zones: the name server has no address to answer with until public_ip is set")
	case !a.IsValid():
		warn("public_ip is not set: pages and banners name a private address, and the DNS service answers with none")
	case !fetch.Public(a):
		warn("public_ip: %s cannot be reached from the internet: write the address that others reach this machine at", a)
	}
	if a := cfg.PublicIPv6; a.IsValid() && !fetch.Public(a) {
		warn("public_ipv6: %s cannot be reached from the internet, and a certificate authority that tries it first gives up there", a)
	}
	switch wild := cfg.ACME.Wildcard; {
	case wild && !cfg.ACME.Enabled:
		warn("acme: wildcard does nothing unless enabled is true")
	case wild && len(cfg.Zones) == 0:
		fail("acme: wildcard needs a domain in zones")
	case wild && !names:
		fail("acme: the proof for a wildcard is given by the dns service, and none listens on UDP")
	case cfg.ACME.Enabled && len(cfg.Zones) == 0:
		fail("acme: certificates are only made for names in zones, and there are none")
	case len(cfg.Zones) > 0 && !names:
		warn("zones: no dns service listens on UDP, so somebody else must answer for %s, with this address for every name", cfg.Zones[0])
	case len(cfg.Zones) > 0 && !slices.ContainsFunc(sockets, func(x socket) bool { return x.who == "dns" && x.proto == "udp" && x.at.Port() == 53 }):
		warn("zones: resolvers and certificate authorities ask port 53, where no dns service listens: something in front has to send it here")
	}
	if cfg.ACME.Enabled && !cfg.ACME.Wildcard && cfg.ACME.PerHost == 0 {
		warn("acme: nothing asks for a certificate: set wildcard, or per_host_daily")
	}
	if cfg.ACME.Enabled && cfg.ACME.PerHost > 0 && asked[80] != "http" && asked[443] != "https" {
		warn("acme: per_host_daily: the authority looks for the proof on port 80 or 443, and neither http nor https listens there")
	}
	if err := writable(cfg.StateDir); err != nil {
		fail("state_dir: %w", err)
	}
	return p, warnings, errors.Join(errs...)
}

// socket is one address that something listens on.
type socket struct {
	who, proto string
	at         netip.AddrPort
}

// clashes reports whether the two cannot be open at once: an address for all of the machine's takes the port of each.
func (s socket) clashes(o socket) bool {
	a, b := s.at.Addr(), o.at.Addr()
	return s.proto == o.proto && s.at.Port() == o.at.Port() && (a == b || a.IsUnspecified() || b.IsUnspecified())
}

// address reads ":22", "198.51.100.7:22", "[2001:db8::1]:22" or "localhost:22". No name but the last is taken: a resolver
// would decide where the honeypot listens.
func address(s string) (netip.AddrPort, error) {
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return netip.AddrPort{}, err
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("address %s: %q is not a port from 0 to 65535", s, port)
	}
	switch host {
	case "":
		return netip.AddrPortFrom(netip.IPv6Unspecified(), uint16(n)), nil
	case "localhost":
		host = "127.0.0.1"
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("address %s: %q is not the address of a network card, nor empty for all of them", s, host)
	}
	return netip.AddrPortFrom(a.Unmap(), uint16(n)), nil
}

// writable reports why the state directory cannot be written, or made. It changes nothing.
func writable(dir string) error {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	for at := dir; ; at = filepath.Dir(at) {
		i, err := os.Stat(at)
		switch {
		case errors.Is(err, os.ErrNotExist) && at != filepath.Dir(at):
			continue
		case err != nil:
			return err
		case !i.IsDir():
			return fmt.Errorf("%s is not a directory", at)
		}
		const write, enter = 2, 1
		if err := syscall.Access(at, write|enter); err != nil {
			if at != dir {
				return fmt.Errorf("%s is not there, and cannot be made in %s: %w", dir, at, err)
			}
			return fmt.Errorf("%s: %w", dir, err)
		}
		return nil
	}
}

// inUse says what to do about ports that something has already. When that is all of them, it is this honeypot.
func inUse(err error, listeners int) error {
	n := 0
	var count func(error)
	count = func(e error) {
		if l, ok := e.(interface{ Unwrap() []error }); ok {
			for _, x := range l.Unwrap() {
				count(x)
			}
		} else if errors.Is(e, syscall.EADDRINUSE) {
			n++
		}
	}
	count(err)
	switch {
	case n == 0:
		return err
	case n >= listeners:
		return errors.New("every port is taken, so the honeypot is running: check with -bind=false, which looks at all but the ports")
	}
	return fmt.Errorf("%w\nsudo ss -tulpn shows what has those ports", err)
}

// busy warns of passive ports that something else has, which will want them back after a restart.
func busy(p *passive) []string {
	if p == nil {
		return nil
	}
	return held("passive_ports", "FTP", p.host, p.first, p.last)
}

// held is busy for a range that goes by a name, of which who may take one.
func held(name, who, host string, first, last int) []string {
	var l []string
	for n := first; n <= last; n++ {
		x, err := net.Listen("tcp", net.JoinHostPort(host, strconv.Itoa(n)))
		if err == nil {
			_ = x.Close()
		} else if errors.Is(err, syscall.EADDRINUSE) {
			l = append(l, strconv.Itoa(n))
		}
	}
	if len(l) == 0 {
		return nil
	}
	return []string{fmt.Sprintf("%s: something listens on %s: if that is your own SSH, %s may take its port while it restarts, so choose another range", name, strings.Join(l[:min(5, len(l))], ", "), who)}
}

// absent warns of an IPv6 address that this machine does not have. Nobody translates those, as is usual with IPv4.
func absent(a netip.Addr) []string {
	l, err := net.InterfaceAddrs()
	if err != nil || !a.IsValid() {
		return nil
	}
	for _, x := range l {
		if p, err := netip.ParsePrefix(x.String()); err == nil && p.Addr() == a {
			return nil
		}
	}
	return []string{fmt.Sprintf("public_ipv6: this machine has no address %s. In a container that may be right; elsewhere DNS would lead there in vain, and certificates would fail", a)}
}

// foreign lists what in the state directory belongs to somebody else than the directory itself, as a file does that was
// put back by hand.
func foreign(dir string) (out []string) {
	owner := func(i os.FileInfo, err error) (uint32, bool) {
		if err != nil {
			return 0, false
		}
		s, ok := i.Sys().(*syscall.Stat_t)
		if !ok {
			return 0, false
		}
		return s.Uid, true
	}
	all, ok := owner(os.Stat(dir))
	l, _ := os.ReadDir(dir)
	for _, f := range l {
		if o, known := owner(f.Info()); ok && known && o != all {
			out = append(out, f.Name())
		}
	}
	return out
}

// optionsOf are the options each service has, with what they may be where that is a choice of a few. Many a service
// hands its options on without a look, and a mistake in one would go unnoticed until somebody wonders why it does nothing.
var optionsOf = func() map[string]map[string][]string {
	onOff, tls := []string{"true", "false"}, map[string][]string{"tls": {"auto", "implicit"}}
	proxy := map[string][]string{"targets": {"answer", "refuse"}}
	return map[string]map[string][]string{
		"ssh": {"persona": {"auto", "linux", "windows"}, "keyboard": onOff}, "telnet": {"persona": {"linux", "router"}},
		"dns": {"any": onOff, "name_servers": nil, "public_ipv6": nil}, "vault": {"sealed": onOff}, "bmc": {"make": bmc.Makes}, "eapi": {"switch": {"1", "2"}}, "ipmi": {"make": bmc.Makes}, "minio": {"console": onOff}, "redis": {"auth": {"open", "password"}},
		"smb": {"smb1": onOff}, "rdp": {"security": {"tls", "nla"}}, "winrm": {"tls": onOff}, "mssql": {"encryption": {"optional", "off"}},
		"ldap": tls, "smtp": tls, "pop3": tls, "imap": tls, "sip": tls, "mqtt": tls, "socks5": proxy, "http-proxy": proxy,
	}
}()

func checkOptions(l config.Listener) error {
	var errs []error
	for _, k := range slices.Sorted(maps.Keys(l.Options)) {
		choices, ok := optionsOf[l.Service][k]
		switch has := slices.Sorted(maps.Keys(optionsOf[l.Service])); {
		case !ok && len(has) == 0:
			errs = append(errs, fmt.Errorf("option %s: it has no options", k))
		case !ok:
			errs = append(errs, fmt.Errorf("option %s: is none of its options, which are %s", k, strings.Join(has, ", ")))
		case choices != nil && !slices.Contains(choices, l.Options[k]):
			errs = append(errs, fmt.Errorf("option %s: %q is not one of %s", k, l.Options[k], strings.Join(choices, ", ")))
		}
	}
	return errors.Join(errs...)
}
