package main

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"syscall"

	"github.com/the-it-dept/honeypot/internal/admin"
	"github.com/the-it-dept/honeypot/internal/config"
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
	at := map[string]string{}
	has := map[string]bool{}
	names := false // whether anybody can ask the name server
	for _, l := range cfg.Listeners {
		has[l.Service] = true
		_, port, err := net.SplitHostPort(l.Addr)
		if err != nil {
			continue // build says so
		}
		if l.Service == "dns" && l.Proto != "tcp" {
			names = true
		}
		for _, proto := range []string{"tcp", "udp"} {
			if l.Proto != proto && l.Proto != "both" || port == "0" {
				continue
			}
			if other, taken := at[proto+l.Addr]; taken {
				fail("%s and %s are both on %s %s", other, l.Service, proto, l.Addr)
			}
			at[proto+l.Addr] = l.Service
		}
		if n, err := strconv.Atoi(port); err == nil && p != nil && l.Proto != "udp" && n >= p.first && n <= p.last {
			fail("passive_ports: %s has port %d, on which %s listens", cfg.PassivePorts, n, l.Service)
		}
	}
	if has["ftp"] && p == nil {
		warn("there are no passive_ports, so FTP refuses every listing and transfer")
	}

	switch a := cfg.PublicIP.Unmap(); {
	case !a.IsValid() && len(cfg.Zones) > 0 && has["dns"]:
		fail("zones: the name server has no address to answer with until public_ip is set")
	case !a.IsValid():
		warn("public_ip is not set: pages and banners name a private address, and the DNS service answers with none")
	case !public(a):
		warn("public_ip: %s cannot be reached from the internet", a)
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
	}
	if err := writable(cfg.StateDir); err != nil {
		fail("state_dir: %w", err)
	}
	return p, warnings, errors.Join(errs...)
}

// shared is the range that providers put many customers behind one address with.
var shared = netip.MustParsePrefix("100.64.0.0/10")

func public(a netip.Addr) bool { return a.IsGlobalUnicast() && !a.IsPrivate() && !shared.Contains(a) }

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
