//go:build !linux

package hostile

import "net/netip"

func addresses(int) ([]netip.Addr, error) { return nil, errNoAddresses }
