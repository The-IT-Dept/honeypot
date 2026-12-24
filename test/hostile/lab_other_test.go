//go:build !linux

package hostile

import (
	"errors"
	"net/netip"
)

func addresses(int) ([]netip.Addr, error) {
	return nil, errors.New("only on Linux, with CAP_NET_ADMIN")
}
