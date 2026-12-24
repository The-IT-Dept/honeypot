package hostile

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"syscall"
)

// addresses gives this box n more addresses in its own network.
func addresses(n int) ([]netip.Addr, error) {
	i, err := net.InterfaceByName("eth0")
	if err != nil {
		return nil, err
	}
	l, err := i.Addrs()
	if err != nil || len(l) == 0 {
		return nil, fmt.Errorf("eth0 has no address: %w", err)
	}
	p := netip.MustParsePrefix(l[0].String())
	base := p.Masked().Addr().As4()
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW, syscall.NETLINK_ROUTE)
	if err != nil {
		return nil, err
	}
	defer syscall.Close(fd)
	var out []netip.Addr
	for k := range n {
		x := base
		binary.BigEndian.PutUint32(x[:], binary.BigEndian.Uint32(base[:])+uint32(1024+k))
		a := netip.AddrFrom4(x)
		if !p.Contains(a) {
			return nil, fmt.Errorf("%s has no room for %d addresses", p, n)
		}
		ne := binary.NativeEndian
		m := make([]byte, 16, 40)
		ne.PutUint16(m[4:], syscall.RTM_NEWADDR)
		ne.PutUint16(m[6:], syscall.NLM_F_REQUEST|syscall.NLM_F_CREATE|syscall.NLM_F_REPLACE|syscall.NLM_F_ACK)
		m = append(m, syscall.AF_INET, byte(p.Bits()), 0, 0)
		m = ne.AppendUint32(m, uint32(i.Index))
		for _, t := range []uint16{syscall.IFA_LOCAL, syscall.IFA_ADDRESS} {
			m = ne.AppendUint16(m, 8)
			m = ne.AppendUint16(m, t)
			m = append(m, x[:]...)
		}
		ne.PutUint32(m, uint32(len(m)))
		if err := syscall.Sendto(fd, m, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
			return nil, err
		}
		b := make([]byte, 4096)
		r, _, err := syscall.Recvfrom(fd, b, 0)
		if err != nil {
			return nil, err
		}
		if r >= 20 && ne.Uint16(b[4:]) == syscall.NLMSG_ERROR {
			if e := -int32(ne.Uint32(b[16:])); e != 0 {
				return nil, syscall.Errno(e)
			}
		}
		out = append(out, a)
	}
	return out, nil
}
