package unix

import (
	"encoding/binary"
	"encoding/hex"
	"math/bits"
	"net/netip"
	"strconv"
	"strings"
)

// Interface is one of the machine's network interfaces.
type Interface struct {
	Addrs []netip.Prefix
	MTU   int
	MAC   []byte
}

// Interface finds one by its name, from what /sys and /proc say of it.
func (p *Proc) Interface(name string) (x Interface) {
	text := func(file string) string {
		b, _ := p.FS().ReadFile("/sys/class/net/" + name + "/" + file)
		return strings.TrimSpace(string(b))
	}
	x.MTU, _ = strconv.Atoi(text("mtu"))
	x.MAC, _ = hex.DecodeString(strings.ReplaceAll(text("address"), ":", ""))
	if name == "lo" {
		x.Addrs = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/8"), netip.MustParsePrefix("::1/128")}
		return x
	}
	b, _ := p.FS().ReadFile("/proc/net/route")
	me := p.Self(netip.MustParseAddr("8.8.8.8")).Unmap()
	size, main := 24, false
	for l := range strings.Lines(string(b)) {
		f := strings.Fields(l)
		if len(f) < 8 || f[0] != name {
			continue
		}
		at, err := strconv.ParseUint(f[1], 16, 32)
		mask, bad := strconv.ParseUint(f[7], 16, 32)
		if err != nil || bad != nil {
			continue
		}
		if at == 0 {
			main = true
		} else if me.Is4() {
			b := me.As4()
			if uint64(binary.LittleEndian.Uint32(b[:]))&mask == at {
				size, main = bits.OnesCount64(mask), true
			}
		}
	}
	if main && me.IsValid() {
		x.Addrs = []netip.Prefix{netip.PrefixFrom(me, size)}
	}
	return x
}
