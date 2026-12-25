package ipmi

import (
	"fmt"
	"math"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world/bmc"
)

// names are the commands by their function and number.
var names = map[uint16]string{
	0x0000: "get chassis capabilities", 0x0001: "get chassis status", 0x0002: "chassis control", 0x0004: "chassis identify", 0x0006: "set power restore policy", 0x0007: "get system restart cause", 0x0008: "set boot options", 0x0009: "get boot options", 0x000f: "get power-on hours",
	0x0427: "get sensor thresholds", 0x042d: "get sensor reading",
	0x0601: "get device ID", 0x0602: "cold reset", 0x0603: "warm reset", 0x0604: "get self test results", 0x0637: "get system GUID", 0x0638: "get channel authentication capabilities", 0x0639: "get session challenge", 0x063a: "activate session", 0x063b: "set session privilege", 0x063c: "close session", 0x063d: "get session info",
	0x0640: "set channel access", 0x0641: "get channel access", 0x0642: "get channel info", 0x0643: "set user access", 0x0644: "get user access", 0x0645: "set user name", 0x0646: "get user name", 0x0647: "set user password", 0x0648: "activate payload", 0x0649: "deactivate payload", 0x064a: "get payload activation status", 0x064b: "get payload instance info", 0x064c: "set user payload access", 0x064d: "get user payload access", 0x0654: "get channel cipher suites",
	0x0a10: "get FRU inventory info", 0x0a11: "read FRU data", 0x0a20: "get SDR repository info", 0x0a22: "reserve SDR repository", 0x0a23: "get SDR", 0x0a40: "get SEL info", 0x0a42: "reserve SEL", 0x0a43: "get SEL entry", 0x0a47: "clear SEL", 0x0a48: "get SEL time",
	0x0c01: "set LAN configuration", 0x0c02: "get LAN configuration", 0x0c21: "set SOL configuration", 0x0c22: "get SOL configuration", 0x2c00: "get PICMG properties", 0x2c01: "get DCMI capabilities", 0x2c02: "get power reading",
}

// What a command comes to.
const (
	unknown  = 0xc1
	short    = 0xc7
	outside  = 0xc9
	absent   = 0xcb
	badField = 0xcc
	denied   = 0xd4
	notNow   = 0xd5
)

// quiet are the questions that a client asks for every line it prints. They are not worth a record each.
func quiet(fn, cmd byte) bool {
	switch uint16(fn)<<8 | uint16(cmd) {
	case 0x0427, 0x042d, 0x0a11, 0x0a23, 0x0a43, 0x0644, 0x0646, 0x0c02, 0x0c22, 0x2c00, 0x0601, 0x064a:
		return true
	}
	return false
}

// do answers a command of a session with a status and what comes after it.
func (s *service) do(p *svc.Packet, x *session, fn, cmd byte, d []byte) []byte {
	c := s.see(p)
	arg := func(i int) byte {
		if i < len(d) {
			return d[i]
		}
		return 0
	}
	say := func(more ...any) { wire.Command(p.Sess, describe(fn, cmd), append([]any{"user", x.user}, more...)...) }
	if !quiet(fn, cmd) {
		say("data", d)
	}
	admin := x.level >= 4
	switch code := uint16(fn)<<8 | uint16(cmd); code {
	case 0x0000:
		return []byte{0, 0, 0x20, 0x20, 0x20, 0x20, 0x20}
	case 0x0001:
		b := byte(0x40) // comes back as it was after a power cut: always on
		if c.Powered() {
			b |= 1
		}
		return []byte{0, b, 0, 0x40, 0x70}
	case 0x0002:
		order := map[byte]string{0: bmc.Off, 1: bmc.On, 2: bmc.Cycle, 3: bmc.Reset, 5: bmc.Soft}[arg(0)&15]
		switch {
		case len(d) < 1:
			return []byte{short}
		case x.level < 3:
			return []byte{denied}
		case order == "":
			return []byte{0}
		case !c.Powered() && order != bmc.On:
			return []byte{notNow}
		}
		p.Sess.Log(event.Event{Kind: "system.power", Command: "power " + order, User: x.user, Host: c.Host, Data: map[string]any{"via": "ipmi"}})
		c.Power(order)
		return []byte{0}
	case 0x0004, 0x0006:
		return []byte{0}
	case 0x0007:
		return []byte{0, 6, 1}
	case 0x0008:
		if arg(0)&0x7f == 5 && len(d) > 2 {
			to, once := map[byte]string{0: "None", 1: "Pxe", 2: "Hdd", 3: "Hdd", 5: "Cd", 6: "BiosSetup", 8: "Cd", 15: "Usb"}[d[2]>>2&15], "Once"
			if d[1]&0x40 != 0 {
				once = "Continuous"
			}
			c.Change(func(s *bmc.State) {
				s.Boot = bmc.Boot{Target: to, Enabled: once, Mode: "UEFI"}
				s.Mark("boot/flags", fmt.Sprintf("%02x%02x", d[1], d[2]))
			})
		}
		return []byte{0}
	case 0x0009:
		if arg(0)&0x7f == 5 {
			var a, b byte
			_, _ = fmt.Sscanf(c.State().Marks["boot/flags"], "%02x%02x", &a, &b)
			return []byte{0, 1, 5, a, b, 0, 0, 0}
		}
		return []byte{0, 1, arg(0) & 0x7f, 0}
	case 0x000f:
		h := uint32(time.Since(s.u.Booted(s.d.Machine)).Hours())
		return append([]byte{0, 60}, le.AppendUint32(nil, h)...)
	case 0x042d, 0x0427:
		return s.reading(c, cmd == 0x27, arg(0))
	case 0x0601:
		return append([]byte{0}, s.device()...)
	case 0x0602, 0x0603:
		if !admin {
			return []byte{denied}
		}
		c.Change(func(s *bmc.State) { s.Sessions, s.Reset = nil, time.Now().Unix() })
		return []byte{0}
	case 0x0604:
		return []byte{0, 0x55, 0}
	case 0x0637:
		return append([]byte{0}, s.guid()...)
	case 0x0638:
		return append([]byte{0}, capabilities...)
	case 0x063a: // only version 1.5 has it, and to have come here is to be in
		return append(le.AppendUint32([]byte{0, 4}, x.own), 1, 0, 0, 0, 4)
	case 0x063b:
		if arg(0) > 4 {
			return []byte{0x81}
		}
		if arg(0) != 0 {
			x.level = arg(0)
		}
		return []byte{0, x.level}
	case 0x063c:
		s.drop(x)
		return []byte{0}
	case 0x063d:
		return []byte{0, 1, 0x20, 1}
	case 0x0640:
		return []byte{0}
	case 0x0641:
		if ch := arg(0) & 15; ch != 1 && ch != 8 && ch != 14 {
			return []byte{badField}
		}
		return []byte{0, 0x22, 4}
	case 0x0642:
		switch arg(0) & 15 {
		case 1, 8, 14:
			return []byte{0, 1, 4, 1, 0x82, 0xf2, 0x1b, 0, 0, 0}
		case 15:
			return []byte{0, 15, 5, 1, 0, 0xf2, 0x1b, 0, 0xff, 0xff}
		}
		return []byte{badField}
	case 0x0643, 0x0644, 0x0645, 0x0646, 0x0647:
		return s.users(p, x, c, cmd, d)
	case 0x0648:
		if arg(0)&0x3f != 1 {
			return []byte{0x82}
		}
		if x.talks() {
			return []byte{0x80} // it is in use
		}
		if p.Send == nil || !s.starts(p, x) {
			return []byte{0x81}
		}
		return []byte{0, 0, 0, 0, 0, 0xdc, 0, 0xdc, 0, 0x6f, 2, 0xff, 0xff}
	case 0x0649:
		if !x.talks() {
			return []byte{0x80}
		}
		x.ends()
		return []byte{0}
	case 0x064a:
		on := byte(0)
		if x.talks() {
			on = 1
		}
		return []byte{0, 1, on, 0}
	case 0x064b:
		return []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	case 0x064c:
		return []byte{0}
	case 0x064d:
		return []byte{0, 2, 0, 0, 0}
	case 0x0654:
		return append([]byte{0}, s.suites(arg(2))...)
	case 0x0a10:
		return append(le.AppendUint16([]byte{0}, uint16(len(s.fru()))), 0) //nolint:gosec // a few hundred
	case 0x0a11:
		b := s.fru()
		at, n := int(arg(1))|int(arg(2))<<8, int(arg(3))
		if at >= len(b) {
			return []byte{outside}
		}
		b = b[at:min(at+n, len(b))]
		return append([]byte{0, byte(len(b))}, b...)
	case 0x0a20:
		return append(append([]byte{0, 0x51}, byte(len(c.Sensors(time.Now()))), 0, 0xff, 0xff), 0, 0, 0, 0, 0, 0, 0, 0, 0x02)
	case 0x0a22, 0x0a42:
		return []byte{0, 1, 0}
	case 0x0a23:
		return s.record(c, d)
	case 0x0a40:
		l := c.Log()
		last := uint32(0)
		if len(l) > 0 {
			last = uint32(l[len(l)-1].At) //nolint:gosec // a time
		}
		b := append([]byte{0, 0x51, byte(len(l)), 0}, 0xf0, 0x3f)
		return append(append(append(b, le.AppendUint32(nil, last)...), le.AppendUint32(nil, uint32(c.State().Cleared))...), 0x02) //nolint:gosec // a time
	case 0x0a43:
		return entry(c.Log(), int(arg(2))|int(arg(3))<<8)
	case 0x0a47:
		if arg(5) == 0xaa {
			c.Change(func(s *bmc.State) { s.Log, s.Cleared = nil, time.Now().Unix() })
		}
		return []byte{0, 1}
	case 0x0a48:
		return append([]byte{0}, le.AppendUint32(nil, uint32(time.Now().Unix()))...) //nolint:gosec // a time
	case 0x0c01, 0x0c21:
		if !admin {
			return []byte{denied}
		}
		if len(d) > 2 {
			c.Change(func(s *bmc.State) { s.Mark(fmt.Sprintf("lan/%d", d[1]), string(d[2:])) })
		}
		return []byte{0}
	case 0x0c02:
		return s.lan(arg(1))
	case 0x0c22:
		if b := map[byte][]byte{0: {0}, 1: {1}, 2: {4}, 3: {12, 0x60}, 4: {7, 50}, 5: {10}, 6: {10}, 7: {1}, 8: {0x6f, 2}}[arg(1)]; b != nil {
			return append([]byte{0, 0x11}, b...)
		}
		return []byte{0x80}
	case 0x2c02:
		w := uint16(bmc.Watts(c.Sensors(time.Now())))
		b := []byte{0, 0xdc}
		for range 4 {
			b = le.AppendUint16(b, w)
		}
		b = le.AppendUint32(b, uint32(time.Now().Unix())) //nolint:gosec // a time
		return append(le.AppendUint32(b, 1000), 0x40)
	}
	return []byte{unknown}
}

// device is what the controller says of itself: an NVIDIA one, or an ASPEED chip with the maker's number.
func (s *service) device() []byte {
	maker := map[string]uint32{bmc.NVIDIA: 5703, bmc.Dell: 674, bmc.HPE: 11, bmc.Supermicro: 10876, bmc.Lenovo: 19046}[s.u.Make]
	product := map[string]uint16{bmc.NVIDIA: 1, bmc.Dell: 256, bmc.HPE: 8192, bmc.Supermicro: 2390, bmc.Lenovo: 1129}[s.u.Make]
	var major, minor byte
	_, _ = fmt.Sscanf(s.u.Firmware, "%d.%d", &major, &minor)
	b := []byte{1, 0x81, major & 0x7f, minor/10<<4 | minor%10, 2, 0xbf, byte(maker), byte(maker >> 8), byte(maker >> 16)}
	return append(le.AppendUint16(b, product), 0, 0, 0, 0)
}

func privilege(role string) byte {
	return map[string]byte{"Administrator": 4, "Operator": 3, "ReadOnly": 2}[role]
}

// users is what a client sees and changes of the accounts. A new one takes three commands: a name, a password, and
// what it may do.
func (s *service) users(p *svc.Packet, x *session, c bmc.Controller, cmd byte, d []byte) []byte {
	at := 0
	if cmd == 0x43 || cmd == 0x44 {
		at = 1 // after the channel
	}
	if len(d) <= at {
		return []byte{short}
	}
	id := int(d[at] & 0x3f)
	if id < 1 || id > 16 {
		return []byte{badField}
	}
	var u bmc.User
	enabled := 0
	for _, v := range c.State().Users {
		if v.ID == id {
			u = v
		}
		enabled += 1 - int(b2(v.Off))
	}
	changed := func(action, pass string, more ...any) {
		e := event.Event{Kind: "persistence.account", User: u.Name, Password: pass, Host: c.Host, Data: map[string]any{"action": action, "via": "ipmi", "id": id, "by": x.user, "bmc": c.Make}}
		for i := 0; i+1 < len(more); i += 2 {
			e.Data[fmt.Sprint(more[i])] = more[i+1]
		}
		p.Sess.Log(e)
	}
	switch cmd {
	case 0x44:
		b := byte(0x0f)
		if u.ID != 0 {
			b = 0x30 | privilege(u.Role)
			if u.Off {
				b = privilege(u.Role)
			}
		}
		return []byte{0, 16, byte(enabled) | (1+b2(u.Off || u.ID == 0))<<6, 1, b}
	case 0x46:
		if u.ID == 0 && id > 1 {
			return []byte{badField}
		}
		return append([]byte{0}, pad(u.Name, 16)...)
	}
	if x.level < 4 {
		return []byte{denied}
	}
	switch cmd {
	case 0x45:
		if len(d) < 17 {
			return []byte{short}
		}
		u.Name = text(d[1:17])
		c.ChangeUser(id, func(v *bmc.User) { v.Name = u.Name })
		changed("name", "")
	case 0x47:
		if len(d) < 2 {
			return []byte{short}
		}
		pass := text(d[2:])
		switch d[1] & 3 {
		case 0, 1:
			c.ChangeUser(id, func(v *bmc.User) { v.Off = d[1]&3 == 0 })
			changed(map[bool]string{true: "enable", false: "disable"}[d[1]&3 == 1], "")
		case 2:
			c.SetPassword(id, pass)
			changed("password", pass)
		case 3: // is it this one?
			if want, _ := c.Secret(u.Name); want != pass {
				return []byte{0x80}
			}
		}
	case 0x43:
		if len(d) < 3 {
			return []byte{short}
		}
		role := bmc.Role(int(d[2] & 15))
		c.ChangeUser(id, func(v *bmc.User) { v.Role = role })
		changed("access", "", "role", role)
	}
	return []byte{0}
}

func b2(b bool) byte {
	if b {
		return 1
	}
	return 0
}

func pad(s string, n int) []byte { b := make([]byte, n); copy(b, s); return b }

func (s *service) lan(param byte) []byte {
	a := s.u.Addr.As4()
	var mac [6]byte
	_, _ = fmt.Sscanf(s.u.MAC, "%02x:%02x:%02x:%02x:%02x:%02x", &mac[0], &mac[1], &mac[2], &mac[3], &mac[4], &mac[5])
	community := map[string]string{bmc.NVIDIA: "AMI"}[s.u.Make]
	if community == "" {
		community = "public"
	}
	suites := []byte{0, 3, 17}
	privs := []byte{0, 0x44, 0, 0, 0, 0, 0, 0, 0}
	if s.zero {
		suites, privs = []byte{0, 0, 3, 17}, []byte{0, 0x44, 4, 0, 0, 0, 0, 0, 0}
	}
	v := map[byte][]byte{0: {0}, 1: {0x14}, 2: {0x14, 0x14, 0x14, 0x14, 0}, 3: a[:], 4: {1}, 5: mac[:], 6: {255, 255, 255, 0}, 7: {0x40, 0x40, 0x10}, 10: {0}, 12: {a[0], a[1], a[2], 1}, 13: make([]byte, 6), 14: {0, 0, 0, 0}, 15: make([]byte, 6),
		16: pad(community, 18), 20: {0, 0}, 21: {0}, 22: {byte(len(suites) - 1)}, 23: suites, 24: privs}[param]
	if v == nil {
		return []byte{0x80}
	}
	return append([]byte{0, 0x11}, v...)
}

// scale is how a reading fits a byte: so many units to one.
func scale(v bmc.Sensor) int {
	switch v.Kind {
	case bmc.Power:
		if v.Where == "SystemBoard" {
			return 63
		}
		return max(1, int(math.Ceil(v.Critical/250)))
	case bmc.Fan:
		return 80
	}
	return 1
}

func (s *service) reading(c bmc.Controller, limits bool, number byte) []byte {
	l := c.Sensors(time.Now())
	if int(number) < 1 || int(number) > len(l) {
		return []byte{absent}
	}
	v := l[number-1]
	by := func(x float64) byte { return byte(min(255, max(0, x/float64(scale(v))))) }
	if limits {
		mask := byte(0)
		if v.High > 0 {
			mask |= 8
		}
		if v.Critical > 0 {
			mask |= 16
		}
		return []byte{0, mask, 0, 0, 0, by(v.High), by(v.Critical), 0}
	}
	if v.Dead {
		return []byte{0, 0, 0xe0, 0xc0}
	}
	return []byte{0, by(v.Value), 0xc0, 0xc0}
}

// record is what describes a sensor, of which a client asks for a piece at a time.
func (s *service) record(c bmc.Controller, d []byte) []byte {
	if len(d) < 6 {
		return []byte{short}
	}
	l := c.Sensors(time.Now())
	id, at, n := int(d[2])|int(d[3])<<8, int(d[4]), int(d[5])
	if id == 0 {
		id = 1
	}
	if id > len(l) {
		return []byte{absent}
	}
	v := l[id-1]
	next := id + 1
	if id == len(l) {
		next = 0xffff
	}
	kind := map[string]byte{bmc.Temperature: 1, bmc.Voltage: 2, bmc.Fan: 4, bmc.Power: 0x0b}[v.Kind]
	unit := map[string]byte{bmc.Temperature: 1, bmc.Voltage: 4, bmc.Fan: 18, bmc.Power: 6}[v.Kind]
	entity := map[string]byte{"CPU": 3, "GPU": 11, "PowerSupply": 10, "Intake": 55}[v.Where]
	if entity == 0 {
		entity = 7
	}
	mask := byte(0)
	if v.High > 0 {
		mask |= 8
	}
	if v.Critical > 0 {
		mask |= 16
	}
	by := func(x float64) byte { return byte(min(255, x/float64(scale(v)))) }
	name := v.Name[:min(len(v.Name), 16)]
	b := []byte{0x20, 0, byte(id), entity, byte(id), 0x7f, 0x68, kind, 1, 0, 0, 0, 0, mask, 0, 0, unit, 0, 0, byte(scale(v)), 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 0, 0, by(v.Critical), by(v.High), 0, 0, 0, 2, 2, 0, 0, 0, 0xc0 | byte(len(name))}
	b = append(b, name...)
	b = append([]byte{byte(id), byte(id >> 8), 0x51, 1, byte(len(b))}, b...)
	if at >= len(b) {
		return []byte{outside}
	}
	return append([]byte{0, byte(next), byte(next >> 8)}, b[at:min(len(b), at+n)]...)
}

// entry is a line of the event log.
func entry(l []bmc.Entry, id int) []byte {
	if id == 0 {
		id = 1
	}
	if id == 0xffff {
		id = len(l)
	}
	if id < 1 || id > len(l) {
		return []byte{absent}
	}
	e, next := l[id-1], id+1
	if id == len(l) {
		next = 0xffff
	}
	what := map[string][4]byte{"Initiated by power up": {0x1d, 0x6f, 0, 0xff}, "S4/S5: soft-off": {0x22, 0x6f, 5, 0xff}, "S0/G0: working": {0x22, 0x6f, 0, 0xff}, "Power cycle": {0x09, 0x6f, 1, 0xff}, "OEM System boot event": {0x12, 0x6f, 1, 0xff}, "Log area reset/cleared": {0x10, 0x6f, 2, 0xff}}[e.Text]
	b := []byte{0, byte(next), byte(next >> 8), byte(id), byte(id >> 8), 2}
	b = le.AppendUint32(b, uint32(e.At)) //nolint:gosec // a time
	return append(b, 0x20, 0, 4, what[0], 1, what[1], what[2], what[3], 0xff)
}

// fru is the inventory of the server: the chassis, the board and the product.
func (s *service) fru() []byte {
	maker := map[string]string{bmc.NVIDIA: "NVIDIA", bmc.Dell: "DELL", bmc.HPE: "HPE", bmc.Supermicro: "Supermicro", bmc.Lenovo: "Lenovo"}[s.u.Make]
	area := func(head []byte, fields ...string) []byte {
		b := append([]byte{1, 0}, head...)
		for _, f := range fields {
			f = f[:min(len(f), 60)]
			b = append(append(b, 0xc0|byte(len(f))), f...)
		}
		b = append(b, 0xc1)
		for len(b)%8 != 7 {
			b = append(b, 0)
		}
		b[1] = byte((len(b) + 1) / 8)
		return append(b, sum(b))
	}
	board := s.u.Serial
	if s.u.Make == bmc.NVIDIA {
		board = "MB" + board[min(3, len(board)):]
	}
	c := area([]byte{23}, "", s.u.Serial)
	bo := area([]byte{25, 0, 0, 0}, maker, s.u.Model, board, "", "")
	pr := area([]byte{25}, maker, s.u.Model, s.u.SKU, "", s.u.Serial, "", "")
	h := []byte{1, 0, 1, byte(1 + len(c)/8), byte(1 + (len(c)+len(bo))/8), 0, 0}
	h = append(h, sum(h))
	return append(append(append(h, c...), bo...), pr...)
}

func sum(b []byte) (n byte) {
	for _, c := range b {
		n -= c
	}
	return n
}
