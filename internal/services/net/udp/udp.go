// Package udp holds the services that live on datagrams: SNMP, IPMI, TFTP and SSDP. Anybody can forge the source of a
// datagram, so nothing here answers with more bytes than there is room for: what was sent, or a little more to an address
// known to be real. Where the true answer is longer, a shorter true one is used if the protocol has one, and silence if not.
package udp

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/svc"
)

func init() {
	svc.Register("snmp", NewSNMP)
	svc.Register("ipmi", NewIPMI)
	svc.Register("tftp", NewTFTP)
	svc.Register("ssdp", NewSSDP)
}

// fit drops a reply that there is no room for.
func fit(p *svc.Packet, b []byte) []byte {
	if len(b) > p.Room {
		return nil
	}
	return b
}

type ssdp struct{}

// NewSSDP makes the SSDP service, which only listens. It has no options.
func NewSSDP(d svc.Deps) (any, error) { return ssdp{}, wire.Options(d, "ssdp") }

func (ssdp) Packet(_ context.Context, p *svc.Packet) []byte {
	r := wire.NewReader(bytes.NewReader(p.Data))
	start, h, err := r.Head(4096)
	if err != nil || !strings.HasPrefix(start, "M-SEARCH ") && !strings.HasPrefix(start, "NOTIFY ") {
		wire.Payload(p.Sess, p.Data, "not SSDP")
		return nil
	}
	p.Sess.Tag("reflection")
	wire.Command(p.Sess, start, "st", h.Get("ST"), "man", h.Get("MAN"), "mx", h.Get("MX"), "user_agent", h.Get("User-Agent"))
	return nil
}

// tftp takes files and gives none.
type tftp struct {
	d  svc.Deps
	mu sync.Mutex
	m  map[netip.AddrPort]*transfer
}

type transfer struct {
	name  string
	data  []byte
	block uint16
	at    time.Time
}

const (
	maxTransfers = 64
	maxFrom      = 4 // of them from one source
	maxTransfer  = 4 << 20
	maxHeld      = 32 << 20 // of all together
	tftpIdle     = time.Minute
)

// NewTFTP makes the TFTP service. It has no options. A file that is asked for is not there; one that is sent is kept.
func NewTFTP(d svc.Deps) (any, error) {
	return &tftp{d: d, m: map[netip.AddrPort]*transfer{}}, wire.Options(d, "tftp")
}

func (s *tftp) Packet(_ context.Context, p *svc.Packet) []byte {
	b := p.Data
	if len(b) < 4 || b[0] != 0 {
		wire.Payload(p.Sess, b, "not TFTP")
		return nil
	}
	no := func(code byte, msg string) []byte {
		if out := append([]byte{0, 5, 0, code}, msg+"\x00"...); len(out) <= p.Room {
			return out
		}
		return fit(p, []byte{0, 5, 0, code, 0})
	}
	switch b[1] {
	case 1, 2:
		f := strings.Split(string(b[2:]), "\x00")
		if len(f) < 3 || len(f) > 34 {
			wire.Payload(p.Sess, b, "not TFTP")
			return nil
		}
		verb := map[byte]string{1: "RRQ", 2: "WRQ"}[b[1]]
		wire.Command(p.Sess, verb+" "+f[0], "mode", f[1], "options", f[2:len(f)-1])
		if verb == "RRQ" {
			return no(1, "File not found")
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		s.expire()
		if _, again := s.m[p.Sess.Src]; !again {
			from := 0
			for k := range s.m {
				if svc.Source(k.Addr()) == svc.Source(p.Sess.Src.Addr()) {
					from++
				}
			}
			if from >= maxFrom {
				return no(3, "Disk full or allocation exceeded")
			}
			if len(s.m) >= maxTransfers {
				s.giveUp(p.Sess.Src)
			}
		}
		s.m[p.Sess.Src] = &transfer{name: f[0], at: time.Now()}
		return []byte{0, 4, 0, 0}
	case 3:
		s.mu.Lock()
		defer s.mu.Unlock()
		t := s.m[p.Sess.Src]
		if t == nil {
			return no(5, "Unknown transfer ID")
		}
		n := binary.BigEndian.Uint16(b[2:])
		if n == t.block+1 {
			if len(t.data)+len(b) > maxTransfer {
				delete(s.m, p.Sess.Src)
				return no(3, "Disk full or allocation exceeded")
			}
			t.data, t.block, t.at = append(t.data, b[4:]...), n, time.Now()
			for s.held() > maxHeld && len(s.m) > 1 {
				s.giveUp(p.Sess.Src)
			}
			if len(b) < 516 {
				s.finish(p.Sess, t)
				delete(s.m, p.Sess.Src)
			}
		}
		return []byte{0, 4, b[2], b[3]}
	case 4, 5:
		return nil
	}
	wire.Payload(p.Sess, b, "not TFTP")
	return nil
}

func (s *tftp) expire() {
	for k, t := range s.m {
		if time.Since(t.at) > tftpIdle {
			delete(s.m, k)
		}
	}
}

func (s *tftp) held() (n int) {
	for _, t := range s.m {
		n += cap(t.data)
	}
	return n
}

// giveUp drops the transfer least likely to end, other than that of but: one with no data if there is any, and of those
// the one that has been still for longest.
func (s *tftp) giveUp(but netip.AddrPort) {
	worse := func(a, b *transfer) bool {
		if none := len(a.data) == 0; none != (len(b.data) == 0) {
			return none
		}
		return a.at.Before(b.at)
	}
	var worst netip.AddrPort
	for k, t := range s.m {
		if w := s.m[worst]; k != but && (w == nil || worse(t, w)) {
			worst = k
		}
	}
	delete(s.m, worst)
}

func (s *tftp) finish(sess *svc.Session, t *transfer) {
	sum, saved := s.d.Quarantine.Put(t.data)
	sess.Log(event.Event{Kind: event.FileUpload, File: t.name, SHA256: sum, Size: int64(len(t.data)), Data: map[string]any{"via": "tftp", "saved": saved}})
}

// ipmi is the management controller. Of its replies only the shortest fit in what asks for them, so it mostly listens:
// what a client is after is in the packets it sends first.
type ipmi struct{}

// NewIPMI makes the IPMI service. It has no options.
func NewIPMI(d svc.Deps) (any, error) { return ipmi{}, wire.Options(d, "ipmi") }

func (ipmi) Packet(_ context.Context, p *svc.Packet) []byte {
	b := p.Data
	if len(b) < 12 || b[0] != 6 || b[1] != 0 {
		wire.Payload(p.Sess, b, "not RMCP")
		return nil
	}
	switch b[3] {
	case 6: // ASF
		if string(b[4:8]) != "\x00\x00\x11\xbe" || b[8] != 0x80 {
			break
		}
		wire.Command(p.Sess, "presence ping")
		return fit(p, []byte{6, 0, 0xff, 6, 0, 0, 0x11, 0xbe, 0x40, b[9], 0, 16, 0, 0, 0x11, 0xbe, 0, 0, 0, 0, 0x81, 0, 0, 0, 0, 0, 0, 0})
	case 7:
		if ipmiMessage(p.Sess, b[4:]) {
			return nil
		}
	}
	wire.Payload(p.Sess, b, "not IPMI")
	return nil
}

var ipmiCommands = map[byte]string{0x01: "get device ID", 0x37: "get system GUID", 0x38: "get channel authentication capabilities", 0x39: "get session challenge", 0x3a: "activate session", 0x3b: "set session privilege", 0x3c: "close session", 0x54: "get channel cipher suites", 0x02: "chassis control", 0x47: "set user password", 0x45: "set user name"}

func text(b []byte) string { b, _, _ = bytes.Cut(b, []byte{0}); return string(b) }

// ipmiMessage records what is after the RMCP header.
func ipmiMessage(s *svc.Session, b []byte) bool {
	if b[0] == 6 { // version 2: auth type, payload type, session, sequence, length
		if len(b) < 12 {
			return false
		}
		kind, n := b[1]&0x3f, int(binary.LittleEndian.Uint16(b[10:]))
		b = b[12:]
		if n > len(b) {
			return false
		}
		b = b[:n]
		switch kind {
		case 0:
			return ipmiCommand(s, b)
		case 0x10:
			wire.Command(s, "RMCP+ open session", "data", b)
		case 0x12: // RAKP 1
			if len(b) < 28 || int(b[27]) > len(b)-28 {
				return false
			}
			user := string(b[28:][:b[27]])
			s.Tag("ipmi-hash-dump")
			wire.Login(s, user, "", false, "method", "RAKP", "privilege", b[24]&15, "random", hex.EncodeToString(b[8:24]))
		case 0x14:
			wire.Command(s, "RAKP 3", "data", b)
		default:
			return false
		}
		return true
	}
	kind, at := b[0], 9 // version 1.5: auth type, sequence, session, then a code when there is a session
	pw := ""
	if kind != 0 {
		if len(b) < 26 {
			return false
		}
		if at += 16; kind == 4 {
			pw = text(b[9:25])
		}
	}
	if len(b) <= at || int(b[at]) > len(b)-at-1 {
		return false
	}
	if pw != "" {
		wire.Login(s, "", pw, false, "method", "IPMI 1.5", "session", hex.EncodeToString(b[5:9]))
	}
	return ipmiCommand(s, b[at+1:][:b[at]])
}

func ipmiCommand(s *svc.Session, m []byte) bool {
	if len(m) < 7 {
		return false
	}
	cmd, data := m[5], m[6:len(m)-1]
	name := ipmiCommands[cmd]
	if name == "" {
		name = fmt.Sprintf("command %#02x/%#02x", m[1]>>2, cmd)
	}
	if cmd == 0x39 && len(data) == 17 {
		wire.Login(s, text(data[1:]), "", false, "method", "IPMI 1.5")
		return true
	}
	wire.Command(s, name, "data", data)
	return true
}
