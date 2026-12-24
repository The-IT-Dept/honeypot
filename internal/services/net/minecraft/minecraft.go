// Package minecraft is a pretend Minecraft server, run by somebody who has the hardware for it. Griefers' bots leave
// their names at the door.
package minecraft

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/telemetry"
)

func init() { svc.Register("minecraft", New) }

const (
	version  = "26.4.1"
	protocol = 779
	maxFrame = 32 << 10
)

type service struct{ d svc.Deps }

// New makes the service. It has no options.
func New(d svc.Deps) (any, error) { return &service{d}, wire.Options(d, "minecraft") }

func varint(b []byte, n int) []byte { return binary.AppendUvarint(b, uint64(uint32(n))) }

func str(s string) []byte { return append(varint(nil, len(s)), s...) }

func frame(id byte, body []byte) []byte {
	return append(append(varint(nil, len(body)+1), id), body...)
}

// readVarint reads a number of at most five bytes.
func readVarint(r *wire.Reader) (int, error) {
	n := 0
	for i := range 5 {
		b, err := r.Next(1, 1)
		if err != nil {
			return 0, err
		}
		if n |= int(b[0]&0x7f) << (7 * i); b[0] < 0x80 {
			return n, nil
		}
	}
	return 0, wire.ErrTooBig
}

// take reads a string from the front of b.
func take(b []byte) (s string, rest []byte, ok bool) {
	n, k := binary.Uvarint(b)
	if k <= 0 || n > uint64(len(b)-k) {
		return "", nil, false
	}
	return string(b[k:][:n]), b[k+int(n):], true
}

func (s *service) motd() string {
	m := s.d.Machine
	g := telemetry.Read(m, time.Now())
	lines := []string{"Ray tracing on. All of it.", "Still can't run shaders", "Creepers are now 70B parameters", "Render distance: yes"}
	return fmt.Sprintf("§a%d× %s §7| §f%d°C and climbing\n§6%s", len(g), strings.TrimPrefix(m.GPUName, "NVIDIA "), g[0].TempC, lines[m.Seed.Int("minecraft/motd", len(lines))])
}

func (s *service) status() []byte {
	type player struct {
		Name string `json:"name"`
		ID   string `json:"id"`
	}
	var on []player
	for _, g := range s.d.Machine.GPUs {
		on = append(on, player{fmt.Sprintf("GPU_%d", g.Index), strings.TrimPrefix(g.UUID, "GPU-")})
	}
	b, _ := json.Marshal(struct { //nolint:errchkjson // it cannot fail
		Version struct {
			Name     string `json:"name"`
			Protocol int    `json:"protocol"`
		} `json:"version"`
		Players struct {
			Max    int      `json:"max"`
			Online int      `json:"online"`
			Sample []player `json:"sample"`
		} `json:"players"`
		Description string `json:"description"`
		Secure      bool   `json:"enforcesSecureChat"`
	}{struct {
		Name     string `json:"name"`
		Protocol int    `json:"protocol"`
	}{version, protocol}, struct {
		Max    int      `json:"max"`
		Online int      `json:"online"`
		Sample []player `json:"sample"`
	}{20, len(on), on}, s.motd(), true})
	return b
}

func (s *service) Serve(ctx context.Context, c *svc.Conn) {
	r := wire.NewReader(c)
	defer r.Release()
	first, _ := r.Peek(1)
	if len(first) == 1 && first[0] == 0xfe {
		s.legacy(c)
		return
	}
	state := 0
	for n := 0; n < 16 && ctx.Err() == nil; n++ {
		size, err := readVarint(r)
		if err != nil || size == 0 {
			if n == 0 {
				wire.Payload(c.Sess, r.Rest(), "not Minecraft")
			}
			return
		}
		b, err := r.Next(size, maxFrame)
		if err != nil {
			wire.Payload(c.Sess, append(b, r.Rest()...), "not Minecraft")
			return
		}
		id, b := b[0], b[1:]
		switch {
		case state == 0 && id == 0:
			v, k := binary.Uvarint(b)
			if k <= 0 {
				return
			}
			host, rest, ok := take(b[k:])
			if !ok || len(rest) != 3 {
				wire.Payload(c.Sess, b, "not Minecraft")
				return
			}
			if state = int(rest[2]); state < 1 || state > 3 {
				return
			}
			host, _, _ = strings.Cut(host, "\x00") // what mod loaders add
			wire.Command(c.Sess, map[int]string{1: "status", 2: "join", 3: "transfer"}[state], "protocol", v, "host", host, "port", binary.BigEndian.Uint16(rest))
		case state == 1 && id == 0:
			if _, err := c.Write(frame(0, str(string(s.status())))); err != nil {
				return
			}
		case state == 1 && id == 1 && len(b) == 8:
			_, _ = c.Write(frame(1, b))
			return
		case state >= 2 && id == 0:
			name, rest, ok := take(b)
			if !ok {
				wire.Payload(c.Sess, b, "not Minecraft")
				return
			}
			more := []any{"method", "minecraft"}
			if len(rest) >= 16 {
				more = append(more, "uuid", hex.EncodeToString(rest[:16]))
			}
			wire.Login(c.Sess, name, "", false, more...)
			_, _ = c.Write(frame(0, str(`{"translate":"multiplayer.disconnect.not_whitelisted"}`)))
			return
		default:
			wire.Payload(c.Sess, append([]byte{id}, b...), "not expected here")
			return
		}
	}
}

// legacy answers the server list of clients from before 1.7.
func (s *service) legacy(c *svc.Conn) {
	wire.Command(c.Sess, "status", "protocol", "legacy")
	motd, _, _ := strings.Cut(s.motd(), "\n")
	t := utf16.Encode([]rune(strings.Join([]string{"§1", "127", version, motd, fmt.Sprint(len(s.d.Machine.GPUs)), "20"}, "\x00")))
	b := binary.BigEndian.AppendUint16([]byte{0xff}, uint16(len(t)))
	for _, u := range t {
		b = binary.BigEndian.AppendUint16(b, u)
	}
	if _, err := c.Write(b); err == nil {
		wire.Linger(c)
	}
}
