// Package mqtt is a pretend MQTT broker that carries the readings of a machine room. Everybody may connect, listen and
// publish; what they publish is recorded and goes to nobody else.
package mqtt

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/telemetry"
)

func init() { svc.Register("mqtt", New) }

const (
	maxPacket  = 256 << 10
	maxFilters = 64
)

type service struct{ d svc.Deps }

// New makes the service. The option "tls" set to "implicit" starts TLS at once, as port 8883 always does.
func New(d svc.Deps) (any, error) {
	if _, err := wire.Choice(d, "mqtt", "tls", "auto", "implicit"); err != nil {
		return nil, err
	}
	return &service{d}, wire.Options(d, "mqtt", "tls")
}

var errShort = errors.New("mqtt: a field runs past the end")

// fields reads the parts of a packet.
type fields struct {
	b   []byte
	err error
}

func (f *fields) take(n int) []byte {
	if n > len(f.b) {
		f.b, f.err = nil, errShort
		return nil
	}
	v := f.b[:n]
	f.b = f.b[n:]
	return v
}

func (f *fields) u8() byte {
	if b := f.take(1); b != nil {
		return b[0]
	}
	return 0
}

func (f *fields) u16() int {
	if b := f.take(2); b != nil {
		return int(binary.BigEndian.Uint16(b))
	}
	return 0
}

func (f *fields) str() string { return string(f.take(f.u16())) }

// props skips the properties that version 5 has.
func (f *fields) props(v byte) {
	if v < 5 {
		return
	}
	n := 0
	for i := range 4 {
		c := f.u8()
		n |= int(c&0x7f) << (7 * i)
		if c < 0x80 {
			break
		}
	}
	f.take(n)
}

func str(b []byte, s string) []byte {
	return append(binary.BigEndian.AppendUint16(b, uint16(len(s))), s...)
}

func packet(kind byte, parts ...[]byte) []byte {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	b := []byte{kind}
	for {
		c := byte(n & 0x7f)
		if n >>= 7; n > 0 {
			b = append(b, c|0x80)
			continue
		}
		b = append(b, c)
		break
	}
	for _, p := range parts {
		b = append(b, p...)
	}
	return b
}

// read reads a packet.
func read(r *wire.Reader) (kind byte, body []byte, err error) {
	h, err := r.Next(1, 1)
	if err != nil {
		return 0, nil, err
	}
	n := 0
	for i := 0; ; i++ {
		c, err := r.Next(1, 1)
		if err != nil {
			return h[0], nil, err
		}
		if n |= int(c[0]&0x7f) << (7 * i); c[0] < 0x80 {
			break
		}
		if i == 3 {
			return h[0], nil, wire.ErrTooBig
		}
	}
	body, err = r.Next(n, maxPacket)
	return h[0], body, err
}

type conn struct {
	*service
	c       *svc.Conn
	version byte
	mu      sync.Mutex // guards writing, and filters
	filters []string
}

func (x *conn) send(b []byte) error {
	x.mu.Lock()
	defer x.mu.Unlock()
	_, err := x.c.Write(b)
	return err
}

func (s *service) Serve(ctx context.Context, c *svc.Conn) {
	r := wire.NewReader(c)
	defer func() { r.Release() }()
	if wire.Implicit(s.d, c, 8883) {
		nc, nr, err := wire.StartTLS(ctx, c, r, s.d)
		if err != nil {
			return
		}
		c, r = nc, nr
	}
	first, _ := r.Peek(1)
	if len(first) == 0 {
		return
	}
	if first[0] != 0x10 {
		wire.Payload(c.Sess, r.Rest(), "not MQTT")
		return
	}
	_, body, err := read(r)
	if err != nil {
		wire.Payload(c.Sess, body, "not MQTT")
		return
	}
	x := &conn{service: s, c: c}
	if !x.connect(body) {
		return
	}
	done := make(chan struct{})
	defer close(done)
	started := false
	for ctx.Err() == nil {
		r.Release()
		kind, body, err := read(r)
		if err != nil {
			return
		}
		ok := x.handle(kind, body)
		if !ok {
			return
		}
		if len(x.filters) > 0 && !started { // only this goroutine changes them
			started = true
			c.Sess.Go(func() { x.stream(done) })
		}
	}
}

func (x *conn) connect(body []byte) bool {
	f := &fields{b: body}
	name, version, flags, keep := f.str(), f.u8(), f.u8(), f.u16()
	if f.err != nil || name != "MQTT" && name != "MQIsdp" {
		wire.Payload(x.c.Sess, body, "not MQTT")
		return false
	}
	if version < 3 || version > 5 {
		_ = x.send([]byte{0x20, 2, 0, 1})
		return false
	}
	x.version = version
	f.props(version)
	id := f.str()
	more := []any{"client_id", id, "version", version}
	if flags&4 != 0 {
		f.props(version)
		topic, msg := f.str(), f.str()
		more = append(more, "will_topic", topic, "will", msg)
	}
	user, pw := "", ""
	if flags&0x80 != 0 {
		user = f.str()
	}
	if flags&0x40 != 0 {
		pw = f.str()
	}
	if f.err != nil {
		wire.Payload(x.c.Sess, body, "cut short")
		return false
	}
	x.c.Sess.Log(event.Event{Kind: "client.hello", Client: id, Data: map[string]any{"protocol": name, "version": version, "keepalive": keep}})
	if flags&0xc0 != 0 {
		wire.Login(x.c.Sess, user, pw, true, more...)
	} else {
		wire.Command(x.c.Sess, "CONNECT", more...)
	}
	if keep > 0 {
		x.c.SetIdle(time.Duration(min(keep*3/2+5, 900)) * time.Second)
	} else {
		x.c.SetIdle(10 * time.Minute)
	}
	if version < 5 {
		return x.send([]byte{0x20, 2, 0, 0}) == nil
	}
	props := []byte{0x22, 0, 10} // how many topic aliases it allows
	if id == "" {
		props = str(append(props, 0x12), "auto-"+strings.ToUpper(x.d.Machine.Seed.UUID("mqtt/"+x.c.Sess.ID)))
	}
	props = append(props, 0x21, 0, 20) // and messages in flight
	return x.send(packet(0x20, []byte{0, 0, byte(len(props))}, props)) == nil
}

// matches reports whether a topic is within a filter.
func matches(filter, topic string) bool {
	if strings.HasPrefix(topic, "$") != strings.HasPrefix(filter, "$") {
		return false
	}
	for {
		f, frest, fmore := strings.Cut(filter, "/")
		t, trest, tmore := strings.Cut(topic, "/")
		switch {
		case f == "#":
			return true
		case f != "+" && f != t:
			return false
		case !fmore && !tmore:
			return true
		case !tmore:
			return frest == "#"
		case !fmore:
			return false
		}
		filter, topic = frest, trest
	}
}

func (x *conn) publish(topic, payload string, retained bool) []byte {
	kind := byte(0x30)
	if retained {
		kind |= 1
	}
	var props []byte
	if x.version == 5 {
		props = []byte{0}
	}
	return packet(kind, str(nil, topic), props, []byte(payload))
}

func (x *conn) handle(kind byte, body []byte) bool {
	f := &fields{b: body}
	bad := func() bool { wire.Payload(x.c.Sess, body, "cut short"); return false }
	ack := func(kind byte, id int, codes ...byte) bool {
		b := binary.BigEndian.AppendUint16(nil, uint16(id))
		if x.version == 5 && codes != nil {
			b = append(b, 0)
		}
		return x.send(packet(kind, b, codes)) == nil
	}
	switch kind >> 4 {
	case 3:
		topic, id := f.str(), 0
		qos := kind >> 1 & 3
		if qos > 0 {
			id = f.u16()
		}
		f.props(x.version)
		if f.err != nil || qos == 3 {
			return bad()
		}
		e := event.Event{Kind: event.Command, Command: "PUBLISH " + topic, Size: int64(len(f.b)), Data: map[string]any{"payload": f.b[:min(len(f.b), 4096)], "qos": qos, "retain": kind&1 != 0}}
		if len(f.b) > 4096 {
			e.SHA256, _ = x.d.Quarantine.Put(f.b)
		}
		x.c.Sess.Log(e)
		wire.Ransom(x.c.Sess, topic, string(f.b))
		for _, l := range x.filters {
			if matches(l, topic) {
				if x.send(x.publish(topic, string(f.b), false)) != nil {
					return false
				}
				break
			}
		}
		switch qos {
		case 1:
			return ack(0x40, id)
		case 2:
			return ack(0x50, id)
		}
		return true
	case 6:
		id := f.u16()
		return f.err == nil && ack(0x70, id)
	case 8:
		id := f.u16()
		f.props(x.version)
		var codes []byte
		var out [][]byte
		for len(f.b) > 0 && f.err == nil {
			filter, q := f.str(), f.u8()&3
			if f.err != nil || len(codes) >= maxFilters {
				break
			}
			wire.Command(x.c.Sess, "SUBSCRIBE "+filter, "qos", q)
			codes = append(codes, min(q, 2))
			x.mu.Lock()
			if len(x.filters) < maxFilters {
				x.filters = append(x.filters, filter)
			}
			x.mu.Unlock()
			for _, t := range x.topics() {
				if matches(filter, t[0]) {
					out = append(out, x.publish(t[0], t[1], true))
				}
			}
		}
		if f.err != nil || codes == nil {
			return bad()
		}
		if !ack(0x90, id, codes...) {
			return false
		}
		for _, b := range out {
			if x.send(b) != nil {
				return false
			}
		}
		return true
	case 10:
		id := f.u16()
		f.props(x.version)
		var codes []byte
		for len(f.b) > 0 && f.err == nil && len(codes) < maxFilters {
			filter := f.str()
			wire.Command(x.c.Sess, "UNSUBSCRIBE "+filter)
			codes = append(codes, 0)
			x.mu.Lock()
			for i, l := range x.filters {
				if l == filter {
					x.filters[i] = "" // matches nothing
				}
			}
			x.mu.Unlock()
		}
		if f.err != nil {
			return bad()
		}
		if x.version < 5 {
			codes = nil
		}
		return ack(0xb0, id, codes...)
	case 4, 5, 7:
		return true
	case 12:
		return x.send([]byte{0xd0, 0}) == nil
	case 14:
		return false
	}
	return bad()
}

// topics are what the broker has retained: its own state, and the machine room's.
func (s *service) topics() [][2]string {
	m, now := s.d.Machine, time.Now()
	g := telemetry.Read(m, now)
	heat, watts := 0, 0.0
	for _, x := range g {
		heat, watts = heat+x.TempC, watts+x.PowerW
	}
	mean := float64(heat) / float64(len(g))
	hall := "dc/hall1/"
	f := func(v float64) string { return strconv.FormatFloat(v, 'f', 1, 64) }
	return [][2]string{
		{"$SYS/broker/version", "mosquitto version 2.0.18"}, //nolint:misspell // the broker's name
		{"$SYS/broker/uptime", fmt.Sprintf("%d seconds", int64(m.Uptime(now).Seconds())-52)},
		{"$SYS/broker/clients/connected", "7"},
		{"$SYS/broker/clients/total", "9"},
		{"$SYS/broker/messages/received", strconv.FormatInt(telemetry.Counter(m, "mqtt/messages", 1.3, now), 10)},
		{hall + "crah/1/supply_temp_c", f(17.5 + mean/40)},
		{hall + "crah/1/return_temp_c", f(24 + mean/6)},
		{hall + "crah/1/setpoint_c", "18.0"},
		{hall + "crah/1/fan_pct", f(40 + mean/2)},
		{hall + "cdu/1/coolant_flow_lpm", f(110 + mean/3)},
		{hall + "rack/" + m.Hostname + "/power_w", f(watts*1.18 + 1900)},
		{hall + "rack/" + m.Hostname + "/inlet_temp_c", f(18.5 + mean/40)},
		{hall + "door/state", "closed"},
	}
}

// stream sends the readings that are asked for, every so often, until done.
func (x *conn) stream(done <-chan struct{}) {
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-done:
			return
		case <-t.C:
		}
		x.mu.Lock()
		filters := append([]string(nil), x.filters...)
		x.mu.Unlock()
		for _, t := range x.topics() {
			for _, l := range filters {
				if matches(l, t[0]) {
					if x.send(x.publish(t[0], t[1], false)) != nil {
						return
					}
					break
				}
			}
		}
	}
}
