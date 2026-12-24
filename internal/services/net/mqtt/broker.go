package mqtt

import (
	"encoding/json"
	"strings"
	"sync"

	"github.com/the-it-dept/honeypot/internal/services/net/wire"
)

const (
	maxTopics = 1000 // retained, for one source
	maxTopic  = 1024 // bytes of its name
	maxQueue  = 64   // messages on their way to one connection
)

// broker is what the connections of one source share: a second one of theirs hears what the first says. Nobody else does.
type broker struct {
	q        *wire.Quota
	mu       sync.Mutex
	retained map[string]string
	clients  map[*conn]bool
}

func newBroker(q *wire.Quota) *broker {
	return &broker{q: q, retained: map[string]string{}, clients: map[*conn]bool{}}
}

func (b *broker) join(x *conn)  { b.mu.Lock(); defer b.mu.Unlock(); b.clients[x] = true }
func (b *broker) leave(x *conn) { b.mu.Lock(); defer b.mu.Unlock(); delete(b.clients, x) }

// kept returns what clients have retained.
func (b *broker) kept() [][2]string {
	b.mu.Lock()
	defer b.mu.Unlock()
	l := make([][2]string, 0, len(b.retained))
	for t, v := range b.retained {
		l = append(l, [2]string{t, v})
	}
	return l
}

// publish passes a message on to the connections that asked for its topic, except from, which has it already. One that
// does not keep up misses it, as with a real broker.
func (b *broker) publish(from *conn, topic, payload string, retain bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if retain {
		b.retain(topic, payload)
	}
	for x := range b.clients {
		if x == from || !x.wants(topic) {
			continue
		}
		m := x.publish(topic, payload, false)
		if x.c.Hold.Charge(int64(len(m))) != nil {
			continue
		}
		select {
		case x.queue <- m:
		default:
			x.c.Hold.Release(int64(len(m)))
		}
	}
}

// retain keeps the last message of a topic, or forgets it when there is nothing in the new one. The caller holds mu.
func (b *broker) retain(topic, payload string) {
	const each = 64
	if old, ok := b.retained[topic]; ok {
		b.q.Add(-len(topic) - len(old) - each)
		delete(b.retained, topic)
	}
	if payload != "" && len(topic) <= maxTopic && len(b.retained) < maxTopics && b.q.Add(len(topic)+len(payload)+each) {
		b.retained[strings.Clone(topic)] = strings.Clone(payload)
	}
}

// Save implements wire.Kept.
func (b *broker) Save() []byte {
	m := wire.Map[wire.Raw]{}
	for _, t := range b.kept() {
		m[wire.Raw(t[0])] = wire.Raw(t[1])
	}
	out, _ := json.Marshal(m)
	return out
}

// Load implements wire.Kept.
func (b *broker) Load(data []byte) {
	var m wire.Map[wire.Raw]
	if json.Unmarshal(data, &m) != nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for t, v := range m {
		if publishable(string(t)) && len(v) <= maxPacket {
			b.retain(string(t), string(v))
		}
	}
}

// publishable reports whether a client can write to a topic: the broker keeps those that begin with $ for itself.
func publishable(topic string) bool {
	return topic != "" && topic[0] != '$' && !strings.ContainsAny(topic, "+#\x00")
}
