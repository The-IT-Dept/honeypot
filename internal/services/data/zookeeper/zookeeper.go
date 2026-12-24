// Package zookeeper is a pretend ZooKeeper: the four-letter commands that scanners send, and enough of the client protocol
// to log a credential and to look about.
package zookeeper

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/world"
)

func init() { svc.Register("zookeeper", New) }

const (
	version = "3.8.4-9316c2a7a97e1666d8f4593f34dd6fc36ecc436c, built on 2024-02-12 22:16 UTC"
	maxMsg  = 1 << 20 // jute.maxbuffer
)

type service struct {
	d     svc.Deps
	nodes map[string]string
	ids   atomic.Int64
}

// New makes the service. It has no options.
func New(d svc.Deps) (any, error) {
	m := d.Machine
	b := world.Bait(m)
	s := &service{d: d, nodes: map[string]string{
		"/": "", "/zookeeper": "", "/zookeeper/config": "", "/zookeeper/quota": "",
		"/brokers": "", "/brokers/ids": "", "/brokers/topics": "", "/brokers/topics/inference-requests": `{"partitions":{"0":[0]},"version":3}`,
		"/brokers/ids/0": fmt.Sprintf(`{"listener_security_protocol_map":{"PLAINTEXT":"PLAINTEXT"},"endpoints":["PLAINTEXT://%s:9092"],"host":"%s","port":9092,"version":5}`, m.FQDN(), m.FQDN()),
		"/config":        "", "/config/users": "", "/controller": `{"version":2,"brokerid":0}`,
		"/gpu-scheduler":        "",
		"/gpu-scheduler/leader": m.Hostname,
		"/gpu-scheduler/db":     fmt.Sprintf("postgresql://scheduler:%s@%s:5432/inference", b.DBPassword, m.PrivateIP),
	}}
	s.ids.Store(m.Boot.UnixMilli()<<24 + int64(m.Seed.Int("zk/session", 1<<16)))
	return s, wire.Options(d, "zookeeper")
}

func (s *service) Serve(ctx context.Context, c *svc.Conn) {
	r := wire.NewReader(c)
	defer r.Release()
	h, err := r.Next(4, 4)
	if err != nil {
		wire.Payload(c.Sess, h, "too short")
		return
	}
	if word := string(h); strings.Trim(word, "abcdefghijklmnopqrstuvwxyz") == "" {
		wire.Command(c.Sess, word)
		if _, err := io.WriteString(c, s.word(c, word)); err == nil {
			wire.Linger(c)
		}
		return
	}
	n := int(binary.BigEndian.Uint32(h))
	if n < 28 || n > maxMsg {
		wire.Payload(c.Sess, append(h, r.Rest()...), "no such length")
		return
	}
	b, err := r.Next(n, maxMsg)
	if err != nil {
		wire.Payload(c.Sess, b, "cut short")
		return
	}
	s.session(ctx, c, r, b)
}

// word answers one of the four-letter commands. A word it does not know gets nothing, as from a real one.
func (s *service) word(c *svc.Conn, w string) string {
	now := time.Now()
	m := s.d.Machine
	seen := telemetry.Counter(m, "zk/packets", 1.7, now)
	brief := fmt.Sprintf("Latency min/avg/max: 0/0.3114/%d\nReceived: %d\nSent: %d\nConnections: 3\nOutstanding: 0\nZxid: 0x%x\nMode: standalone\nNode count: %d\n",
		61+m.Seed.Int("zk/latency", 80), seen, seen+212, 0x1a00+seen/40, len(s.nodes))
	client := func(a string, n int64) string {
		return fmt.Sprintf(" /%s[1](queued=0,recved=%d,sent=%d)\n", a, n, n)
	}
	clients := client(fmt.Sprintf("%s:%d", m.PrivateIP, 40000+m.Seed.Int("zk/a", 9000)), seen/2) +
		client(fmt.Sprintf("%s:%d", world.Peers(m)[0].IP, 40000+m.Seed.Int("zk/b", 9000)), seen/3) +
		fmt.Sprintf(" /%s[0](queued=0,recved=1,sent=0)\n", c.Sess.Src)
	switch w {
	case "ruok":
		return "imok"
	case "srvr":
		return "Zookeeper version: " + version + "\n" + brief
	case "stat":
		return "Zookeeper version: " + version + "\nClients:\n" + clients + "\n" + brief
	case "cons":
		return clients + "\n"
	case "isro":
		return "rw"
	case "wchs":
		return "2 connections watching 5 paths\nTotal watches:5\n"
	case "crst":
		return "Connection stats reset.\n"
	case "srst":
		return "Server stats reset.\n"
	case "conf":
		return "clientPort=2181\nsecureClientPort=-1\ndataDir=/var/lib/zookeeper/version-2\ndataDirSize=67108880\ndataLogDir=/var/lib/zookeeper/version-2\ndataLogSize=884\ntickTime=2000\nmaxClientCnxns=60\nminSessionTimeout=4000\nmaxSessionTimeout=40000\nclientPortListenBacklog=-1\nserverId=0\n"
	case "envi":
		return "Environment:\nzookeeper.version=" + version + "\nhost.name=" + m.FQDN() + "\njava.version=17.0.17\njava.vendor=Ubuntu\njava.home=/usr/lib/jvm/java-17-openjdk-amd64\njava.library.path=/usr/java/packages/lib:/usr/lib/x86_64-linux-gnu/jni:/lib/x86_64-linux-gnu:/usr/lib/x86_64-linux-gnu:/usr/lib/jni:/lib:/usr/lib\njava.io.tmpdir=/tmp\njava.compiler=<NA>\nos.name=Linux\nos.arch=amd64\nos.version=" + m.Versions.Kernel + "\nuser.name=zookeeper\nuser.home=/opt/zookeeper\nuser.dir=/opt/zookeeper\nos.memory.free=1843MB\nos.memory.max=1000MB\nos.memory.total=2048MB\n"
	case "mntr":
		return fmt.Sprintf("zk_version\t%s\nzk_server_state\tstandalone\nzk_avg_latency\t0.3114\nzk_max_latency\t%d\nzk_min_latency\t0\nzk_packets_received\t%d\nzk_packets_sent\t%d\nzk_num_alive_connections\t3\nzk_outstanding_requests\t0\nzk_znode_count\t%d\nzk_watch_count\t5\nzk_ephemerals_count\t2\nzk_approximate_data_size\t%d\nzk_open_file_descriptor_count\t71\nzk_max_file_descriptor_count\t1048576\nzk_uptime\t%d\n",
			version, 61+m.Seed.Int("zk/latency", 80), seen, seen+212, len(s.nodes), 44+len(s.nodes)*40, m.Uptime(now).Milliseconds()-71_000)
	case "dump":
		return fmt.Sprintf("SessionTracker dump:\nSession Sets (2)/(2):\nephemeral nodes dump:\nSessions with Ephemerals (1):\n0x%x:\n\t/brokers/ids/0\n\t/controller\n", s.ids.Load()&^0xff)
	}
	return ""
}

// fields reads the length-prefixed strings of a message.
type fields struct {
	b   []byte
	bad bool
}

func (f *fields) num() int32 {
	if len(f.b) < 4 {
		f.b, f.bad = nil, true
		return 0
	}
	n := int32(binary.BigEndian.Uint32(f.b))
	f.b = f.b[4:]
	return n
}

func (f *fields) str() string {
	n := int(f.num())
	if n < 0 { // null
		return ""
	}
	if n > len(f.b) {
		f.b, f.bad = nil, true
		return ""
	}
	v := string(f.b[:n])
	f.b = f.b[n:]
	return v
}

func str(b []byte, s string) []byte {
	return append(binary.BigEndian.AppendUint32(b, uint32(len(s))), s...)
}

// The errors of the protocol that are used here.
const (
	noNode  = -101
	noAuth  = -102
	noKnown = -6 // unimplemented
)

func (s *service) session(ctx context.Context, c *svc.Conn, r *wire.Reader, hello []byte) {
	be := binary.BigEndian
	pw := world.Token(s.d.Machine.Seed, fmt.Sprint("zk/", s.ids.Load()), "abcdefghijklmnop", 16)
	id := s.ids.Add(1)
	wait := min(max(be.Uint32(hello[12:]), 4000), 40000)
	wire.Command(c.Sess, "connect", "timeout_ms", be.Uint32(hello[12:]))
	out := be.AppendUint32(nil, 0)
	out = str(be.AppendUint64(be.AppendUint32(out, wait), uint64(id)), pw)
	if len(hello) > 28+int(be.Uint32(hello[24:])&0xff) { // a client that sends its read-only flag expects one back
		out = append(out, 0)
	}
	if _, err := c.Write(str(nil, string(out))); err != nil {
		return
	}
	for ctx.Err() == nil {
		r.Release()
		h, err := r.Next(4, 4)
		if err != nil {
			return
		}
		b, err := r.Next(int(be.Uint32(h)), maxMsg)
		if err != nil || len(b) < 8 {
			wire.Payload(c.Sess, b, "not a request")
			return
		}
		f := &fields{b: b}
		xid, op := f.num(), f.num()
		body, code := s.request(c, f, op)
		if f.bad {
			wire.Payload(c.Sess, b, "a string that runs past the end")
			return
		}
		out := be.AppendUint32(nil, uint32(xid))
		out = be.AppendUint64(out, uint64(0x1a00+telemetry.Counter(s.d.Machine, "zk/packets", 1.7, time.Now())/40))
		out = append(be.AppendUint32(out, uint32(code)), body...)
		if _, err := c.Write(str(nil, string(out))); err != nil || op == -11 {
			return
		}
	}
}

// stat is a node's metadata.
func (s *service) stat(path string) []byte {
	be := binary.BigEndian
	at := uint64(s.d.Machine.Boot.UnixMilli() + int64(len(path))*3107)
	b := be.AppendUint64(be.AppendUint64(nil, 0x1a), 0x1a)
	b = be.AppendUint64(be.AppendUint64(b, at), at)
	b = be.AppendUint32(be.AppendUint32(be.AppendUint32(b, 0), 0), 0)
	b = be.AppendUint64(b, 0)
	b = be.AppendUint32(be.AppendUint32(b, uint32(len(s.nodes[path]))), uint32(len(s.children(path))))
	return be.AppendUint64(b, 0x1a)
}

func (s *service) children(path string) (out []string) {
	base := strings.TrimSuffix(path, "/") + "/"
	for p := range s.nodes {
		if rest, ok := strings.CutPrefix(p, base); ok && rest != "" && !strings.Contains(rest, "/") {
			out = append(out, rest)
		}
	}
	slices.Sort(out)
	return out
}

func (s *service) request(c *svc.Conn, f *fields, op int32) (body []byte, code int) {
	names := map[int32]string{1: "create", 2: "delete", 3: "exists", 4: "getData", 5: "setData", 6: "getACL", 7: "setACL", 8: "getChildren", 12: "getChildren2", 15: "create2"}
	switch op {
	case 11: // ping
		return nil, 0
	case -11:
		wire.Command(c.Sess, "closeSession")
		return nil, 0
	case 100:
		f.num()
		scheme, cred := f.str(), f.str()
		if f.bad {
			return nil, 0
		}
		user, pass, _ := strings.Cut(cred, ":")
		wire.Login(c.Sess, user, pass, true, "method", scheme)
		return nil, 0
	}
	name := names[op]
	if name == "" {
		wire.Command(c.Sess, fmt.Sprintf("op %d", op))
		return nil, noKnown
	}
	path := f.str()
	if op == 1 || op == 5 || op == 15 {
		v := f.str()
		wire.Command(c.Sess, name+" "+path, "value", v)
		return nil, noAuth
	}
	wire.Command(c.Sess, name+" "+path)
	if op == 2 || op == 7 {
		return nil, noAuth
	}
	v, ok := s.nodes[path]
	if !ok {
		return nil, noNode
	}
	switch op {
	case 4:
		body = str(nil, v)
	case 6:
		body = str(str(binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, 1), 31), "world"), "anyone")
	case 8, 12:
		l := s.children(path)
		body = binary.BigEndian.AppendUint32(nil, uint32(len(l)))
		for _, n := range l {
			body = str(body, n)
		}
	}
	if op == 8 {
		return body, 0
	}
	return append(body, s.stat(path)...), 0
}
