// Package zookeeper is a pretend ZooKeeper: the four-letter commands that scanners send, and enough of the client protocol
// to log a credential and to look about.
package zookeeper

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/story"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/world"
)

func init() { svc.Register("zookeeper", New) }

const (
	maxMsg = 1 << 20 // jute.maxbuffer
)

var version = world.ZooKeeper.Version + "-" + world.ZooKeeper.Build

type service struct {
	d       svc.Deps
	sources *wire.Sources[*store]
	ids     atomic.Int64
}

const maxNodes = 2000

// store is the tree as one source sees it.
type store struct {
	mu    sync.Mutex
	nodes map[string]node
	q     *wire.Quota
	next  int // for names that end in a number
}

type node struct {
	data    string
	version int32
	at      time.Time // of the last change; zero for what was there
}

// kept is a store as it is saved.
type kept struct {
	Nodes wire.Map[keptNode]
	Next  int
}

type keptNode struct {
	Data    wire.Raw
	Version int32
	At      time.Time
}

// Save implements wire.Kept.
func (st *store) Save() []byte {
	st.mu.Lock()
	defer st.mu.Unlock()
	k := kept{wire.Map[keptNode]{}, st.next}
	for p, n := range st.nodes {
		k.Nodes[wire.Raw(p)] = keptNode{wire.Raw(n.data), n.version, n.at}
	}
	b, err := json.Marshal(k)
	if err != nil {
		return nil
	}
	return b
}

// Load implements wire.Kept.
func (st *store) Load(b []byte) {
	var k kept
	if json.Unmarshal(b, &k) != nil || len(k.Nodes) == 0 {
		return
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	st.nodes, st.next = map[string]node{"/": {}}, k.Next
	for p, n := range k.Nodes {
		if len(st.nodes) < maxNodes && st.q.Add(len(p)+len(n.Data)+64) {
			st.nodes[string(p)] = node{string(n.Data), n.Version, n.At}
		}
	}
}

// scheduler is the node under which the job scheduler elects its leader and keeps its settings.
func scheduler(m *identity.Machine) string { return "/" + m.Story.Name(story.Index, "scheduler") }

// New makes the service. It has no options.
func New(d svc.Deps) (any, error) {
	m := d.Machine
	b := world.Bait(m)
	s := &service{d: d}
	sched := scheduler(m)
	tree := map[string]string{
		"/": "", "/zookeeper": "", "/zookeeper/config": "", "/zookeeper/quota": "",
		"/brokers": "", "/brokers/ids": "", "/brokers/topics": "", "/brokers/topics/" + m.Story.Name(story.Index, "inference"): `{"partitions":{"0":[0]},"version":3}`,
		"/brokers/ids/0": fmt.Sprintf(`{"listener_security_protocol_map":{"PLAINTEXT":"PLAINTEXT"},"endpoints":["PLAINTEXT://%s:9092"],"host":"%s","port":9092,"version":5}`, m.FQDN(), m.FQDN()),
		"/config":        "", "/config/users": "", "/controller": `{"version":2,"brokerid":0}`,
		sched:             "",
		sched + "/leader": m.Hostname,
		sched + "/db":     fmt.Sprintf("postgresql://scheduler:%s@%s:5432/%s", b.DBPassword, m.PrivateIP, world.AppDB(m)),
	}
	for i := range m.Seed.Int("zk/jobs", 30) { // what the scheduler remembers of the work it handed out
		tree[fmt.Sprintf("%s/jobs/%010d", sched, 400+m.Seed.Int("zk/first", 9000)+i)] = fmt.Sprintf(`{"node":%q,"gpus":%d,"state":"done"}`, world.Peers(m)[i%4].Name, 1<<m.Seed.Int(fmt.Sprint("zk/gpus", i), 4))
		tree[sched+"/jobs"] = ""
	}
	s.sources = wire.SourcesOf(d, "zookeeper", func(q *wire.Quota) *store {
		st := &store{nodes: map[string]node{}, q: q}
		for p, v := range tree {
			st.nodes[p] = node{data: v}
		}
		return st
	})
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
	m := s.d.Seen(c.Sess.Src.Addr()).Machine
	st := s.sources.For(c.Sess.Src.Addr())
	st.mu.Lock()
	count := len(st.nodes)
	st.mu.Unlock()
	seen := telemetry.Counter(m, "zk/packets", 1.7, now)
	mean := 0.1 + float64(m.Seed.Int("zk/mean", 9000))/1e4
	others := 1 + m.Seed.Int("zk/others", 5) // clients on other machines
	brief := fmt.Sprintf("Latency min/avg/max: 0/%.4f/%d\nReceived: %d\nSent: %d\nConnections: %d\nOutstanding: 0\nZxid: 0x%x\nMode: standalone\nNode count: %d\n",
		mean, 61+m.Seed.Int("zk/latency", 80), seen, seen+212, others+2, 0x1a00+seen/40, count)
	client := func(a string, n int64) string {
		return fmt.Sprintf(" /%s[1](queued=0,recved=%d,sent=%d)\n", a, n, n)
	}
	// Together they have sent no more than has been received: some have come and gone.
	clients := client(fmt.Sprintf("%s:%d", m.PrivateIP, 40000+m.Seed.Int("zk/a", 9000)), seen/2)
	for i := range others {
		clients += client(fmt.Sprintf("%s:%d", world.Peers(m)[i].IP, 40000+m.Seed.Int(fmt.Sprint("zk/b", i), 9000)), seen/int64(4<<i))
	}
	clients += fmt.Sprintf(" /%s[0](queued=0,recved=1,sent=0)\n", c.Sess.Src)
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
		// One directory holds both, so both have its size: the logs, which are made 64 MiB long, and the snapshots.
		size := int64(1+m.Seed.Int("zk/logs", 6))*(64<<20+16) + int64(2+m.Seed.Int("zk/snaps", 4))*int64(600+count*70+m.Seed.Int("zk/snap", 400))
		return "clientPort=2181\nsecureClientPort=-1\ndataDir=/var/lib/zookeeper/version-2\ndataDirSize=" + strconv.FormatInt(size, 10) + "\ndataLogDir=/var/lib/zookeeper/version-2\ndataLogSize=" + strconv.FormatInt(size, 10) + "\ntickTime=2000\nmaxClientCnxns=60\nminSessionTimeout=4000\nmaxSessionTimeout=40000\nclientPortListenBacklog=-1\nserverId=0\n"
	case "envi":
		return "Environment:\nzookeeper.version=" + version + "\nhost.name=" + m.FQDN() + "\njava.version=" + world.Java.Version + "\njava.vendor=Ubuntu\njava.home=/usr/lib/jvm/java-21-openjdk-amd64\njava.library.path=/usr/java/packages/lib:/usr/lib/x86_64-linux-gnu/jni:/lib/x86_64-linux-gnu:/usr/lib/x86_64-linux-gnu:/usr/lib/jni:/lib:/usr/lib\njava.io.tmpdir=/tmp\njava.compiler=<NA>\nos.name=Linux\nos.arch=amd64\nos.version=" + m.Versions.Kernel + "\nuser.name=zookeeper\nuser.home=/opt/zookeeper\nuser.dir=/opt/zookeeper\nos.memory.free=" + strconv.Itoa(900+int(m.Story.Gauge("zk/free", 0, 60, now))) + "MB\nos.memory.max=1000MB\nos.memory.total=1000MB\n"
	case "mntr":
		return fmt.Sprintf("zk_version\t%s\nzk_server_state\tstandalone\nzk_avg_latency\t%.4f\nzk_max_latency\t%d\nzk_min_latency\t0\nzk_packets_received\t%d\nzk_packets_sent\t%d\nzk_num_alive_connections\t%d\nzk_outstanding_requests\t0\nzk_znode_count\t%d\nzk_watch_count\t5\nzk_ephemerals_count\t2\nzk_approximate_data_size\t%d\nzk_open_file_descriptor_count\t%d\nzk_max_file_descriptor_count\t1048576\nzk_uptime\t%d\n",
			version, mean, 61+m.Seed.Int("zk/latency", 80), seen, seen+212, others+2, count, 44+count*40, 62+m.Seed.Int("zk/files", 40), m.Uptime(now).Milliseconds()-71_000)
	case "dump":
		return fmt.Sprintf("SessionTracker dump:\nSession Sets (2)/(2):\nephemeral nodes dump:\nSessions with Ephemerals (1):\n0x%x:\n\t/brokers/ids/0\n\t/controller\n", uint64(s.ids.Load())&^0xff)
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
	noNode     = -101
	badVersion = -103
	nodeExists = -110
	notEmpty   = -111
	badPath    = -8 // bad arguments
	noKnown    = -6 // unimplemented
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
	st := s.sources.For(c.Sess.Src.Addr())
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
		body, code := s.request(c, st, f, op)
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
func (s *service) stat(st *store, path string) []byte {
	be := binary.BigEndian
	n := st.nodes[path]
	made := uint64(s.d.Machine.Boot.UnixMilli() + int64(len(path))*3107)
	at, zxid := made, uint64(0x1a)
	if !n.at.IsZero() {
		at, zxid = uint64(n.at.UnixMilli()), uint64(0x1a00+telemetry.Counter(s.d.Machine, "zk/packets", 1.7, n.at)/40)
		if n.version == 0 {
			made = at
		}
	}
	b := be.AppendUint64(be.AppendUint64(nil, 0x1a), zxid)
	b = be.AppendUint64(be.AppendUint64(b, made), at)
	b = be.AppendUint32(be.AppendUint32(be.AppendUint32(b, uint32(n.version)), 0), 0)
	b = be.AppendUint64(b, 0)
	b = be.AppendUint32(be.AppendUint32(b, uint32(len(n.data))), uint32(len(st.children(path))))
	return be.AppendUint64(b, 0x1a)
}

func (st *store) children(path string) (out []string) {
	base := strings.TrimSuffix(path, "/") + "/"
	for p := range st.nodes {
		if rest, ok := strings.CutPrefix(p, base); ok && rest != "" && !strings.Contains(rest, "/") {
			out = append(out, rest)
		}
	}
	slices.Sort(out)
	return out
}

// create adds a node. What the client's session would take with it when it ends stays.
func (st *store) create(p, v string, flags int32) (made string, code int) {
	if !strings.HasPrefix(p, "/") || len(p) > 1024 || strings.HasSuffix(p, "/") && flags&2 == 0 || strings.Contains(p, "//") {
		return "", badPath
	}
	if flags&2 != 0 {
		p += fmt.Sprintf("%010d", st.next)
		st.next++
	}
	up := p[:max(1, strings.LastIndexByte(p, '/'))]
	if _, ok := st.nodes[up]; !ok {
		return "", noNode
	}
	if _, ok := st.nodes[p]; ok {
		return "", nodeExists
	}
	if len(st.nodes) >= maxNodes || !st.q.Add(len(p)+len(v)+64) {
		return "", -1 // system error
	}
	st.nodes[p] = node{data: v, at: time.Now()}
	return p, 0
}

func (s *service) request(c *svc.Conn, st *store, f *fields, op int32) (body []byte, code int) {
	st.mu.Lock()
	defer st.mu.Unlock()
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
		wire.Keep(s.d, c.Sess, v, "zookeeper "+path)
		wire.Ransom(c.Sess, path, v)
		if op == 5 {
			n, ok := st.nodes[path]
			ver := f.num()
			switch {
			case f.bad:
				return nil, 0
			case !ok:
				return nil, noNode
			case ver != -1 && ver != n.version:
				return nil, badVersion
			case !st.q.Add(len(v) - len(n.data)):
				return nil, -1
			}
			st.nodes[path] = node{v, n.version + 1, time.Now()}
			return s.stat(st, path), 0
		}
		for range min(f.num(), 64) { // who may do what
			f.num()
			f.str()
			f.str()
		}
		flags := f.num()
		if f.bad {
			return nil, 0
		}
		made, code := st.create(path, v, flags)
		if code != 0 {
			return nil, code
		}
		if body = str(nil, made); op == 15 {
			body = append(body, s.stat(st, made)...)
		}
		return body, 0
	}
	wire.Command(c.Sess, name+" "+path)
	n, ok := st.nodes[path]
	if !ok {
		return nil, noNode
	}
	switch op {
	case 2:
		switch ver := f.num(); {
		case ver != -1 && ver != n.version:
			return nil, badVersion
		case len(st.children(path)) > 0:
			return nil, notEmpty
		}
		st.q.Add(-len(path) - len(n.data) - 64)
		delete(st.nodes, path)
		return nil, 0
	case 4:
		body = str(nil, n.data)
	case 6:
		body = str(str(binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, 1), 31), "world"), "anyone")
	case 8, 12:
		l := st.children(path)
		body = binary.BigEndian.AppendUint32(nil, uint32(len(l)))
		for _, n := range l {
			body = str(body, n)
		}
	}
	if op == 8 {
		return body, 0
	}
	return append(body, s.stat(st, path)...), 0
}
