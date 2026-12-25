package cloud

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/grpc"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/cluster"
)

type etcdLease struct {
	ttl uint64
	end time.Time
}

// etcdErr is an error as etcd gives it to a client.
type etcdErr struct {
	code int
	msg  string
}

func (e *etcdErr) Error() string { return e.msg }

var (
	errEtcdKey     = &etcdErr{grpc.InvalidArgument, "etcdserver: key is not provided"}
	errEtcdSpace   = &etcdErr{grpc.ResourceExhausted, "etcdserver: mvcc: database space exceeded"}
	errEtcdOps     = &etcdErr{grpc.InvalidArgument, "etcdserver: too many operations in txn request"}
	errEtcdFuture  = &etcdErr{grpc.OutOfRange, "etcdserver: mvcc: required revision is a future revision"}
	errEtcdOld     = &etcdErr{grpc.OutOfRange, "etcdserver: mvcc: required revision has been compacted"}
	errEtcdNoLease = &etcdErr{grpc.NotFound, "etcdserver: requested lease not found"}
	errEtcdMembers = &etcdErr{grpc.Unknown, "etcdserver: re-configuration failed due to not enough started members"}
	errEtcdAuth    = &etcdErr{grpc.InvalidArgument, "etcdserver: authentication failed, invalid user ID or password"}
)

// etcdMsg is a message with its fields by number.
type etcdMsg struct {
	num  map[int]uint64
	text map[int]string
	list map[int][]string // of a field that repeats, the first 129
}

func etcdParse(b string) (m etcdMsg, ok bool) {
	m = etcdMsg{map[int]uint64{}, map[int]string{}, map[int][]string{}}
	ok = wire([]byte(b), func(n int, v uint64, p []byte) {
		switch {
		case n > 64: // none has more
		case p == nil:
			m.num[n] = v
		default:
			m.text[n] = string(p)
			if len(m.list[n]) <= 128 {
				m.list[n] = append(m.list[n], m.text[n])
			}
		}
	})
	return m, ok
}

// pn is a field with a number, or nothing for 0.
func pn[T int | int64 | uint32 | uint64](field int, n T) string {
	if n == 0 {
		return ""
	}
	h := binary.AppendUvarint(nil, uint64(field<<3)) //nolint:gosec // a number of ours
	return string(binary.AppendUvarint(h, uint64(n)))
}

func (k etcdKey) message(value bool) string {
	s := pb(1, k.key) + pn(2, k.created) + pn(3, k.mod) + pn(4, k.version)
	if value && k.value != "" {
		s += pb(5, k.value)
	}
	return s + pn(6, k.lease)
}

// etcdHeader is the header of every answer.
func (n *etcdNotes) header(r *web.Req) string {
	id, _ := strconv.ParseUint(etcdCluster, 10, 64)
	member, _ := strconv.ParseUint(etcdMember, 10, 64)
	return pb(1, pn(1, id)+pn(2, member)+pn(3, n.rev(r))+pn(4, etcdTerm))
}

// compacted is the oldest revision that is left: the API server throws the older ones away every five minutes.
func compacted(r *web.Req) int64 { return compactedAt(world.Home(r.M), r.Now) }

func compactedAt(m *identity.Machine, now time.Time) int64 {
	return cluster.Rev(m, now.Truncate(5*time.Minute).Add(-5*time.Minute))
}

func (n *etcdNotes) read(r *web.Req, q etcdMsg) (string, error) {
	k := q.text[1]
	r.Command("range "+event.Cut(k, 300), nil)
	if k == "" {
		return "", errEtcdKey
	}
	switch rev := int64(q.num[4]); { //nolint:gosec // compared only
	case rev > n.rev(r):
		return "", errEtcdFuture
	case rev > 0 && rev < compacted(r):
		return "", errEtcdOld
	}
	l := n.within(r, k, q.text[2])
	if q.num[5] != 0 || q.num[6] != 0 {
		slices.SortStableFunc(l, func(a, b etcdKey) int {
			c := 0
			switch q.num[6] {
			case 0:
				c = cmp.Compare(a.key, b.key)
			case 1:
				c = cmp.Compare(a.version, b.version)
			case 2:
				c = cmp.Compare(a.created, b.created)
			case 3:
				c = cmp.Compare(a.mod, b.mod)
			case 4:
				c = cmp.Compare(a.value, b.value)
			}
			if q.num[5] == 2 {
				return -c
			}
			return c
		})
	}
	all, more, out := len(l), uint64(0), strings.Builder{}
	if most := q.num[3]; most > 0 && most < uint64(all) {
		l, more = l[:most], 1
	}
	if q.num[9] == 0 {
		for _, x := range l {
			out.WriteString(pb(2, x.message(q.num[8] == 0)))
		}
	} else {
		more = 0
	}
	return n.header(r) + out.String() + pn(3, more) + pn(4, all), nil
}

func (n *etcdNotes) write(r *web.Req, q etcdMsg) (string, error) {
	k, v := q.text[1], q.text[2]
	r.Command("put "+event.Cut(k, 300), map[string]any{"value": event.Cut(v, 4096)})
	if len(v) > 4096 {
		sum, _ := r.Deps.Quarantine.Put([]byte(v))
		r.Log(event.Event{Kind: event.FileUpload, File: event.Cut(k, 300), SHA256: sum, Size: int64(len(v))})
	}
	switch {
	case k == "":
		return "", errEtcdKey
	case len(k)+len(v) > 3<<19:
		return "", &etcdErr{grpc.InvalidArgument, "etcdserver: request is too large"}
	case q.num[3] != 0 && !n.lives(r, q.num[3]):
		return "", errEtcdNoLease
	}
	old, _, ok := n.put(r, k, v, q.num[3])
	if !ok {
		return "", errEtcdSpace
	}
	if q.num[4] != 0 && old.version > 0 {
		return n.header(r) + pb(2, old.message(true)), nil
	}
	return n.header(r), nil
}

func (n *etcdNotes) remove(r *web.Req, q etcdMsg) (string, error) {
	if q.text[1] == "" {
		return "", errEtcdKey
	}
	l := n.within(r, q.text[1], q.text[2])
	r.Command("delete "+event.Cut(q.text[1], 300), map[string]any{"keys": len(l)})
	if len(l) > 0 {
		n.del(r, l)
	}
	out := n.header(r) + pn(2, len(l))
	if q.num[3] != 0 {
		for _, x := range l {
			out += pb(3, x.message(true))
		}
	}
	return out, nil
}

// txn does what follows from its comparisons. Each of its operations is an event of its own.
func (n *etcdNotes) txn(r *web.Req, q etcdMsg, depth int) (string, error) {
	if depth > 3 || max(len(q.list[1]), len(q.list[2]), len(q.list[3])) > 128 {
		return "", errEtcdOps
	}
	yes := true
	for _, s := range q.list[1] {
		c, ok := etcdParse(s)
		if !ok || c.text[3] == "" {
			return "", errEtcdKey
		}
		var k etcdKey // of a key that is not there, all numbers are 0
		if l := n.within(r, c.text[3], ""); len(l) > 0 {
			k = l[0]
		}
		var d int
		switch c.num[2] {
		case 0:
			d = cmp.Compare(uint64(k.version), c.num[4]) //nolint:gosec // it only grows
		case 1:
			d = cmp.Compare(uint64(k.created), c.num[5]) //nolint:gosec // as above
		case 2:
			d = cmp.Compare(uint64(k.mod), c.num[6]) //nolint:gosec // as above
		case 3:
			if d = strings.Compare(k.value, c.text[7]); k.version == 0 {
				yes = false
			}
		case 4:
			d = cmp.Compare(k.lease, c.num[8])
		}
		yes = yes && [4]bool{d == 0, d > 0, d < 0, d != 0}[c.num[1]&3]
	}
	do, out := q.list[3], ""
	if yes {
		do = q.list[2]
	}
	for _, s := range do {
		op, ok := etcdParse(s)
		if !ok {
			return "", errEtcdKey
		}
		for i, f := range []func(etcdMsg) (string, error){
			func(q etcdMsg) (string, error) { return n.read(r, q) },
			func(q etcdMsg) (string, error) { return n.write(r, q) },
			func(q etcdMsg) (string, error) { return n.remove(r, q) },
			func(q etcdMsg) (string, error) { return n.txn(r, q, depth+1) },
		} {
			if op.list[i+1] == nil {
				continue
			}
			in, _ := etcdParse(op.text[i+1])
			a, err := f(in)
			if err != nil {
				return "", err
			}
			if out += pb(3, pb(i+1, a)); len(out) > 2<<20 {
				return "", errEtcdOps
			}
		}
	}
	return n.header(r) + pn(2, pick(yes, 1, 0)) + out, nil
}

// lives reports whether a lease is there.
func (n *etcdNotes) lives(r *web.Req, id uint64) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	l, ok := n.leases[id]
	return ok && r.Now.Before(l.end)
}

// lease numbers a new lease as etcd does: the end of the member's number, then the time that it came up.
func (n *etcdNotes) lease(r *web.Req, id, ttl uint64) (uint64, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	maps.DeleteFunc(n.leases, func(_ uint64, l etcdLease) bool { return !r.Now.Before(l.end) })
	if n.leases == nil {
		n.leases = map[uint64]etcdLease{}
	}
	if len(n.leases) >= 256 || ttl == 0 || ttl > 9e9 {
		return 0, false
	}
	for next := etcdLeases(r) + uint64(etcdRev(r)); id == 0 || n.leases[id].ttl > 0; next++ { //nolint:gosec // never below 0
		id = next
	}
	n.leases[id] = etcdLease{ttl, r.Now.Add(time.Duration(min(ttl, 1<<32)) * time.Second)} //nolint:gosec // years at most
	return id, true
}

func etcdLeases(r *web.Req) uint64 {
	return 0x694d<<48 | uint64(r.M.Boot.UnixMilli()+14000)&(1<<40-1)<<8 //nolint:gosec // after 1970
}

func (n *etcdNotes) drop(r *web.Req, id uint64) bool {
	if !n.lives(r, id) {
		return false
	}
	var l []etcdKey
	for _, k := range n.all(r) {
		if k.lease == id {
			l = append(l, k)
		}
	}
	if len(l) > 0 {
		n.del(r, l)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	delete(n.leases, id)
	return true
}

// user changes the users and roles. what is the method's name without "Auth".
func (n *etcdNotes) user(r *web.Req, what string, q etcdMsg) (string, error) {
	name, second := q.text[1], q.text[2]
	switch what {
	case "UserAdd", "UserChangePassword":
		r.Log(event.Event{Kind: event.Command, Command: what + " " + event.Cut(name, 200), User: event.Cut(name, 200), Password: event.Cut(second, 400)})
	case "UserList", "RoleList", "AuthStatus":
	default:
		r.Command(strings.TrimSpace(what+" "+event.Cut(name, 200)+" "+event.Cut(second, 200)), nil)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	precondition := func(s string) (string, error) {
		return "", &etcdErr{grpc.FailedPrecondition, "etcdserver: " + s}
	}
	_, is := n.users[name]
	names := func(l []string) (s string) {
		slices.Sort(l)
		for _, x := range l {
			s += pb(2, x)
		}
		return s
	}
	switch what {
	case "UserList":
		return names(slices.Collect(maps.Keys(n.users))), nil
	case "RoleList":
		return names(n.roles), nil
	case "AuthStatus":
		return pn(2, pick(n.locked, 1, 0)) + pn(3, n.auth+1), nil
	case "UserAdd":
		switch {
		case name == "":
			return "", &etcdErr{grpc.InvalidArgument, "etcdserver: user name is empty"}
		case is:
			return precondition("user name already exists")
		case len(n.users) >= 32 || len(name)+len(second) > 4096:
			return "", errEtcdSpace
		case n.users == nil:
			n.users = map[string]string{}
		}
		n.users[name] = second
	case "RoleAdd":
		if slices.Contains(n.roles, name) {
			return precondition("role name already exists")
		}
		if len(n.roles) >= 32 || len(name) > 1024 {
			return "", errEtcdSpace
		}
		n.roles = append(n.roles, name)
	case "RoleDelete", "RoleGet", "RoleGrantPermission", "RoleRevokePermission":
		if i := slices.Index(n.roles, name); i < 0 {
			return precondition("role name not found")
		} else if what == "RoleDelete" {
			n.roles = slices.Delete(n.roles, i, i+1)
		}
	case "UserDelete", "UserGet", "UserChangePassword", "UserGrantRole", "UserRevokeRole":
		switch {
		case !is:
			return precondition("user name not found")
		case what == "UserDelete":
			delete(n.users, name)
		case what == "UserChangePassword":
			n.users[name] = second
		case what == "UserGrantRole" && !slices.Contains(n.roles, second):
			return precondition("role name not found")
		}
	case "AuthEnable":
		if _, ok := n.users["root"]; !ok {
			return precondition("root user does not exist")
		}
		if !slices.Contains(n.roles, "root") {
			return precondition("root user does not have root role")
		}
		n.locked = true
	case "AuthDisable":
		n.locked = false
	}
	if !strings.HasSuffix(what, "Get") {
		n.auth++
	}
	return "", nil
}

// etcdMethods is what etcdctl and the libraries of etcd call.
func etcdMethods(notes *web.PerSource[etcdNotes]) func(*web.Req) *grpc.Server {
	return func(r *web.Req) *grpc.Server {
		s := &grpc.Server{Methods: map[string]grpc.Handler{}}
		n := notes.For(r)
		s.Begun = func(c *grpc.Call) {
			r.Now = time.Now().UTC()
			h := map[string]string{}
			for k, v := range c.Meta {
				if k[0] != ':' {
					h[event.Cut(k, 100)] = event.Cut(v, 1024)
				}
			}
			r.Header.Set("User-Agent", c.Meta["user-agent"])
			r.Log(event.Event{Kind: event.HTTPRequest, Method: event.Cut(c.Meta[":method"], 40), Host: event.Cut(c.Meta[":authority"], 300), Path: event.Cut(c.Method, 1024),
				UserAgent: event.Cut(c.Meta["user-agent"], 512), Data: map[string]any{"headers": h, "status": http.StatusOK, "grpc": true}})
		}
		// allowed is what etcd asks of a call once there are users.
		allowed := func(c *grpc.Call) error {
			n.mu.Lock()
			defer n.mu.Unlock()
			switch t := c.Meta["token"]; {
			case !n.locked:
				return nil
			case t == "":
				return &etcdErr{grpc.InvalidArgument, "etcdserver: user name is empty"}
			case t != n.token(r):
				return &etcdErr{grpc.Unauthenticated, "etcdserver: invalid auth token"}
			}
			return nil
		}
		// on adds a method. stream says that its call goes on after an answer. do gives the message without the header, if
		// it does not begin with one itself.
		on := func(path string, stream bool, do func(c *grpc.Call, q etcdMsg) (string, error)) {
			open := strings.HasSuffix(path, "Authenticate") || strings.HasSuffix(path, "/Status")
			s.Methods["/etcdserverpb."+path] = func(c *grpc.Call, b []byte) {
				r.Now = time.Now().UTC()
				q, ok := etcdParse(string(b))
				if !ok {
					c.End(grpc.Internal, "grpc: error unmarshalling request: proto: illegal wireType 7")
					return
				}
				err := error(nil)
				if !open {
					err = allowed(c)
				}
				var out string
				if err == nil {
					out, err = do(c, q)
				}
				if e, bad := err.(*etcdErr); bad { //nolint:errorlint // nothing wraps them
					c.End(e.code, e.msg)
					return
				}
				if out != "" {
					c.Send(out)
				}
				if !stream {
					c.End(grpc.OK, "")
				}
			}
		}
		plain := func(path string, do func(q etcdMsg) (string, error)) {
			on(path, false, func(_ *grpc.Call, q etcdMsg) (string, error) {
				out, err := do(q)
				return n.header(r) + out, err
			})
		}

		on("KV/Range", false, func(_ *grpc.Call, q etcdMsg) (string, error) { return n.read(r, q) })
		on("KV/Put", false, func(_ *grpc.Call, q etcdMsg) (string, error) { return n.write(r, q) })
		on("KV/DeleteRange", false, func(_ *grpc.Call, q etcdMsg) (string, error) { return n.remove(r, q) })
		on("KV/Txn", false, func(_ *grpc.Call, q etcdMsg) (string, error) { return n.txn(r, q, 0) })
		plain("KV/Compact", func(q etcdMsg) (string, error) {
			r.Command("compact "+fmt.Sprint(q.num[1]), nil)
			switch rev := int64(q.num[1]); { //nolint:gosec // compared only
			case rev > n.rev(r):
				return "", errEtcdFuture
			case rev <= compacted(r):
				return "", errEtcdOld
			}
			return "", nil
		})

		on("Watch/Watch", true, func(c *grpc.Call, q etcdMsg) (string, error) {
			w, _ := etcdParse(q.text[1])
			if q.list[1] == nil {
				if q.list[2] != nil {
					id, _ := etcdParse(q.text[2])
					return n.header(r) + pn(2, id.num[1]) + pn(4, 1), nil
				}
				return n.header(r) + pn(2, ^uint64(0)), nil // progress, of all watches
			}
			r.Command("watch "+event.Cut(w.text[1], 300), nil)
			c.Send(n.header(r) + pn(2, w.num[7]) + pn(3, 1))
			if from := int64(w.num[3]); from > 0 && from < compacted(r) { //nolint:gosec // compared only
				return n.header(r) + pn(2, w.num[7]) + pn(4, 1) + pn(5, compacted(r)), nil
			}
			return "", nil
		})

		plain("Lease/LeaseGrant", func(q etcdMsg) (string, error) {
			r.Command("lease grant "+fmt.Sprint(q.num[1]), nil)
			if q.num[2] != 0 && n.lives(r, q.num[2]) {
				return "", &etcdErr{grpc.FailedPrecondition, "etcdserver: lease already exists"}
			}
			id, ok := n.lease(r, q.num[2], q.num[1])
			if !ok {
				return "", &etcdErr{grpc.OutOfRange, "etcdserver: too large lease TTL"}
			}
			return pn(2, id) + pn(3, q.num[1]), nil
		})
		plain("Lease/LeaseRevoke", func(q etcdMsg) (string, error) {
			if !n.drop(r, q.num[1]) {
				return "", errEtcdNoLease
			}
			return "", nil
		})
		on("Lease/LeaseKeepAlive", true, func(_ *grpc.Call, q etcdMsg) (string, error) {
			id := q.num[1]
			n.mu.Lock()
			l, ok := n.leases[id]
			if ok = ok && r.Now.Before(l.end); ok {
				l.end = r.Now.Add(time.Duration(min(l.ttl, 1<<32)) * time.Second) //nolint:gosec // years at most
				n.leases[id] = l
			}
			n.mu.Unlock()
			return n.header(r) + pn(2, id) + pn(3, pick(ok, l.ttl, 0)), nil
		})
		plain("Lease/LeaseTimeToLive", func(q etcdMsg) (string, error) {
			id := q.num[1]
			if !n.lives(r, id) {
				return pn(2, id) + pn(3, ^uint64(0)), nil
			}
			n.mu.Lock()
			l := n.leases[id]
			n.mu.Unlock()
			out := pn(2, id) + pn(3, int64(l.end.Sub(r.Now)/time.Second)) + pn(4, l.ttl)
			if q.num[2] != 0 {
				for _, k := range n.all(r) {
					if k.lease == id {
						out += pb(5, k.key)
					}
				}
			}
			return out, nil
		})
		plain("Lease/LeaseLeases", func(etcdMsg) (out string, _ error) {
			n.mu.Lock()
			defer n.mu.Unlock()
			for _, id := range slices.Sorted(maps.Keys(n.leases)) {
				if r.Now.Before(n.leases[id].end) {
					out += pb(2, pn(1, id))
				}
			}
			return out, nil
		})

		member, _ := strconv.ParseUint(etcdMember, 10, 64)
		plain("Cluster/MemberList", func(etcdMsg) (string, error) {
			return pb(2, pn(1, member)+pb(2, "default")+pb(3, "http://localhost:2380")+pb(4, "http://0.0.0.0:2379")), nil
		})
		for _, m := range []string{"MemberAdd", "MemberRemove", "MemberUpdate", "MemberPromote"} {
			plain("Cluster/"+m, func(q etcdMsg) (string, error) {
				r.Command(strings.TrimSpace(m+" "+event.Cut(strings.Join(q.list[pick(m == "MemberAdd", 1, 2)], " "), 1024)), map[string]any{"id": fmt.Sprintf("%x", q.num[1])})
				if m != "MemberAdd" && q.num[1] != member {
					return "", &etcdErr{grpc.NotFound, "etcdserver: member not found"}
				}
				return "", errEtcdMembers
			})
		}

		plain("Maintenance/Status", func(etcdMsg) (string, error) {
			index, used := n.rev(r)+4100, len(n.file(r))
			return pb(2, etcdVersion) + pn(3, max(etcdSize(r), used)) + pn(4, member) + pn(5, index) + pn(6, etcdTerm) + pn(7, index) + pn(9, used), nil
		})
		plain("Maintenance/Alarm", func(etcdMsg) (string, error) { return "", nil })
		plain("Maintenance/Defragment", func(etcdMsg) (string, error) { r.Command("defrag", nil); return "", nil })
		for _, m := range []string{"Hash", "HashKV"} {
			plain("Maintenance/"+m, func(etcdMsg) (string, error) {
				h := crc32.NewIEEE()
				for _, k := range n.all(r) {
					_, _ = h.Write([]byte(k.message(true)))
				}
				if m == "Hash" {
					return pn(2, h.Sum32()), nil
				}
				return pn(2, h.Sum32()) + pn(3, compacted(r)), nil
			})
		}
		plain("Maintenance/MoveLeader", func(etcdMsg) (string, error) {
			return "", &etcdErr{grpc.FailedPrecondition, "etcdserver: bad leader transferee"}
		})
		on("Maintenance/Snapshot", true, func(c *grpc.Call, _ etcdMsg) (string, error) {
			r.Command("snapshot", nil)
			b := n.file(r)
			c.Stream(len(b), etcdSnapshot(n.header(r), b, etcdSize(r)))
			return "", nil
		})

		on("Auth/Authenticate", false, func(_ *grpc.Call, q etcdMsg) (string, error) {
			r.Login(event.Cut(q.text[1], 200), event.Cut(q.text[2], 400), "etcd")
			n.mu.Lock()
			locked, want := n.locked, n.users[q.text[1]]
			token := n.token(r)
			n.mu.Unlock()
			switch {
			case !locked:
				return "", &etcdErr{grpc.FailedPrecondition, "etcdserver: authentication is not enabled"}
			case want == "" || want != q.text[2]:
				return "", errEtcdAuth
			}
			return n.header(r) + pb(2, token), nil
		})
		for _, m := range []string{"AuthEnable", "AuthDisable", "AuthStatus", "UserAdd", "UserGet", "UserList", "UserDelete", "UserChangePassword", "UserGrantRole", "UserRevokeRole", "RoleAdd", "RoleGet", "RoleList", "RoleDelete", "RoleGrantPermission", "RoleRevokePermission"} {
			plain("Auth/"+m, func(q etcdMsg) (string, error) { return n.user(r, m, q) })
		}
		return s
	}
}

// token is what one who has logged in shows: sixteen letters and the revision, as etcd's simple tokens are.
func (n *etcdNotes) token(r *web.Req) string {
	b := []byte(r.M.Seed.Hex(fmt.Sprintf("etcd/token/%s/%d", r.Sess.Src.Addr(), n.auth), 32))
	var out bytes.Buffer
	for i := 0; i < len(b); i += 2 {
		out.WriteByte("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"[(int(b[i])*7+int(b[i+1]))%52])
	}
	return fmt.Sprintf("%s.%d", out.String(), 4100+etcdLeases(r)>>8&0xfff)
}
