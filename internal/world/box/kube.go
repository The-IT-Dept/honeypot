package box

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/yamlsize"
)

// Object is something a source made in the cluster.
type Object struct {
	Kind     string // plural: "pods"
	NS, Name string
	At       int64
	Body     json.RawMessage // as it was sent
	Done     int64           `json:",omitempty"` // when a pod's command ended
	Exit     int             `json:",omitempty"`
}

// Key names an object in Cluster.Gone.
func (o Object) Key() string { return o.Kind + "/" + o.NS + "/" + o.Name }

// Cluster is what a source did to Kubernetes.
type Cluster struct {
	Made []Object // oldest first
	Gone []string // keys of the cluster's own objects that were deleted
	// Boots says of each node that the source restarted when it went down and when it began again, in Unix seconds.
	Boots   map[string][2]int64 `json:",omitempty"`
	Evicted map[string]int64    `json:",omitempty"` // when the node went down whose pods were given up last
	Lost    []Lost              `json:",omitempty"` // the pods that were, until the node hears of it
}

// Lost is a pod on a node that has been away for too long.
type Lost struct {
	Key, Node string
	At        int64
}

// OpenCluster reads the record of the source whose files o has.
func OpenCluster(o *vfs.Overlay) (c Cluster) {
	Load(o, "kube", &c)
	return c
}

var kubeLock sync.Mutex

// ChangeCluster edits it.
func ChangeCluster(o *vfs.Overlay, f func(*Cluster)) {
	kubeLock.Lock()
	defer kubeLock.Unlock()
	c := OpenCluster(o)
	f(&c)
	Store(o, "kube", c)
}

// Put adds an object or replaces the one of that name. The oldest go when there is too much.
func (c *Cluster) Put(o Object) {
	c.Gone = slices.DeleteFunc(c.Gone, func(k string) bool { return k == o.Key() })
	c.Made = append(slices.DeleteFunc(c.Made, func(x Object) bool { return x.Key() == o.Key() }), o)
	for sum := 0; ; sum = 0 {
		for _, x := range c.Made {
			sum += len(x.Body) + 200
		}
		if len(c.Made) <= maxMade && sum <= vfs.MaxState*3/4 {
			return
		}
		c.Made = c.Made[1:]
	}
}

// Delete takes an object away, and what was made for it.
func (c *Cluster) Delete(key string) {
	c.Made = slices.DeleteFunc(c.Made, func(x Object) bool { return x.Key() == key || x.Owner() == key })
	if !slices.Contains(c.Gone, key) && len(c.Gone) < 4*maxMade { // it may have been a changed one of the cluster's own
		c.Gone = append(c.Gone, key)
	}
}

// Has reports whether the source made the object.
func (c Cluster) Has(key string) bool {
	return slices.ContainsFunc(c.Made, func(x Object) bool { return x.Key() == key })
}

// manifest is the part of an object that says what would run.
type manifest struct {
	Metadata struct {
		Name, Namespace, GenerateName string
		Labels                        map[string]string
		OwnerReferences               []struct{ Kind, Name string }
	}
	Type       string
	Data       map[string]string
	StringData map[string]string
	RoleRef    struct{ Kind, Name string }
	Spec       struct {
		podSpec
		Schedule    string
		Replicas    *int
		Template    struct{ Spec podSpec }
		JobTemplate struct {
			Spec struct{ Template struct{ Spec podSpec } }
		}
	}
}

type podSpec struct {
	HostPID, HostNetwork, HostIPC bool
	RestartPolicy                 string
	NodeName, ServiceAccountName  string
	AutomountServiceAccountToken  *bool
	Volumes                       []struct {
		Name     string
		HostPath *struct{ Path string }
	}
	InitContainers, Containers, EphemeralContainers []podContainer
}

type podContainer struct {
	Name, Image, WorkingDir string
	Command, Args           []string
	Stdin, TTY              bool
	Env                     []struct{ Name, Value string }
	VolumeMounts            []struct{ Name, MountPath string }
	SecurityContext         struct {
		Privileged   bool
		Capabilities struct{ Add []string }
	}
	Resources struct{ Limits map[string]any }
}

// waits reports whether a container does nothing until somebody attaches to it and types.
func (c podContainer) waits() bool {
	a := slices.Concat(c.Command, c.Args)
	return c.Stdin && (len(a) == 0 || len(a) == 1 && IsShell(a[0]))
}

// read decodes what it can of an object: a field of the wrong type is only left out.
func read(b []byte) (m manifest) {
	_ = json.Unmarshal(b, &m)
	return m
}

// Owner is the key of the object that made a pod: the deployment rather than its replica set.
func (o Object) Owner() string {
	if o.Kind != "pods" {
		return ""
	}
	m := read(o.Body)
	if len(m.Metadata.OwnerReferences) == 0 {
		return ""
	}
	r := m.Metadata.OwnerReferences[0]
	if i := strings.LastIndexByte(r.Name, '-'); r.Kind == "ReplicaSet" && i > 0 { // which belongs to a deployment itself
		return "deployments/" + o.NS + "/" + r.Name[:i]
	}
	return strings.ToLower(r.Kind) + "s/" + o.NS + "/" + r.Name
}

func (m manifest) pod() (podSpec, bool) {
	for _, p := range []podSpec{m.Spec.JobTemplate.Spec.Template.Spec, m.Spec.Template.Spec, m.Spec.podSpec} {
		if len(p.Containers) > 0 {
			return p, true
		}
	}
	return podSpec{}, false
}

// Images lists the images of an object, separated by commas.
func (o Object) Images() string {
	p, _ := read(o.Body).pod()
	var l []string
	for _, c := range p.Containers {
		l = append(l, c.Image)
	}
	return strings.Join(l, ",")
}

// Replicas is how many pods an object asks for.
func (o Object) Replicas() int {
	if n := read(o.Body).Spec.Replicas; n != nil && *n >= 0 && *n < 1000 {
		return *n
	}
	return 1
}

// HostNet reports whether a pod has its node's address.
func (o Object) HostNet() bool { p, _ := read(o.Body).pod(); return p.HostNetwork }

// Schedule is a cron job's.
func (o Object) Schedule() string { return read(o.Body).Spec.Schedule }

// Role is what a binding gives.
func (o Object) Role() string { r := read(o.Body).RoleRef; return r.Kind + "/" + r.Name }

// Data is the type and the content of a secret or configuration map.
func (o Object) Data() (kind string, data map[string]string) {
	m := read(o.Body)
	if kind = m.Type; kind == "" {
		kind = "Opaque"
	}
	data = map[string]string{}
	for k, v := range m.Data {
		if b, err := base64.StdEncoding.DecodeString(v); err == nil && o.Kind == "secrets" {
			v = string(b)
		}
		data[k] = v
	}
	maps.Copy(data, m.StringData)
	return kind, data
}

// Status is a pod's phase, what kubectl shows of it, and how often it was restarted.
func (o Object) Status(now time.Time) (phase, reason string, restarts int) {
	if o.Done == 0 {
		return "Running", "Running", 0
	}
	p, _ := read(o.Body).pod()
	switch {
	case p.RestartPolicy != "Never" && (o.Exit != 0 || p.RestartPolicy != "OnFailure"):
		n := 1
		for d := now.Unix() - o.Done; d > 10<<n && n < 6; n++ {
			d -= 10 << n
		}
		return "Running", "CrashLoopBackOff", n + int(max(0, now.Unix()-o.Done-700)/300)
	case o.Exit != 0:
		return "Failed", "Error", 0
	}
	return "Succeeded", "Completed", 0
}

// line is what a container runs: its command, or the entry point of its image with its arguments. It is empty if the
// image decides alone.
func (c podContainer) line() []string {
	if len(c.Command) > 0 || len(c.Args) == 0 {
		return slices.Concat(c.Command, c.Args)
	}
	return Line(c.Image, c.Args)
}

// commands puts what the containers of a pod run in one line each, as the shell would have it, but for programs that
// only their maker knows. stays is whether one of those or a server keeps the pod up.
func (p podSpec) commands() (lines []string, stays bool) {
	for _, c := range slices.Concat(p.InitContainers, p.Containers) {
		a := c.line()
		if len(a) == 0 {
			a = strings.Fields(Command(c.Image))
		}
		if Foreign(c.Image, a) || server(a) != "" {
			stays = true
		} else if len(c.Command)+len(c.Args) > 0 && len(lines) < 8 {
			lines = append(lines, Quote(a))
		}
	}
	return lines, stays
}

// Apply puts an object in the cluster, with the pod it asks for if it is something that makes pods, and runs that pod
// here. It returns the pod's name.
func Apply(d svc.Deps, sess *svc.Session, o Object) (pod string) {
	d = Home(d)
	src := sess.Src.Addr()
	files := d.Homes.For(shell.HomeKey(src))
	if o.Kind == "pods" {
		o.Body = placed(d.Machine, o.Body)
	}
	ChangeCluster(files, func(c *Cluster) { c.Put(o) })
	if _, runs := read(o.Body).pod(); !runs {
		return ""
	}
	x := o
	if o.Kind != "pods" {
		made := pods(d.Machine, o)
		var old []Object
		runs := false
		ChangeCluster(files, func(c *Cluster) {
			c.Made = slices.DeleteFunc(c.Made, func(y Object) bool {
				if y.Owner() == o.Key() {
					old = append(old, y)
				}
				return y.Owner() == o.Key()
			})
			for i, y := range made {
				if j := slices.IndexFunc(old, func(z Object) bool {
					return bytes.Equal(z.Body, y.Body) && (o.Kind != "statefulsets" || z.Name == y.Name)
				}); j >= 0 { // only their number changed
					made[i], runs = old[j], runs || i == 0
					old = slices.Delete(old, j, j+1)
				}
				c.Put(made[i])
			}
		})
		for _, y := range old {
			Close(d, src, "pod/"+y.NS+"/"+y.Name)
		}
		if len(made) == 0 { // it was scaled to nothing
			return ""
		}
		x = made[0]
		if runs {
			return x.Name
		}
		if o.Kind == "daemonsets" { // each has a node of its own to do its work on
			sess.Go(func() {
				for _, y := range made[1:] {
					launch(d, sess, files, y)
				}
			})
		}
	}
	Close(d, src, "pod/"+x.NS+"/"+x.Name) // one of that name may be there
	if over := launch(d, sess, files, x); over != nil {
		select {
		case <-over:
		case <-time.After(150 * time.Millisecond):
		}
	}
	return x.Name
}

// launch runs what a pod's containers run. The channel is closed at its end; it is nil for one that waits for somebody,
// and one that runs already.
func launch(d svc.Deps, sess *svc.Session, files *vfs.Overlay, x Object) chan struct{} {
	p, _ := read(x.Body).pod()
	s, ok := Pod(files, d.Machine, x.NS, x.Name, "")
	if !ok {
		return nil
	}
	b := Open(d, sess.Src.Addr(), s)
	if b.launched.Swap(true) {
		return nil
	}
	if len(p.Containers) == 1 && p.Containers[0].waits() {
		return nil
	}
	args := s.Args
	l, stays := p.commands()
	if len(l) > 0 && len(p.InitContainers)+len(p.Containers) > 1 {
		args = []string{"sh", "-c", strings.Join(l, "\n")}
	}
	over := make(chan struct{})
	b.Start(sess, shell.Options{}, args, func(code int) {
		if !stays && !b.dropped.Load() {
			x.over(files, code)
		}
		close(over)
	})
	return over
}

// OpenPod is Open for a pod. Of those that one object made only the first runs from the start: the others do so once
// somebody comes to their machine, and then have done to it what they do.
func OpenPod(d svc.Deps, sess *svc.Session, s Spec) *Box {
	d = Home(d)
	files := record(d, sess)
	started, first := 0, map[string]bool{}
	for _, o := range OpenCluster(files).Made {
		if started > 3 {
			break
		}
		by := o.Owner()
		if by == "" {
			continue
		}
		if at := fmt.Sprint(o.At, by); !first[at] { // which runs already, for all of its twins
			first[at] = true
			continue
		}
		if o.Done != 0 || cmp.Or(read(o.Body).Spec.NodeName, d.Machine.Hostname) != cmp.Or(s.Node, d.Machine.Hostname) {
			continue
		}
		k := keyOf(d, sess.Src.Addr(), "pod/"+o.NS+"/"+o.Name)
		boxes.Lock()
		b := boxes.m[k]
		boxes.Unlock()
		if b != nil && b.launched.Load() {
			continue
		}
		started++
		if over := launch(d, sess, files, o); over != nil {
			select {
			case <-over:
			case <-time.After(150 * time.Millisecond):
			}
		}
	}
	return Open(d, sess.Src.Addr(), s)
}

// Ran is the pod whose output stands for a pod's: of those that one object made, only the first runs here, but for those
// of a DaemonSet.
func Ran(files *vfs.Overlay, ns, name string) string {
	l := OpenCluster(files).Made
	i := slices.IndexFunc(l, func(o Object) bool { return o.Key() == "pods/"+ns+"/"+name })
	if i < 0 || l[i].Owner() == "" {
		return name
	}
	return l[slices.IndexFunc(l, l[i].twins())].Name
}

// twins finds o and the pods that were made with it, but for a DaemonSet's, which all run.
func (o Object) twins() func(Object) bool {
	key, by := o.Key(), o.Owner()
	if strings.HasPrefix(by, "daemonsets/") {
		by = ""
	}
	return func(x Object) bool { return x.Key() == key || by != "" && x.At == o.At && x.Owner() == by }
}

// over notes that the command of a pod ended, and with it those of its twins.
func (o Object) over(files *vfs.Overlay, code int) {
	twin := o.twins()
	ChangeCluster(files, func(c *Cluster) {
		for i := range c.Made {
			if y := &c.Made[i]; y.At == o.At && twin(*y) {
				y.Done, y.Exit = time.Now().Unix(), code
			}
		}
	})
}

// Waits returns what a container of a pod is to run once somebody attaches to it, and what to call with the status at
// its end. ok is false for one that runs already.
func Waits(files *vfs.Overlay, ns, pod, container string) (args []string, tty bool, over func(code int), ok bool) {
	for _, o := range OpenCluster(files).Made {
		if o.Key() != "pods/"+ns+"/"+pod || o.Done != 0 {
			continue
		}
		p, _ := read(o.Body).pod()
		for i, c := range slices.Concat(p.Containers, p.EphemeralContainers) {
			if c.waits() && (c.Name == container || container == "" && i == 0) {
				if args = c.line(); len(args) == 0 {
					args = strings.Fields(Command(c.Image))
				}
				return args, c.TTY, func(code int) {
					if i < len(p.Containers) {
						o.over(files, code)
					}
				}, true
			}
		}
	}
	return nil, false, nil, false
}

// pods are those that an object makes, the one that runs here first.
func pods(m *identity.Machine, o Object) (l []Object) {
	var body map[string]any
	_ = json.Unmarshal(o.Body, &body)
	at := func(m map[string]any, k string) map[string]any { v, _ := m[k].(map[string]any); return v }
	spec, n := at(body, "spec"), o.Replicas()
	form, _ := json.Marshal([]any{spec["template"], spec["jobTemplate"]}) // the same one makes the same pods
	id := func(what any, n int) string {
		return world.Token(m.Seed, fmt.Sprint("kube/made/", o.Key(), what, pick(what == "set", 0, o.At), string(form)), pick(what == "set", world.HashDigits, "bcdfghjklmnpqrstvwxz2456789"), n)
	}
	if t := at(at(spec, "jobTemplate"), "spec"); t != nil {
		spec = t
	}
	kind, owner := body["kind"], o.Name
	where, _ := json.Marshal(at(at(spec, "template"), "spec"))
	nodes := Places(m, where)
	switch o.Kind {
	case "deployments":
		kind, owner = "ReplicaSet", o.Name+"-"+id("set", 10)
	case "daemonsets":
		n = len(nodes)
	case "statefulsets", "replicasets", "replicationcontrollers":
	default:
		n = 1
	}
	for i := range min(n, 8) {
		x := Object{Kind: "pods", NS: o.NS, Name: owner + "-" + id(i, 5), At: o.At}
		if o.Kind == "statefulsets" {
			x.Name = fmt.Sprint(o.Name, "-", i)
		}
		s := map[string]any{"nodeName": nodes[i%len(nodes)]}
		for k, v := range at(at(spec, "template"), "spec") {
			s[k] = v
		}
		meta := map[string]any{"ownerReferences": []any{map[string]any{"apiVersion": body["apiVersion"], "kind": kind, "name": owner, "uid": m.Seed.UUID("kube/uid/" + strings.ToLower(fmt.Sprint(kind)) + "s/" + o.NS + "/" + owner), "controller": true, "blockOwnerDeletion": true}}}
		for _, k := range []string{"labels", "annotations"} {
			if v := at(at(spec, "template"), "metadata")[k]; v != nil {
				meta[k] = v
			}
		}
		if l := at(meta, "labels"); o.Kind == "deployments" && l != nil {
			l = maps.Clone(l)
			l["pod-template-hash"] = strings.TrimPrefix(owner, o.Name+"-")
			meta["labels"] = l
		}
		x.Body, _ = json.Marshal(map[string]any{"metadata": meta, "spec": s})
		l = append(l, x)
	}
	return l
}

// Tolerates reports whether a pod with these tolerations may run on the control plane.
func Tolerates(l []any) bool {
	return slices.ContainsFunc(l, func(t any) bool {
		k := web.Str(t, "key")
		if o, ok := t.(map[string]any); ok {
			k, _ = o["key"].(string)
		}
		return k == "" || k == "node-role.kubernetes.io/control-plane"
	})
}

// ServiceAddress is the address that a service is given.
func ServiceAddress(m *identity.Machine, ns, name string) string {
	return fmt.Sprintf("10.96.%d.%d", m.Seed.Int("svc/a"+ns+"/"+name, 200)+20, m.Seed.Int("svc/b"+ns+"/"+name, 250)+2)
}

// Unmake deletes an object and what was made for it.
func Unmake(d svc.Deps, sess *svc.Session, key string) {
	d = Home(d)
	src := sess.Src.Addr()
	files := d.Homes.For(shell.HomeKey(src))
	ChangeCluster(files, func(c *Cluster) {
		for _, o := range c.Made {
			if o.Kind == "pods" && (o.Key() == key || o.Owner() == key) {
				Close(d, src, "pod/"+o.NS+"/"+o.Name)
			}
		}
		c.Delete(key)
	})
}

// Manifests reads the objects of a YAML or JSON stream: each one's kind, namespace and name with the whole of it as
// JSON. bad is what is wrong with the text, if anything.
func Manifests(ctx context.Context, text []byte) (l []Manifest, bad error) {
	d := yamlsize.NewDecoder(ctx, text)
	for range 64 {
		var v any
		if err := d.Decode(&v); err != nil {
			if err.Error() != "EOF" {
				bad = err
			}
			break
		}
		items := []any{v}
		if m, ok := v.(map[string]any); ok && m["kind"] == "List" {
			items, _ = m["items"].([]any)
		}
		for _, i := range items {
			b, err := json.Marshal(i) // fails on a key that is not a string
			if err != nil || len(b) > 64<<10 || len(l) >= maxMade {
				continue
			}
			m := read(b)
			var k struct{ Kind, APIVersion string }
			_ = json.Unmarshal(b, &k)
			name := m.Metadata.Name
			if name == "" && m.Metadata.GenerateName != "" {
				name = m.Metadata.GenerateName + "x7k2p"
			}
			if k.Kind != "" && name != "" {
				l = append(l, Manifest{Kind: k.Kind, API: k.APIVersion, NS: m.Metadata.Namespace, Name: name, Body: b})
			}
		}
	}
	return l, bad
}

// Manifest is an object as a file describes it.
type Manifest struct {
	Kind, API, NS, Name string
	Body                json.RawMessage
}

// Escapes says how what the object runs could reach its host.
func (o Object) Escapes() (why []string) {
	p, _ := read(o.Body).pod()
	for k, on := range map[string]bool{"hostPID": p.HostPID, "hostNetwork": p.HostNetwork, "hostIPC": p.HostIPC} {
		if on {
			why = append(why, k)
		}
	}
	for _, v := range p.Volumes {
		if v.HostPath != nil {
			why = append(why, "mounts "+v.HostPath.Path)
		}
	}
	for _, c := range slices.Concat(p.InitContainers, p.Containers, p.EphemeralContainers) {
		if c.SecurityContext.Privileged {
			why = append(why, "privileged")
		}
		for _, a := range c.SecurityContext.Capabilities.Add {
			why = append(why, "cap "+a)
		}
	}
	slices.Sort(why)
	return slices.Compact(why)
}

// PodAddress is a pod's own address on the node n. The cluster's own come first, and nobody gets one of theirs.
func PodAddress(m *identity.Machine, name string, n world.Host) string {
	taken := map[int]bool{}
	give := func(name string) int {
		i := 2 + m.Seed.Int("kube/ip/"+name, 240)
		for taken[i] {
			i = 2 + (i-1)%240
		}
		taken[i] = true
		return i
	}
	last := 0
	for _, p := range world.Pods(world.Neighbour(m, n.IP)) {
		if i := give(p.Name); p.Name == name {
			last = i
			break
		}
	}
	if last == 0 {
		last = give(name)
	}
	return fmt.Sprintf("10.244.%d.%d", 1+n.IP.As4()[3], last)
}

// on puts a pod on a machine.
func (s *Spec) on(n *identity.Machine) {
	s.Node, s.Address = n.Hostname, PodAddress(n, path.Base(s.ID), world.Host{IP: n.PrivateIP})
	if s.HostNet {
		s.Host = n.Hostname
	}
}

// Pod is the container of a pod, or false if there is none of that name. named chooses among several containers.
func Pod(o *vfs.Overlay, m *identity.Machine, ns, name, named string) (Spec, bool) {
	m = m.Front()
	c := OpenCluster(o)
	key := "pods/" + ns + "/" + name
	s := Spec{ID: "pod/" + ns + "/" + name, Host: name, NS: ns, Node: m.Hostname, Token: true, Address: PodAddress(m, name, world.Host{Name: m.Hostname, IP: m.PrivateIP}), Started: m.Boot.Add(3 * time.Minute)}
	for _, x := range c.Made {
		if x.Key() != key {
			continue
		}
		p, _ := read(x.Body).pod()
		s.Started = time.Unix(x.At, 0)
		s.HostPID, s.HostNet, s.Account = p.HostPID, p.HostNetwork, cmp.Or(p.ServiceAccountName, "default")
		if p.AutomountServiceAccountToken != nil {
			s.Token = *p.AutomountServiceAccountToken
		}
		host := map[string]string{}
		for _, v := range p.Volumes {
			if v.HostPath != nil {
				host[v.Name] = v.HostPath.Path
			}
		}
		if n := world.NodeOf(m, p.NodeName); n != nil {
			s.on(n)
		}
		if s.HostNet {
			s.Host = s.Node
		}
		for i, k := range slices.Concat(p.Containers, p.EphemeralContainers) {
			if i > 0 && k.Name != named {
				continue
			}
			if i > 0 {
				s.ID = "pod/" + ns + "/" + name + "/" + named
			}
			s.Image, s.Dir, s.Privileged, s.Args = k.Image, k.WorkingDir, k.SecurityContext.Privileged, k.line()
			if v, ok := k.Resources.Limits["nvidia.com/gpu"]; ok {
				s.GPUs = true
				s.Cards, _ = CardsFor(m, fmt.Sprint(v))
			}
			s.Env, s.Binds = nil, nil
			for _, e := range k.Env[:min(len(k.Env), 64)] {
				s.Env = append(s.Env, e.Name+"="+e.Value)
			}
			for _, v := range k.VolumeMounts[:min(len(k.VolumeMounts), 16)] {
				if src := host[v.Name]; src != "" {
					s.Binds = append(s.Binds, src+":"+v.MountPath)
				}
			}
			if k.Name == named {
				break
			}
		}
		return s, true
	}
	if slices.Contains(c.Gone, key) {
		return Spec{}, false
	}
	for _, h := range world.Nodes(m) {
		n := world.NodeOf(m, h.Name)
		for _, p := range world.Pods(n) {
			if p.NS != ns || p.Name != name {
				continue
			}
			s.Image, s.Args, s.Account, s.HostNet, s.Token, s.Started = p.Image, strings.Fields(p.Args), p.Account, p.HostNet, p.Account != "", p.Started
			s.Privileged = p.App == "nvidia-device-plugin" || p.App == "kube-proxy"
			if p.MiB > 0 {
				s.Cards = []int{p.Card}
			}
			s.GPUs = s.Image == world.VLLMImage(m) || p.App == "nvidia-device-plugin"
			if a := s.Args; len(a) > 2 && strings.HasSuffix(a[1], "/vllm") { // which the image starts through Python
				s.Args = append([]string{"vllm"}, a[2:]...)
			}
			s.on(n)
			return s, true
		}
	}
	return s, true
}
