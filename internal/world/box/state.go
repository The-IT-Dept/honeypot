// Package box holds what the pretend machine runs in containers: the one record of its Docker containers and Kubernetes
// pods, which the commands in the shell and the network APIs both read and write, and the containers themselves. A
// container is a small machine of its own, with the files of its image, its own name and address and a few processes. A
// directory of the host that it mounts holds the host's files, and what is changed there is changed on the host.
package box

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
)

const maxMade = 64 // containers, images and pods a source may add

// Load reads what was stored under key for the source whose files o has: firewall rules, service states and so on.
func Load(o *vfs.Overlay, key string, v any) {
	if b := o.State(key); b != nil {
		_ = json.Unmarshal(b, v)
	}
}

// Store keeps v under key, for as long as the files are kept.
func Store(o *vfs.Overlay, key string, v any) {
	if b, err := json.Marshal(v); err == nil {
		o.SetState(key, b)
	}
}

// Docker is what a source did to the containers and images.
type Docker struct {
	Added   []world.Container
	Stopped map[string]int64 // by ID: when, or 0 if it runs again
	Started map[string]int64
	Exits   map[string]int // the status of those that ended
	Removed []string
	Images  []world.Image
	NoImage []string          // "name:tag"
	Names   map[string]string // of those that were renamed, by ID
	PIDs    map[string]int    // the first process of those that were started again
	Policy  map[string]string // the restart policy of those that got another, by ID
	Held    []string          // those that are paused, by ID
	Freed   int64             // when the last of Added that served a model ended

	Networks []Network
	Volumes  []Volume
	Swarm    Swarm
}

// Network is one that a source made for its containers.
type Network struct {
	Name, ID, Driver, Subnet, Gateway string
	Created                           time.Time
	Internal, Attachable              bool
	Labels, Options                   map[string]string
}

// Volume is one that a source made.
type Volume struct {
	Name, Driver    string
	Created         time.Time
	Labels, Options map[string]string
}

// Swarm is what a source did with the machine's part in one.
type Swarm struct {
	State           string // "active" as its manager, "pending" while it cannot reach one to join, or ""
	ID, Node, Addr  string
	Worker, Manager string // the tokens to join it with
	Remote          string // the managers it was told to join
	Since           time.Time
}

// Network finds one by name or by the start of its ID.
func (d Docker) Network(name string) (Network, bool) {
	i := slices.IndexFunc(d.Networks, func(n Network) bool { return n.Name == name || len(name) > 5 && strings.HasPrefix(n.ID, name) })
	if i < 0 {
		return Network{}, false
	}
	return d.Networks[i], true
}

// OpenDocker reads the record of the source whose files o has.
func OpenDocker(o *vfs.Overlay) (d Docker) {
	Load(o, "docker", &d)
	if d.Stopped == nil {
		d.Stopped, d.Started, d.Exits = map[string]int64{}, map[string]int64{}, map[string]int{}
	}
	if d.PIDs == nil {
		d.PIDs = map[string]int{}
	}
	return d
}

var dockerLock sync.Mutex

// ChangeDocker edits the record.
func ChangeDocker(o *vfs.Overlay, f func(*Docker)) {
	dockerLock.Lock()
	defer dockerLock.Unlock()
	d := OpenDocker(o)
	f(&d)
	d.Added, d.Images = d.Added[:min(len(d.Added), maxMade)], d.Images[:min(len(d.Images), maxMade)]
	d.Networks, d.Volumes = d.Networks[:min(len(d.Networks), maxMade)], d.Volumes[:min(len(d.Volumes), maxMade)]
	Store(o, "docker", d)
}

// Add puts a new container at the top of the list.
func (d *Docker) Add(c world.Container) { d.Added = append([]world.Container{c}, d.Added...) }

// Stop notes that a container ended with a status.
func (d *Docker) Stop(id string, at time.Time, code int) {
	if d.Stopped[id], d.Exits[id] = at.Unix(), code; slices.ContainsFunc(d.Added, func(c world.Container) bool { return c.ID == id && Serves(c) }) {
		d.Freed = at.Unix()
	}
}

// Fail notes why a container could not be started, which leaves it as it was made.
func (d *Docker) Fail(id, why string) {
	d.Alter(id, func(c *world.Container) { c.Error, c.Exit = why, 127 })
}

// Start notes that one runs (again).
func (d *Docker) Start(id string, at time.Time) {
	d.Freed = max(d.Freed, d.Stopped[id])
	d.Stopped[id], d.Started[id] = 0, at.Unix()
	delete(d.Exits, id)
	d.Alter(id, func(c *world.Container) { c.Error, c.Exit = "", 0 })
	d.Hold(id, false)
}

// Hold pauses a container, or lets it go on.
func (d *Docker) Hold(id string, on bool) {
	if d.Held = slices.DeleteFunc(d.Held, func(x string) bool { return x == id }); on && len(d.Held) < maxMade {
		d.Held = append(d.Held, id)
	}
}

// Rename gives a container another name.
func (d *Docker) Rename(id, name string) { note(&d.Names, id, name) }

// Keep gives a container another restart policy.
func (d *Docker) Keep(id, policy string) { note(&d.Policy, id, policy) }

func note(m *map[string]string, id, v string) {
	if *m == nil {
		*m = map[string]string{}
	}
	if len(*m) < maxMade {
		(*m)[id] = v
	}
}

// Alter changes a container that the source made.
func (d *Docker) Alter(id string, f func(*world.Container)) {
	if i := slices.IndexFunc(d.Added, func(c world.Container) bool { return c.ID == id }); i >= 0 {
		f(&d.Added[i])
	}
}

// Remove forgets a container.
func (d *Docker) Remove(id string) {
	n := len(d.Added)
	if d.Added = slices.DeleteFunc(d.Added, func(c world.Container) bool { return c.ID == id }); len(d.Added) == n && len(d.Removed) < maxMade {
		d.Removed = append(d.Removed, id)
	}
}

// AddImage puts a new image in the list.
func (d *Docker) AddImage(i world.Image) {
	d.NoImage = slices.DeleteFunc(d.NoImage, func(s string) bool { return s == i.Repo+":"+i.Tag })
	d.Images = append(slices.DeleteFunc(d.Images, func(x world.Image) bool { return x.Repo == i.Repo && x.Tag == i.Tag }), i)
}

// RemoveImage forgets one.
func (d *Docker) RemoveImage(i world.Image) {
	d.Images = slices.DeleteFunc(d.Images, func(x world.Image) bool { return x.Repo == i.Repo && x.Tag == i.Tag })
	if len(d.NoImage) < maxMade {
		d.NoImage = append(d.NoImage, i.Repo+":"+i.Tag)
	}
}

// Containers lists them all, newest first.
func (d Docker) Containers(m *identity.Machine) []world.Container {
	l := slices.DeleteFunc(append(slices.Clone(d.Added), world.Containers(m)...), func(c world.Container) bool { return slices.Contains(d.Removed, c.ID) })
	for i := range l {
		c := &l[i]
		if at := d.Started[c.ID]; at > 0 {
			c.Started = moment(m, c.ID, at, c.Created)
		}
		if at, ok := d.Stopped[c.ID]; ok && at > 0 {
			c.Finished, c.Exit = moment(m, c.ID+"/end", at, c.Created, c.Started), d.Exits[c.ID]
		} else if ok {
			c.Finished = time.Time{}
		}
		c.Paused = c.Finished.IsZero() && slices.Contains(d.Held, c.ID)
		if n := d.PIDs[c.ID]; n > 0 {
			c.PID = n
		}
		if n := d.Names[c.ID]; n != "" {
			c.Name = n
		}
		if s := d.Policy[c.ID]; s != "" {
			c.Restart = s
		}
	}
	return l
}

// moment is a time that the record has in whole seconds, as Docker has it, and after those that came before it.
func moment(m *identity.Machine, id string, at int64, after ...time.Time) time.Time {
	t := time.Unix(at, int64(m.Seed.Int(fmt.Sprint("moment/", id, at), 1e9)))
	for _, x := range after {
		if !t.After(x) {
			t = x.Add(time.Duration(90+m.Seed.Int("late/"+id, 300))*time.Millisecond + time.Duration(m.Seed.Int("fine/"+id, 1e6)))
		}
	}
	return t
}

// Find looks a container up by name or by the start of its ID.
func (d Docker) Find(m *identity.Machine, name string) (world.Container, bool) {
	return Pick(d.Containers(m), strings.TrimPrefix(name, "/"))
}

// Pick is the container of that name, or else the one whose ID starts so: a container b can have an ID that starts with
// the name of container a.
func Pick(l []world.Container, name string) (world.Container, bool) {
	i := slices.IndexFunc(l, func(c world.Container) bool { return c.Name == name })
	if i < 0 {
		i = slices.IndexFunc(l, func(c world.Container) bool { return strings.HasPrefix(c.ID, name) })
	}
	if i < 0 || name == "" {
		return world.Container{}, false
	}
	return l[i], true
}

// AllImages lists the images, newest first.
func (d Docker) AllImages(m *identity.Machine) []world.Image {
	return slices.DeleteFunc(append(slices.Clone(d.Images), world.Images(m)...), func(i world.Image) bool { return slices.Contains(d.NoImage, i.Repo+":"+i.Tag) })
}

// Image looks an image up by reference or by the start of its ID.
func (d Docker) Image(m *identity.Machine, name string) (world.Image, bool) {
	repo, tag := SplitImage(name)
	id := strings.TrimPrefix(name, "sha256:")
	for _, i := range d.AllImages(m) {
		if i.Repo == repo && i.Tag == tag || len(id) >= 6 && strings.HasPrefix(i.ID, id) {
			return i, true
		}
	}
	return world.Image{}, false
}

// SplitImage takes a reference apart, without the parts Docker does not show.
func SplitImage(s string) (repo, tag string) {
	s, _, _ = strings.Cut(s, "@")
	s = strings.TrimPrefix(strings.TrimPrefix(s, "docker.io/"), "library/")
	if i := strings.LastIndexByte(s, ':'); i > strings.LastIndexByte(s, '/') {
		return s[:i], s[i+1:]
	}
	return s, "latest"
}

// NewImage is an image as pulling it leaves it.
func NewImage(name string) world.Image {
	repo, tag := SplitImage(name)
	size := map[string]int64{"alpine": 8_321_402, "busybox": 4_272_911, "ubuntu": 78_133_120, "debian": 120_244_712, "nginx": 191_996_340, "redis": 137_220_504, "docker": 366_804_190}[repo]
	p := world.PublishedImage(repo, tag)
	if size == 0 {
		size = p.Unpacked
	}
	return world.Image{Repo: repo, Tag: tag, ID: p.ID, Created: p.Created, Bytes: size}
}

// Ago is a duration as docker and kubectl word it: "13 days".
func Ago(d time.Duration) string {
	switch h := int(d.Hours()); {
	case d < time.Second:
		return "Less than a second"
	case d < 2*time.Second:
		return "1 second"
	case d < time.Minute:
		return fmt.Sprintf("%d seconds", int(d.Seconds()))
	case d < 2*time.Minute:
		return "About a minute"
	case h < 1:
		return fmt.Sprintf("%d minutes", int(d.Minutes()))
	case h < 2:
		return "About an hour"
	case h < 48:
		return fmt.Sprintf("%d hours", h)
	case h < 24*14:
		return fmt.Sprintf("%d days", h/24)
	case h < 24*60:
		return fmt.Sprintf("%d weeks", h/24/7)
	default:
		return fmt.Sprintf("%d months", h/24/30)
	}
}
