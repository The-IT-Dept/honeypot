package world

import (
	"strconv"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

const overlayDir = "/var/lib/docker/overlay2/"

// Unlisted is the room, in bytes, that directories take on the system's disk for files which the tree does not have: the
// layers of the Docker images, most of the distribution, the journal. What df says is used is these and the tree, so du
// comes to the same.
func Unlisted(m *identity.Machine) map[string]int64 {
	n := func(what string, least, more int) int64 { return int64(least+m.Own().Int("du/"+what, more)) << 10 }
	out := map[string]int64{
		"/usr/lib/x86_64-linux-gnu": n("lib", 3_100_000, 900_000),
		"/usr/lib/firmware":         n("firmware", 480_000, 90_000),
		"/usr/lib/modules":          n("modules", 310_000, 200_000),
		"/usr/share":                n("share", 620_000, 400_000),
		"/usr/src":                  n("src", 190_000, 160_000),
		"/usr/include":              n("include", 48_000, 30_000),
		"/usr/local/lib":            n("wheels", 5_900_000, 2_600_000),
		"/usr/local/cuda-13.0":      n("cuda", 4_700_000, 500_000),
		"/var/log/journal":          38 * (1 << 30) / 10, // as journalctl --disk-usage has it
		"/var/lib/apt/lists":        n("lists", 210_000, 90_000),
		"/var/cache/apt/archives":   n("debs", 90_000, 900_000),
		"/var/lib/containerd":       n("containerd", 9_000, 20_000),
	}
	for _, i := range Images(m) {
		p := PublishedImage(i.Repo, i.Tag)
		sent, left := max(1, p.Sent()), i.Bytes
		for k, l := range p.Layers {
			part := int64(float64(l.Size) / float64(sent) * float64(i.Bytes))
			if k == len(p.Layers)-1 {
				part = left
			}
			left -= part
			out[overlayDir+imageLayer(m, i, k, len(p.Layers))+"/diff"] = part
		}
	}
	return out
}

// imageLayer is the directory of an image's layer. The last is the one that docker inspect names.
func imageLayer(m *identity.Machine, i Image, k, of int) string {
	if k == of-1 {
		return m.Own().Hex("layer/"+i.ID, 64)
	}
	return m.Own().Hex("layer/"+i.ID+"/"+strconv.Itoa(k), 64)
}

// unlistedBytes is all of it.
func unlistedBytes(m *identity.Machine) (n int64) {
	for _, x := range Unlisted(m) {
		n += x
	}
	return n
}

// ContainerFiles puts what Docker keeps of a container into the tree. The package that knows what Docker says of one sets it.
var ContainerFiles func(t *vfs.Tree, m *identity.Machine, c Container)

// overlays makes the directories of the layers of the images, and of those of the containers.
func overlays(t *vfs.Tree, m *identity.Machine) {
	t.Dir(overlayDir+"l", 0o710, m.Installed)
	for _, i := range Images(m) {
		layers := len(PublishedImage(i.Repo, i.Tag).Layers)
		for k := range layers {
			at := overlayDir + imageLayer(m, i, k, layers)
			t.Dir(at, 0o710, m.Installed)
			t.Dir(at+"/diff", 0o755, m.Installed)
			if k > 0 {
				t.Dir(at+"/work", 0o700, m.Installed)
			}
		}
	}
	last := m.Installed
	for _, c := range Containers(m) {
		if c.Created.After(last) {
			last = c.Created
		}
		if ContainerFiles != nil {
			ContainerFiles(t, m, c)
		}
		for _, end := range []string{"", "-init"} {
			at := overlayDir + m.Own().Hex("layer/"+c.ID, 64) + end
			t.Dir(at, 0o710, c.Created)
			t.Dir(at+"/diff", 0o755, c.Created)
			t.Dir(at+"/work", 0o700, c.Created)
		}
	}
	t.Dir("/var/lib/docker/containers", 0o710, last)
}

// SharedDir is where the file server's share is mounted.
func SharedDir(m *identity.Machine) string { return placesOf(m).Share }
