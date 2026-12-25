package world

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"strconv"
	"strings"
	"sync"
	"time"
)

// images.txt is what the registries say of the images people run: the digest of the index, the ID on amd64, when it was
// made, the digest and size of each layer and, for those that machines like this one keep, the size unpacked: what the
// ends of the layers' gzip streams give. They are the same for everybody, so no seed may choose them.
//
//go:embed images.txt
var imageLines string

// Published is what a registry says of an image.
type Published struct {
	Digest, ID string // hex
	Created    time.Time
	Layers     []Layer
	Unpacked   int64 // on the disk
}

// Layer is one with the first twelve digits of its digest, and its size as it is sent.
type Layer struct {
	ID   string
	Size int64
}

var registryImages = sync.OnceValue(func() map[string]Published {
	out := map[string]Published{}
	for l := range strings.Lines(imageLines) {
		f := strings.Fields(l)
		if len(f) < 5 {
			continue
		}
		p := Published{Digest: f[1], ID: f[2]}
		p.Created, _ = time.Parse(time.RFC3339, f[3])
		for x := range strings.SplitSeq(f[4], ",") {
			id, size, _ := strings.Cut(x, "/")
			n, _ := strconv.ParseInt(size, 10, 64)
			p.Layers = append(p.Layers, Layer{id, n})
		}
		if p.Unpacked = p.Sent() * 5 / 2; len(f) > 5 {
			p.Unpacked, _ = strconv.ParseInt(f[5], 10, 64)
		}
		out[f[0]] = p
	}
	return out
})

// PublishedImage is what a registry says of repo:tag. What the list does not know is made from its name alone, so that
// at least two installs agree about it.
func PublishedImage(repo, tag string) Published {
	repo = strings.TrimPrefix(strings.TrimPrefix(repo, "docker.io/"), "library/")
	if p, ok := registryImages()[repo+":"+tag]; ok {
		return p
	}
	sum := func(what string) string {
		h := sha256.Sum256([]byte(what + " " + repo + ":" + tag))
		return hex.EncodeToString(h[:])
	}
	n := func(what string, n int) int { b, _ := strconv.ParseUint(sum(what)[:8], 16, 32); return int(b) % n }
	p := Published{Digest: sum("index"), ID: sum("config"), Created: time.Date(2026, 3, 1+n("day", 240), n("hour", 24), n("minute", 60), n("second", 60), 0, time.UTC)}
	for i := range 2 + n("layers", 6) {
		l := "layer " + strconv.Itoa(i)
		p.Layers = append(p.Layers, Layer{sum(l)[:12], int64(1200 + n(l, 60_000_000))})
	}
	p.Unpacked = p.Sent() * 5 / 2
	return p
}

// Sent is how many bytes a pull brings.
func (p Published) Sent() (n int64) {
	for _, l := range p.Layers {
		n += l.Size
	}
	return n
}
