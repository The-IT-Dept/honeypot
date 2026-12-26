package world_test

import (
	"bytes"
	"fmt"
	"io/fs"
	"math"
	"path"
	"regexp"
	"strings"
	"testing"

	_ "github.com/the-it-dept/honeypot/internal/services/ai" // these make the files of their services
	_ "github.com/the-it-dept/honeypot/internal/services/cloud"
	_ "github.com/the-it-dept/honeypot/internal/services/data/sqldb"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
)

// mayBeNoise are the files that need not be what their names promise.
var mayBeNoise = []*regexp.Regexp{
	regexp.MustCompile(`^/boot/|\.ko\.zst$|\.so(\.[\d.]+)?$`),  // programs, which only have a head
	regexp.MustCompile(`\.safetensors$|/models/blobs/sha256-`), // weights, which nobody can tell from noise
	regexp.MustCompile(`^/var/log/faillog$`),                   // zeros on a real machine too, until somebody fails
}

var aDatabase = regexp.MustCompile(`\.(db|sqlite3?|mdb|ibd|rdb|bolt|dump|wal|snap|wandb)$|/ibdata1$|/undo_\d+$`)

// noise reports whether bytes are as good as random, which no database is that is not packed.
func noise(x []byte) bool {
	x = x[len(x)/2:]
	var count [256]int
	for _, c := range x {
		count[c]++
	}
	bits := 0.0
	for _, n := range count {
		if n > 0 {
			bits -= float64(n) / float64(len(x)) * math.Log2(float64(n)/float64(len(x)))
		}
	}
	return len(x) > 4096 && bits > 7.7
}

// Whoever finds a database looks into it, so none may be a block of zeros or noise, and no other file may be zeros or
// shorter than it says. This walks over every file of every machine with every service on it, and over what lies in the
// buckets of the account.
func TestNoFileIsFiller(t *testing.T) {
	ports, port := world.Ports{TCP: map[uint16]string{22: "ssh"}, UDP: map[uint16]string{}}, uint16(3000)
	for _, l := range world.EveryDaemon() {
		for n := range strings.FieldsSeq(l) {
			port++
			ports.TCP[port] = n
		}
	}
	defer world.Expose(ports)()
	first := machine("filler", "b300")
	filler := func(size int64, x []byte) string {
		switch {
		case size > int64(len(x)):
			return fmt.Sprintf("only %d bytes of %d are made", len(x), size)
		case len(x) > 0 && len(bytes.Trim(x, "\x00")) == 0:
			return "zeros"
		}
		return ""
	}
	looked, dbs := 0, 0
	for _, h := range world.Hosts(first) {
		m := world.Neighbour(first, h.IP)
		tree := world.Build(m, now)
		files := vfs.NewHomes(tree, 1).For("x").As(0, 0)
		tree.Each(func(p string, n *vfs.Node) {
			if top, _, _ := strings.Cut(p[1:], "/"); !n.Mode.IsRegular() || top == "proc" || top == "sys" || top == "dev" {
				return
			}
			for _, x := range mayBeNoise {
				if x.MatchString(p) {
					return
				}
			}
			looked++
			x, size := n.Data, n.Len()
			switch {
			case n.Body != nil:
				f, err := files.Open(p)
				if err != nil {
					t.Fatal(p, err)
				}
				x = make([]byte, min(size, 40_000))
				k, _ := f.ReadAt(x, 0)
				x, size = x[:k], int64(len(x))
			case n.Gen != nil:
				x = n.Gen(now)
			}
			if n.Mode&fs.FileMode(0o111) != 0 && (bytes.HasPrefix(x, []byte("\x7fELF")) || bytes.HasPrefix(x, []byte("MZ"))) {
				return
			}
			why := filler(size-int64(len(n.Tail())), x)
			if aDatabase.MatchString(p) {
				if dbs++; why == "" && len(x) == 0 {
					why = "empty"
				} else if why == "" && noise(x) {
					why = "noise"
				}
			}
			if why != "" {
				t.Errorf("%s, %s: %s", m.Role, p, why)
			}
		})
		for _, b := range world.Buckets(m, now) {
			for _, o := range b.Objects {
				if strings.Contains(o.Key, ".safetensors") || path.Ext(o.Key) == ".pt" {
					continue
				}
				if why := filler(o.Size, o.Head()); why != "" {
					t.Errorf("s3://%s/%s of %s: %s", b.Name, o.Key, m.Role, why)
				}
			}
		}
	}
	if looked < 5000 || dbs < 20 {
		t.Errorf("only %d files and %d databases were looked at", looked, dbs)
	}
}
