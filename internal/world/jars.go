package world

import (
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/big"
	"github.com/the-it-dept/honeypot/internal/identity"
)

// lateJar is a Java archive whose directory is made when somebody first reads it.
type lateJar struct{ of func() *big.Jar }

// Fill implements vfs.Maker.
func (j lateJar) Fill(b []byte, off int64, mark uint64) { j.of().Fill(b, off, mark) }

// Unmarked implements vfs.Unmarked.
func (j lateJar) Unmarked() {}

// jarOf is the archive of a program, of a size. The same release is the same file everywhere.
func jarOf(m *identity.Machine, name, manifest string, size int64) lateJar {
	return lateJar{sync.OnceValue(func() *big.Jar {
		top := "org/apache/" + strings.ReplaceAll(name, "-", "/") + "/"
		if n, _, ok := strings.Cut(name, "-"); ok && strings.HasPrefix(name, "zookeeper-") {
			top = "org/apache/" + n + "/"
		}
		if strings.HasPrefix(manifest, "Manifest-Version: 1.0\r\nExtension-Name") {
			top = "org/jenkinsci/plugins/" + strings.ReplaceAll(name, "-", "/") + "/"
		}
		var packages []string
		for _, p := range strings.Fields("api common client server core util config http json internal model io metrics auth log") {
			packages = append(packages, top+p)
		}
		return big.NewJar(m.Seed.Rand("jar/"+name).Uint64(), size, manifest, time.Date(2025, time.Month(1+m.Seed.Int("jar/month/"+name, 12)), 1+m.Seed.Int("jar/day/"+name, 28), 9, 41, 12, 0, time.UTC), packages,
			strings.Fields("Abstract Data Node Request Response Session Handler Factory Default Config Stream Buffer Manager Listener Event Watch Tree Queue Store Cache Record Codec Filter Context Builder Entry Service Client Server Util Metric Token Parser Writer Reader Helper Provider Registry Monitor Task"))
	})}
}
