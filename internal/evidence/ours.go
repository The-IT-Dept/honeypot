package evidence

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"path"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"

	"github.com/the-it-dept/honeypot/internal/bait"
	"github.com/the-it-dept/honeypot/internal/identity"
	resolver "github.com/the-it-dept/honeypot/internal/names"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
)

// Ours are the words of a machine and of its operator, which nothing that is given away may hold: what is written in its
// files and not in those of another machine, the hashes of those files, the fingerprints of its keys, and more.
func Ours(m *identity.Machine, now time.Time, more ...string) *Words {
	other := identity.New(identity.Seed(hash([]byte(m.Seed))), "", netip.MustParseAddr("192.0.2.1"), m.First)
	// Its router has a name of its place, which no file of the machine has.
	more = append(more, m.PublicIP.String(), m.Story.Site.Code+"-rtr", m.Story.Site.Code+"-edge")
	return NewWords(texts(m, now), texts(other, now), more)
}

func hash(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

var publicKey = regexp.MustCompile(`ssh-(?:ed25519|rsa) [A-Za-z0-9+/=]+`)

// texts are all of a machine's.
func texts(m *identity.Machine, now time.Time) (out []string) {
	const most = 2 << 20 // bytes of a file; those that are bigger are made up as they are read, and nobody sends one home
	tree := world.Build(m, now)
	files := vfs.NewOverlay(tree, vfs.DefaultLimits).As(0, 0)
	files.Now = func() time.Time { return now }
	out = append(out, fmt.Sprintf("%+v", world.Bait(m)), m.FQDN(), m.Domain)
	round := world.Peers(m)
	if resolver.Devices != nil {
		round = append(round, resolver.Devices(m)...)
	}
	for _, h := range round {
		out = append(out, fmt.Sprintf("%+v", h))
	}
	for _, x := range bait.Of(m) { // those too that lie in files which are no text
		if utf8.ValidString(x.Value) {
			out = append(out, x.Value)
		}
	}
	tree.Each(func(p string, n *vfs.Node) {
		out = append(out, p)
		if !n.Mode.IsRegular() || n.Size > most || strings.HasPrefix(p, "/proc/") || strings.HasPrefix(p, "/sys/") {
			return
		}
		b, err := files.ReadFile(p)
		if err != nil {
			return
		}
		out = append(out, hash(b))
		if path.Base(p) == "tokenizer.json" { // common words and pieces of them, which are no sign of us
			return
		}
		if len(b) > most || bytes.IndexByte(b, 0) >= 0 {
			return
		}
		out = append(out, string(b))
		for _, l := range publicKey.FindAll(b, 50) {
			if k, _, _, _, err := ssh.ParseAuthorizedKey(l); err == nil {
				out = append(out, ssh.FingerprintSHA256(k))
			}
		}
		if bytes.Contains(b, []byte("PRIVATE KEY")) {
			if k, err := ssh.ParsePrivateKey(b); err == nil {
				out = append(out, ssh.FingerprintSHA256(k.PublicKey()))
			}
		}
	})
	return out
}
