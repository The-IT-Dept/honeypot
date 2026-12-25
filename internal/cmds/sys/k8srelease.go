package sys

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world"
)

// The first thing that a script does in a pod is to fetch kubectl, which is far larger than anything the honeypot fetches.
// It gets the machine's own: what it saves is the same file, and runs as that does.

var k8sFile = regexp.MustCompile(`^/(?:kubernetes-release/)?release/(?:v1\.(?:[1-9]|[12]\d|3[0-8])\.\d{1,2}/bin/linux/(?:amd64|arm64)/kubectl(\.sha256)?|(stable|latest)(?:-1(?:\.\d+)?)?\.txt)$`)

// k8sStable is what the project's site named in December 2026.
const k8sStable = "v1.38.0"

func k8sRelease(p *shell.Proc, u *url.URL) (reply, bool) {
	switch strings.ToLower(u.Hostname()) {
	case "dl.k8s.io", "cdn.dl.k8s.io":
	case "storage.googleapis.com":
		if !strings.HasPrefix(u.Path, "/kubernetes-release/") {
			return reply{}, false
		}
	default:
		return reply{}, false
	}
	a := reply{code: 200, ctype: "application/octet-stream"}
	if at, err := resolve(p, u.Hostname()); err == nil {
		a.at = at.First()
	}
	m := k8sFile.FindStringSubmatch(u.Path)
	switch {
	case m == nil:
		return reply{code: http.StatusNotFound, ctype: "application/xml; charset=UTF-8", at: a.at,
			body: []byte("<?xml version='1.0' encoding='UTF-8'?><Error><Code>NoSuchKey</Code><Message>The specified key does not exist.</Message></Error>")}, true
	case m[2] != "":
		a.ctype, a.body = "text/plain", []byte(k8sStable)
	case m[1] != "":
		a.body = []byte(k8sSum(p))
	default:
		a.program = world.Binary(p.Deps.Machine, "kubectl")
		a.body, a.size = a.program.Data, int(a.program.Size)
	}
	return a, true
}

var k8sSums struct {
	sync.Mutex
	seed, sum string
}

// k8sSum is the digest of the program. It takes a moment to add up, once.
func k8sSum(p *shell.Proc) string {
	k8sSums.Lock()
	defer k8sSums.Unlock()
	if seed := string(p.Deps.Machine.Seed); k8sSums.seed != seed {
		h := sha256.New()
		_, _ = io.Copy(h, world.Binary(p.Deps.Machine, "kubectl").Reader())
		k8sSums.seed, k8sSums.sum = seed, hex.EncodeToString(h.Sum(nil))
	}
	return k8sSums.sum
}

// keep writes what came where the client was told to.
func (r reply) keep(p *shell.Proc, file string, b []byte) error {
	if r.program == nil || len(b) != len(r.body) {
		return save(p, file, b)
	}
	return p.FS.WriteSized(p.Path(file), r.program.Data, r.program.Size, r.program.Rest, 0o644)
}

// came is how much was received.
func (r reply) came() int {
	if r.program != nil {
		return r.size
	}
	return max(int(r.huge), len(r.body))
}
