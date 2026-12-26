package web

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math/big"
	"math/rand/v2"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/xcrypto/prime"
)

// A server is asked under many names, and somebody forgot something else under each of them. Which one to three files it
// is follows from the seed and the name, so that a name has always the same ones and no name has them all. The bare
// address and the machine's own name have what the site has, and nothing here.

// spare are files that a name may have, by path. What is in them opens nothing, and is known again when it is used.
func (s *site) spare(prod, dev string) map[string]func() string {
	m, k := s.m, s.k
	as := func(text string) func() string { return func() string { return text } }
	out := map[string]func() string{"/.env.bak": as(prod), "/.env.old": as(prod), "/.env.backup": as(prod), "/.env.local": as(dev),
		"/.netrc":               as("machine git." + m.Domain + "\nlogin " + k.person + "\npassword " + k.GitLab + "\n\nmachine api.wandb.ai\n  login user\n  password " + k.WandB + "\n"),
		"/.pypirc":              as("[distutils]\nindex-servers =\n    gitlab\n\n[gitlab]\nrepository = https://git." + m.Domain + fmt.Sprintf("/api/v4/projects/%d/packages/pypi\nusername = __token__\npassword = ", 10+m.Seed.Int("web/pypirc", 90)) + k.GitLab + "\n"),
		"/service-account.json": sync.OnceValue(func() string { return serviceAccount(m) }),
		"/backup.sql.gz":        as(string(zip1(dump(m, k, deployed(m)), deployed(m)))),
	}
	if k.wordpress {
		out["/wp-config.php.bak"] = as(k.wpConfig(m))
	}
	return out
}

// named is the name that a request asks for, or "" where it is none of a site's: an address, or the machine itself.
func (q *req) named() string {
	h := strings.TrimSuffix(hostOf(q.r), ".")
	if _, err := netip.ParseAddr(strings.Trim(h, "[]")); err == nil || !strings.Contains(h, ".") || len(h) > 253 || h == strings.ToLower(q.s.m.FQDN()) || h == strings.ToLower(q.s.m.Domain) {
		return ""
	}
	return h
}

// forgotten is the file at the path that was asked for, if it is one of those that the name has.
func (q *req) forgotten() *file {
	text := q.s.others[q.path]
	if text == nil || placeOf(q.port) != main {
		return nil
	}
	name := q.named()
	if name == "" || q.path == "/wp-config.php.bak" && !q.s.m.Story.HasOn("wordpress", q.port) {
		return nil
	}
	r, all := q.s.m.Seed.Rand("web/host/"+name), sorted(q.s.others)
	for _, i := range r.Perm(len(all))[:1+r.IntN(3)] {
		if all[i] == q.path {
			return &file{body: []byte(text()), place: main, mtime: deployed(q.s.m).Add(-time.Duration(r.IntN(40*24*3600)) * time.Second)}
		}
	}
	return nil
}

// at is what the web server itself has at the path, for the port and the name that were asked.
func (q *req) at() *file {
	if q.s.alone() { // a product that is no site of theirs
		return nil
	}
	if f := q.s.files[q.path]; f != nil && f.place&placeOf(q.port) != 0 && (f.product == "" || q.s.m.Story.HasOn(f.product, q.port)) {
		return f
	}
	return q.forgotten()
}

// serviceAccount is the file that Google gives out for a program, with a key that nobody has ever told Google of.
func serviceAccount(m *identity.Machine) string {
	mail, project := world.GoogleAccount(m)
	der, err := x509.MarshalPKCS8PrivateKey(rsaKey(m.Seed.Rand("web/gcp/key")))
	if err != nil {
		return "{}\n"
	}
	key := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	return fmt.Sprintf(`{
  "type": "service_account",
  "project_id": %q,
  "private_key_id": %q,
  "private_key": %q,
  "client_email": %q,
  "client_id": "1%s",
  "auth_uri": "https://accounts.google.com/o/oauth2/auth",
  "token_uri": "https://oauth2.googleapis.com/token",
  "auth_provider_x509_cert_url": "https://www.googleapis.com/oauth2/v1/certs",
  "client_x509_cert_url": "https://www.googleapis.com/robot/v1/metadata/x509/%s",
  "universe_domain": "googleapis.com"
}
`, project, m.Seed.Hex("web/gcp/id", 40), key, mail, m.Seed.Digits("web/gcp/client", 20), strings.Replace(mail, "@", "%40", 1))
}

// rsaKey is a key of 2048 bits that r leads to, the same each time, which rsa.GenerateKey takes care not to give.
func rsaKey(r *rand.Rand) *rsa.PrivateKey {
	one, two, e := big.NewInt(1), big.NewInt(2), big.NewInt(65537)
	next := func() *big.Int {
		b := make([]byte, 128)
		for i := range b {
			b[i] = byte(r.Uint32())
		}
		b[0], b[127] = b[0]|0xc0, b[127]|1
		var last *big.Int
		p, _ := prime.First(func() *big.Int {
			if last == nil {
				last = new(big.Int).SetBytes(b)
			} else {
				last = new(big.Int).Add(last, two)
			}
			return last
		}, nil)
		return p
	}
	p, q := next(), next()
	k := &rsa.PrivateKey{PublicKey: rsa.PublicKey{N: new(big.Int).Mul(p, q), E: 65537}, Primes: []*big.Int{p, q}}
	k.D = new(big.Int).ModInverse(e, new(big.Int).Mul(new(big.Int).Sub(p, one), new(big.Int).Sub(q, one)))
	k.Precompute()
	return k
}
