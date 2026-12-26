package world

import (
	_ "embed"
	"net/http"
	"strconv"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
)

// NginxWelcome is the page that Ubuntu's nginx puts in /var/www/html/index.nginx-debian.html.
//
//go:embed nginx-welcome.html
var NginxWelcome string

// WebFront is how nginx answers for its bare address: with the page of the package (200), with none to show (403 or
// 404), or by sending people on to where they sign in (302).
func WebFront(m *identity.Machine) int {
	return [...]int{http.StatusOK, http.StatusOK, http.StatusOK, http.StatusForbidden, http.StatusForbidden, http.StatusFound, http.StatusFound, http.StatusNotFound}[m.Seed.Int("web/front", 8)]
}

// CaddyWelcome is the page that Caddy's package puts in /usr/share/caddy (Apache-2.0).
//
//go:embed caddy-welcome.html
var CaddyWelcome string

// CaddyVersion is the release of Caddy on a machine whose site has HTTPS, and CaddyBuilt the date on its files.
const CaddyVersion = "2.11.9"

var CaddyBuilt = time.Date(2026, 11, 5, 1, 3, 0, 0, time.UTC)

// Secured reports whether the machine's site has HTTPS. The process has Go's TLS and no other, and what a server says of
// itself has to agree with how it shakes hands: so such a site has Caddy in front, which is written in Go, and nginx is
// only where nobody can compare the two.
func Secured() bool { return front(nil).has("https") }

// Answering reports whether something answers on a port, and what: another service here that asks it must be told the same as
// anybody else.
func Answering(m *identity.Machine, port uint16) (service string, ok bool) {
	service, ok = serving(m, nil).TCP[port]
	return service, ok
}

// console reports whether MinIO's pages are on, which have a port of their own.
func (p Ports) console() bool { return p.TCP[9001] == "minio" }

// CDN is where the pages of this machine that have their scripts elsewhere have them, a host inside.
func CDN(m *identity.Machine) string {
	return "http://" + m.Pick("web/cdn", "static", "assets", "cdn", "files", "mirror", "pkgs", "artifacts", "www-static") + "." + m.Domain + "/"
}

func siteCert(m *identity.Machine) string { return "/etc/ssl/certs/" + m.Hostname + ".pem" }
func siteKey(m *identity.Machine) string  { return "/etc/ssl/private/" + m.Hostname + ".key" }

// CaddyTag is the ETag that Caddy's file server gives a file.
func CaddyTag(at time.Time, size int) string {
	return `"` + strconv.FormatInt(at.UnixNano(), 36) + "-" + strconv.FormatInt(int64(size), 36) + `"`
}
