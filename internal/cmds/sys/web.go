package sys

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// reply is a web server's answer.
type reply struct {
	code   int
	ctype  string
	body   []byte
	server string
	// The rest is known only of an answer that really came from a server.
	raw, reason string // the head as it was sent
	header      http.Header
	size        int   // of the body that a HEAD request did not get
	rest        int   // of the body that did not come
	huge        int64 // how much came, when body is only the beginning
	sized, old  bool  // the length was given; there was no head at all
	at          netip.Addr
	tls         *tls.ConnectionState
	doubt       string    // what is wrong with the certificate
	h2          bool      // it is shown as if it had come by HTTP/2
	program     *vfs.Node // a large file of the machine's own, of which body is only the start
}

func (r reply) status() string {
	if r.raw != "" {
		return r.reason
	}
	return http.StatusText(r.code)
}

// length is what the server says the body's is, and whether it does.
func (r reply) length() (n int, known bool) {
	if r.raw == "" {
		return max(r.size, r.came()), true
	}
	if r.sized && r.size == 0 {
		return r.came(), true
	}
	return max(r.size, r.came()), r.sized
}

func asText(s string) reply {
	return reply{code: 200, ctype: "text/plain; charset=utf-8", body: []byte(s)}
}

func asJSON(v any) reply {
	b, _ := json.Marshal(v)
	return reply{code: 200, ctype: "application/json", body: b}
}

// place is where the machine says it is, from the site in its name.
type place struct{ city, region, country, cc, loc, zone, aws string }

func placeOf(p *shell.Proc) place {
	x := p.Deps.Machine.Story.Site
	return place{x.City, x.Region, x.Country, x.CC, fmt.Sprintf("%.4f,%.4f", x.Lat, x.Lon), x.Zone, x.AWS}
}

// whatIsMyIP answers the services attackers ask for the machine's public address. Without one to tell, they are as far
// away as everything else. Whose network it is only the operator can say, and it is easily looked up, so without that the
// ones that tell it have had too many questions from there today.
func whatIsMyIP(p *shell.Proc, u *url.URL) (reply, bool) {
	m := p.Deps.Machine
	host := strings.ToLower(u.Hostname())
	for _, x := range []string{"www.", "ipv4.", "ip4.", "v4.", "4."} {
		host = strings.TrimPrefix(host, x)
	}
	if !m.PublicIP.IsValid() {
		return reply{}, false
	}
	ip, at := m.PublicIP.String(), placeOf(p)
	path := strings.Trim(u.Path, "/")
	if path == "cdn-cgi/trace" && (host == "cloudflare.com" || host == "1.1.1.1" || host == "one.one.one.one") {
		now := p.Now()
		return asText(fmt.Sprintf("fl=%df%d\nh=%s\nip=%s\nts=%d.%03d\nvisit_scheme=%s\nuag=curl/8.5.0\ncolo=%s\nsliver=none\nhttp=http/%s\nloc=%s\ntls=%s\nsni=%s\nwarp=off\ngateway=off\nrbi=off\nkex=%s\n", 20+m.Seed.Int("trace/fl", 700), 1+m.Seed.Int("trace/n", 400), u.Hostname(), ip,
			now.Unix(), now.Nanosecond()/1e6, u.Scheme, strings.ToUpper(m.Story.Site.Code), pick(u.Scheme == "https", "2", "1.1"), at.cc, pick(u.Scheme == "https", "TLSv1.3", "off"), pick(u.Scheme == "https", "plaintext", "off"), pick(u.Scheme == "https", "X25519", "none"))), true
	}
	switch host {
	case "ifconfig.me", "ifconfig.co", "ifconfig.io", "ip.sb", "api.ip.sb", "ident.me", "ipecho.net", "myexternalip.com", "wtfismyip.com", "icanhazip.com", "checkip.amazonaws.com", "myip.dnsomatic.com", "ip.me", "inet-ip.info":
		if path == "country" || path == "country-iso" {
			return asText(pick(path == "country", at.country, at.cc) + "\n"), true
		}
		if strings.HasSuffix(path, "json") {
			return asJSON(map[string]any{"ip": ip, "ip_addr": ip, "country": at.country, "country_iso": at.cc, "city": at.city}), true
		}
		return asText(ip + pick(host == "ifconfig.me" || host == "ident.me" || host == "ipecho.net" || host == "myexternalip.com", "", "\n")), true
	case "api.ipify.org", "api64.ipify.org":
		if u.Query().Get("format") == "json" {
			return asJSON(map[string]string{"ip": ip}), true
		}
		return asText(ip), true
	case "api.myip.com":
		return asText(fmt.Sprintf("{\"ip\":%q,\"country\":%q,\"cc\":%q}", ip, at.country, at.cc)), true
	case "checkip.dyndns.org", "checkip.dyndns.com":
		r := asText("<html><head><title>Current IP Check</title></head><body>Current IP Address: " + ip + "</body></html>\r\n")
		r.ctype = "text/html"
		return r, true
	case "httpbin.org", "httpbingo.org":
		if path == "ip" {
			r := asText("{\n  \"origin\": \"" + ip + "\"\n}\n")
			r.ctype = "application/json"
			return r, true
		}
	case "myip.ipip.net":
		return asText(fmt.Sprintf("当前 IP：%s  来自于：%s %s %s\n", ip, at.country, at.region, at.city)), true
	case "ipinfo.io":
		path = strings.Trim(strings.TrimPrefix(path, ip), "/")
		if path == "ip" {
			return asText(ip + "\n"), true
		}
		if n := m.Story.Network; n != "" {
			l := [][2]string{{"ip", ip}, {"city", at.city}, {"region", at.region}, {"country", at.cc}, {"loc", at.loc}, {"org", n}, {"timezone", at.zone}, {"readme", "https://ipinfo.io/missingauth"}}
			for _, x := range l {
				if x[0] == path {
					return asText(x[1] + "\n"), true
				}
			}
			r := asText("{\n" + members(l, "  \"%s\": %s", ",\n") + "\n}")
			r.ctype = "application/json; charset=utf-8"
			if path != "" && path != "json" {
				r = reply{code: 404, ctype: r.ctype, body: []byte("{\n  \"status\": 404,\n  \"error\": {\n    \"title\": \"Wrong ip\",\n    \"message\": \"Please provide a valid IP address\"\n  }\n}\n")}
			}
			return r, true
		}
		return reply{code: 429, ctype: "application/json; charset=utf-8", body: []byte("{\n  \"status\": 429,\n  \"error\": {\n    \"title\": \"Rate limit exceeded\",\n    \"message\": \"You've hit the daily limit for the unauthenticated API.  Create an API access token by signing up to get 50k req/month.\"\n  }\n}\n")}, true
	case "ip-api.com":
		kind, asked, _ := strings.Cut(path, "/")
		if n := m.Story.Network; n != "" && (asked == "" || asked == ip) {
			_, isp, _ := strings.Cut(n, " ")
			lat, lon, _ := strings.Cut(at.loc, ",")
			l := [][2]string{{"status", "success"}, {"country", at.country}, {"countryCode", at.cc}, {"region", strings.ToUpper(at.region[:2])}, {"regionName", at.region}, {"city", at.city}, {"zip", ""}, {"lat", lat}, {"lon", lon}, {"timezone", at.zone}, {"isp", isp}, {"org", isp}, {"as", n}, {"query", ip}}
			if want := u.Query().Get("fields"); want != "" {
				l = slices.DeleteFunc(l, func(x [2]string) bool { return !slices.Contains(strings.Split(want, ","), x[0]) })
			}
			switch kind {
			case "json":
				r := asText("{" + members(l, "\"%s\":%s", ",") + "}")
				r.ctype = "application/json; charset=utf-8"
				return r, true
			case "line", "csv":
				var v []string
				for _, x := range l {
					v = append(v, x[1])
				}
				return asText(strings.Join(v, pick(kind == "line", "\n", ",")) + "\n"), true
			}
		}
		return reply{code: 429, ctype: "text/plain; charset=utf-8"}, true
	}
	return reply{}, false
}

// members writes names and values as the members of an object in their order, latitudes and longitudes as numbers.
func members(l [][2]string, form, between string) string {
	var s []string
	for _, x := range l {
		v, _ := json.Marshal(x[1])
		if x[0] == "lat" || x[0] == "lon" {
			v = []byte(x[1])
		}
		s = append(s, fmt.Sprintf(form, x[0], v))
	}
	return strings.Join(s, between)
}
