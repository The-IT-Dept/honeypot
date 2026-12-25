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
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world"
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
	size        int  // of the body that a HEAD request did not get
	sized, old  bool // the length was given; there was no head at all
	at          netip.Addr
	tls         *tls.ConnectionState
	doubt       string // what is wrong with the certificate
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
		return max(r.size, len(r.body)), true
	}
	if r.sized && r.size == 0 {
		return len(r.body), true
	}
	return max(r.size, len(r.body)), r.sized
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

// metadata answers 169.254.169.254 the way a cloud instance's service does, for operators who chose all the bait there
// is: a server that stands in a rack has no such thing. The keys open nothing.
func metadata(p *shell.Proc, method string, u *url.URL) reply {
	m := p.Deps.Machine
	at := placeOf(p)
	b := world.Bait(m)
	html := func(code int, s string) reply {
		return reply{code: code, server: "EC2ws", ctype: "text/html", body: []byte("<?xml version=\"1.0\" encoding=\"iso-8859-1\"?>\n<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Transitional//EN\"\n\t\"http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd\">\n<html xmlns=\"http://www.w3.org/1999/xhtml\" xml:lang=\"en\" lang=\"en\">\n <head>\n  <title>" + s + "</title>\n </head>\n <body>\n  <h1>" + s + "</h1>\n </body>\n</html>\n")}
	}
	role := "gpu-node-" + strings.SplitN(m.Hostname, "-", 2)[0]
	account := m.Seed.Digits("aws/account", 12)
	id := "i-0" + m.Seed.Hex("aws/instance", 16)
	path := strings.Trim(u.Path, "/")
	_, path, ok := strings.Cut(path+"/", "/")
	path = strings.Trim(path, "/")
	if u.Path == "/" || u.Path == "" {
		return asText("1.0\n2007-01-19\n2009-04-04\n2016-09-02\n2019-10-01\n2021-07-15\nlatest")
	}
	if path == "api/token" {
		if method != "PUT" {
			return html(405, "405 - Not Allowed")
		}
		return asText(world.Token(m.Seed, "aws/token", "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_", 54) + "==")
	}
	when := p.Now().UTC().Truncate(time.Hour)
	tree := map[string]string{
		"": "dynamic\nmeta-data\nuser-data", "meta-data": "ami-id\nhostname\niam/\ninstance-id\ninstance-type\nlocal-hostname\nlocal-ipv4\nmac\nplacement/\npublic-keys/\nsecurity-groups",
		"meta-data/ami-id": "ami-0" + m.Seed.Hex("aws/ami", 16), "meta-data/hostname": m.FQDN(), "meta-data/local-hostname": m.FQDN(), "meta-data/instance-id": id, "meta-data/instance-type": pick(world.B300(m), "p6-b300.48xlarge", "p6-b200.48xlarge"),
		"meta-data/local-ipv4": m.PrivateIP.String(), "meta-data/mac": m.MAC, "meta-data/placement": "availability-zone\nregion", "meta-data/placement/availability-zone": at.aws + "a", "meta-data/placement/region": at.aws,
		"meta-data/security-groups": "gpu-nodes", "meta-data/public-keys": "0=ops", "meta-data/iam": "info\nsecurity-credentials/", "meta-data/iam/security-credentials": role,
		"meta-data/iam/info": fmt.Sprintf("{\n  \"Code\" : \"Success\",\n  \"LastUpdated\" : %q,\n  \"InstanceProfileArn\" : \"arn:aws:iam::%s:instance-profile/%s\",\n  \"InstanceProfileId\" : \"AIPA%s\"\n}", when.Format(time.RFC3339), account, role, strings.ToUpper(m.Seed.Hex("aws/profile", 16))),
		"meta-data/iam/security-credentials/" + role: fmt.Sprintf("{\n  \"Code\" : \"Success\",\n  \"LastUpdated\" : %q,\n  \"Type\" : \"AWS-HMAC\",\n  \"AccessKeyId\" : %q,\n  \"SecretAccessKey\" : %q,\n  \"Token\" : %q,\n  \"Expiration\" : %q\n}", when.Format(time.RFC3339), "ASIA"+world.Token(m.Seed, "aws/role", "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 16), world.Token(m.Seed, "aws/role/secret", "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", 40),
			world.Token(m.Seed, "aws/session", "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", 340)+"==", when.Add(6*time.Hour).Format(time.RFC3339)),
		"user-data":                          "#cloud-config\nhostname: " + m.Hostname + "\nruncmd:\n  - " + world.ShareMount(m) + "\n  - echo 'HF_TOKEN=" + b.HF + "' >> /etc/environment\n",
		"dynamic":                            "instance-identity/",
		"dynamic/instance-identity":          "document\npkcs7\nsignature",
		"dynamic/instance-identity/document": fmt.Sprintf("{\n  \"accountId\" : %q,\n  \"architecture\" : \"x86_64\",\n  \"availabilityZone\" : %q,\n  \"instanceId\" : %q,\n  \"privateIp\" : %q,\n  \"region\" : %q\n}", account, at.aws+"a", id, m.PrivateIP.String(), at.aws),
	}
	if m.PublicIP.IsValid() {
		tree["meta-data"], tree["meta-data/public-ipv4"] = strings.Replace(tree["meta-data"], "\npublic-keys", "\npublic-ipv4\npublic-keys", 1), m.PublicIP.String()
	}
	if v, found := tree[path]; ok && found && strings.HasPrefix(u.Path, "/") {
		r := asText(v)
		r.server, r.ctype = "EC2ws", "text/plain"
		return r
	}
	return html(404, "404 - Not Found")
}
