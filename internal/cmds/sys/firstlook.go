package sys

import (
	"fmt"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	aijson "github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/shell"
)

// This file is what somebody asks first from a machine that is new to him: which address it has, where it is, how fast
// it is, or only whether it gets out. They all say the same of it.

// tellers are those that tell an address, beside the ones of whatIsMyIP.
var tellers = strings.Fields("api.myip.com ipapi.co ipwho.is checkip.dyndns.org api.seeip.org ip.sb api.ip.sb api-ipv4.ip.sb wttr.in www.speedtest.net speedtest.net fast.com")

// flares are what Cloudflare itself answers at.
var flares = strings.Fields("cloudflare.com www.cloudflare.com one.one.one.one 1.1.1.1 1.0.0.1")

// firstLook answers what whatIsMyIP does, and the rest of them. agent is the program that asks.
func firstLook(p *shell.Proc, method string, u *url.URL, agent string) (reply, bool) {
	host, m := strings.ToLower(u.Hostname()), p.Deps.Machine
	path := strings.Trim(u.Path, "/")
	if n := u.Port(); n != "" && n != "80" && n != "443" {
		return reply{}, false
	}
	say := func(status string, ctype, body string, head ...string) (reply, bool) {
		return pageReply(page{status: status, head: append([]string{"Date: " + p.Now().UTC().Format(http.TimeFormat), "Content-Type: " + ctype, "Connection: keep-alive"}, head...), body: body}, method), true
	}
	if slices.Contains(flares, host) && path != "cdn-cgi/trace" {
		to := ""
		switch {
		case u.Scheme == "http" || host == "cloudflare.com":
			to = "https://" + map[bool]string{true: "www.cloudflare.com", false: host}[host == "cloudflare.com" && u.Scheme == "https"] + u.RequestURI()
		case host == "1.1.1.1" || host == "1.0.0.1":
			to = "https://one.one.one.one/"
		default:
			name := pick(host == "one.one.one.one", "1.1.1.1 — The free app that makes your Internet faster.", "Connect, protect, and build everywhere | Cloudflare")
			return say("200 OK", "text/html; charset=utf-8", "<!DOCTYPE html>\n<html lang=\"en-us\">\n<head><meta charset=\"utf-8\"><title>"+name+"</title></head>\n<body></body>\n</html>\n", "Server: cloudflare", "CF-RAY: "+rayOf(p))
		}
		return say("301 Moved Permanently", "text/html", "<html>\r\n<head><title>301 Moved Permanently</title></head>\r\n<body>\r\n<center><h1>301 Moved Permanently</h1></center>\r\n<hr><center>cloudflare</center>\r\n</body>\r\n</html>\r\n", "Location: "+to, "Server: cloudflare", "CF-RAY: "+rayOf(p))
	}
	if !m.PublicIP.IsValid() { // nobody told us what they would say, and the true address is not for telling
		if known := slices.Contains(tellers, host) || slices.Contains(flares, host); known || isTeller(host) {
			return say("429 Too Many Requests", "text/plain; charset=utf-8", "")
		}
		return reply{}, false
	}
	ip, at := m.PublicIP.String(), placeOf(p)
	_, isp, _ := strings.Cut(m.Story.Network, " ")
	as, _, _ := strings.Cut(strings.TrimPrefix(m.Story.Network, "AS"), " ")
	lat, lon, _ := strings.Cut(at.loc, ",")
	limited := func() (reply, bool) {
		return say("429 Too Many Requests", "application/json", `{"error": true, "reason": "RateLimited", "message": "Visit https://ipapi.co/ratelimited/ for details"}`, "Server: cloudflare")
	}
	switch host {
	case "ifconfig.me":
		if path == "all.json" {
			port := fmt.Sprint(32768 + p.Now().UnixNano()/7919%28000)
			return say("200 OK", "application/json", aijson.Compact.JSON(aijson.O{"ip_addr", ip, "user_agent", agent, "port", port, "method", method, "mime", "*/*", "via", "1.1 google", "forwarded", ip + ",34.160.111.145"}), "access-control-allow-origin: *", "via: 1.1 google")
		}
		if path == "ua" {
			return say("200 OK", "text/plain", agent, "access-control-allow-origin: *", "via: 1.1 google")
		}
	case "cloudflare.com", "www.cloudflare.com", "one.one.one.one", "1.1.1.1", "1.0.0.1":
		secure := u.Scheme == "https"
		s := fmt.Sprintf("fl=%df%d\nh=%s\nip=%s\nts=%d.%03d\nvisit_scheme=%s\nuag=%s\ncolo=%s\nsliver=none\nhttp=http/1.1\nloc=%s\ntls=%s\nsni=%s\nwarp=off\ngateway=off\nrbi=off\nbext=off\nkex=%s\n", 300+m.Seed.Int("look/fl", 500), 10+m.Seed.Int("look/fl/2", 300), host, ip, p.Now().Unix(), p.Now().Nanosecond()/1e6,
			u.Scheme, agent, colo(p), at.cc, pick(secure, "TLSv1.3", "off"), pick(!secure || host[0] == '1', "off", "plaintext"), pick(secure, "X25519", "none"))
		return say("200 OK", "text/plain", s, "Access-Control-Allow-Origin: *", "Expires: Thu, 01 Jan 1970 00:00:01 GMT", "Server: cloudflare", "CF-RAY: "+rayOf(p))
	case "api.myip.com":
		return say("200 OK", "text/html; charset=UTF-8", aijson.Compact.JSON(aijson.O{"ip", ip, "country", at.country, "cc", at.cc}), "Server: cloudflare")
	case "api.seeip.org":
		if path == "jsonip" || u.Query().Get("format") == "json" {
			return say("200 OK", "application/json", `{"ip":"`+ip+`"}`)
		}
		return say("200 OK", "text/plain", ip)
	case "checkip.dyndns.org":
		return say("200 OK", "text/html", "<html><head><title>Current IP Check</title></head><body>Current IP Address: "+ip+"</body></html>\r\n", "Server: DynDNS-CheckIP/1.2.0", "Cache-Control: no-cache", "Pragma: no-cache")
	case "ipapi.co": // it has had enough of most networks, and says so
		return limited()
	case "ipwho.is":
		if m.Story.Network == "" {
			return say("429 Too Many Requests", "application/json", `{"success":false,"message":"You've hit the monthly limit"}`)
		}
		return say("200 OK", "application/json; charset=utf-8", aijson.Compact.JSON(aijson.O{"ip", ip, "success", true, "type", "IPv4", "country", at.country, "country_code", at.cc, "region", at.region, "city", at.city, "latitude", jsonNumber(lat), "longitude", jsonNumber(lon), "connection", aijson.O{"asn", jsonNumber(as), "org", isp, "isp", isp}, "timezone", aijson.O{"id", at.zone}}))
	case "api.ip.sb", "ip.sb", "api-ipv4.ip.sb":
		if path == "geoip" || path == "geoip/"+ip {
			if m.Story.Network == "" {
				return limited()
			}
			return say("200 OK", "application/json; charset=utf-8", aijson.Compact.JSON(aijson.O{"organization", isp, "longitude", jsonNumber(lon), "city", at.city, "timezone", at.zone, "isp", isp, "offset", 0, "region", at.region, "asn", jsonNumber(as), "asn_organization", isp, "country", at.country, "ip", ip, "latitude", jsonNumber(lat), "country_code", at.cc}), "Server: cloudflare")
		}
	case "wttr.in":
		return say("200 OK", "text/plain; charset=utf-8", weather(p, path, u.Query().Get("format")), "Access-Control-Allow-Origin: *")
	case "fast.com":
		if path == "" {
			return say("200 OK", "text/html", "<!DOCTYPE html PUBLIC \"-//W3C//DTD HTML 4.01//EN\" \"http://www.w3.org/TR/html4/strict.dtd\">\n<html>\n    <head>\n        <meta http-equiv=\"content-type\" content=\"text/html; charset=UTF-8\">\n        <title>Internet Speed Test | Fast.com</title>\n    </head>\n    <body>\n    <noscript>You need to enable JavaScript to run this app.</noscript>\n    </body>\n</html>\n", "Server: AmazonS3")
		}
	case "speedtest.net", "www.speedtest.net":
		if path == "speedtest-config.php" && m.Story.Network != "" {
			return say("200 OK", "application/xml", fmt.Sprintf("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<settings>\n<client ip=\"%s\" lat=\"%s\" lon=\"%s\" isp=\"%s\" isprating=\"3.7\" rating=\"0\" ispdlavg=\"0\" ispulavg=\"0\" loggedin=\"0\" country=\"%s\"/>\n<server-config threadcount=\"4\" ignoreids=\"\" notonmap=\"\" forcepingid=\"\" preferredserverid=\"\"/>\n<times dl1=\"5000000\" dl2=\"35000000\" dl3=\"800000000\" ul1=\"1000000\" ul2=\"8000000\" ul3=\"35000000\"/>\n<download testlength=\"10\" initialtest=\"250K\" mintestsize=\"250K\" threadsperurl=\"4\"/>\n<upload testlength=\"10\" ratio=\"5\" initialtest=\"0\" mintestsize=\"32K\" threads=\"2\" maxchunksize=\"512K\" maxchunkcount=\"50\" threadsperurl=\"4\"/>\n</settings>\n", ip, lat, lon, strings.ReplaceAll(isp, "&", "&amp;"), at.cc), "Server: cloudflare")
		}
	}
	return whatIsMyIP(p, u)
}

// isTeller reports whether whatIsMyIP knows a host.
func isTeller(host string) bool {
	for _, x := range []string{"www.", "ipv4.", "ip4.", "v4.", "4."} {
		host = strings.TrimPrefix(host, x)
	}
	return slices.Contains(strings.Fields("ifconfig.me ifconfig.co ifconfig.io ip.sb api.ip.sb ident.me ipecho.net myexternalip.com wtfismyip.com icanhazip.com checkip.amazonaws.com myip.dnsomatic.com ip.me inet-ip.info api.ipify.org api64.ipify.org myip.ipip.net ipinfo.io ip-api.com"), host)
}

type jsonNumber string

func (n jsonNumber) MarshalJSON() ([]byte, error) { return []byte(cmpOr(string(n), "0")), nil }

// colo is the data centre of Cloudflare that is nearest.
func colo(p *shell.Proc) string { return strings.ToUpper(p.Deps.Machine.Story.Site.Code) }

func rayOf(p *shell.Proc) string { return "a6" + randomHex(7) + "-" + colo(p) }

// weather is what wttr.in says of a place: for where the machine is the season there, and for others a guess.
func weather(p *shell.Proc, place, format string) string {
	x, now := p.Deps.Machine.Story.Site, p.Now()
	name, _ := url.PathUnescape(place)
	lat := x.Lat
	if name = strings.TrimPrefix(clip(name, 80), "~"); name == "" {
		name = x.City
	} else if !strings.EqualFold(name, x.City) {
		lat = float64(p.Deps.Machine.Seed.Int("look/lat/"+strings.ToLower(name), 110) - 45)
	}
	season := math.Cos(2 * math.Pi * float64(now.YearDay()-200) / 365)
	hour := math.Cos(2 * math.Pi * (float64(now.Hour()) - 15) / 24)
	r := p.Deps.Machine.Seed.Of("look/weather/" + strings.ToLower(name) + now.Format(time.DateOnly))
	t := int(math.Round(27-math.Abs(lat)*0.45+season*lat*0.25+hour*3)) + r.Int("t", 7) - 3
	skies := [][2]string{{"☀️ ", "Sunny"}, {"⛅️", "Partly cloudy"}, {"☁️ ", "Cloudy"}, {"🌦 ", "Light rain shower"}, {"🌫 ", "Mist"}}
	sky := skies[r.Int("sky", len(skies))]
	wind := 4 + r.Int("wind", 25)
	switch format {
	case "1":
		return fmt.Sprintf("%s  %+d°C\n", sky[0], t)
	case "2":
		return fmt.Sprintf("%s  🌡️%+d°C 🌬️→%dkm/h\n", sky[0], t, wind)
	case "3":
		return fmt.Sprintf("%s: %s  %+d°C\n", name, sky[0], t)
	case "4":
		return fmt.Sprintf("%s: %s  🌡️%+d°C 🌬️→%dkm/h\n", name, sky[0], t, wind)
	case "":
		return fmt.Sprintf("Weather report: %s\n\n               %s\n               %+d(%d) °C     \n               → %d km/h      \n               10 km          \n               0.0 mm         \n", name, sky[1], t, t-1, wind)
	}
	return strings.NewReplacer("%l", name, "%c", sky[0], "%C", sky[1], "%t", fmt.Sprintf("%+d°C", t), "%f", fmt.Sprintf("%+d°C", t-1), "%w", fmt.Sprintf("→%dkm/h", wind), "%h", fmt.Sprintf("%d%%", 40+r.Int("wet", 50))).Replace(clip(format, 300)) + "\n"
}
