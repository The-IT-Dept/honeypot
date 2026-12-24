package sys

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/world"
)

// reply is a web server's answer.
type reply struct {
	code   int
	ctype  string
	body   []byte
	server string
}

func (r reply) status() string {
	return map[int]string{200: "OK", 400: "Bad Request", 401: "Unauthorized", 403: "Forbidden", 404: "Not Found", 405: "Method Not Allowed"}[r.code]
}

func asText(s string) reply {
	return reply{code: 200, ctype: "text/plain; charset=utf-8", body: []byte(s)}
}

func asJSON(v any) reply {
	b, _ := json.Marshal(v)
	return reply{code: 200, ctype: "application/json", body: b}
}

func missing(s string) reply { return reply{code: 404, ctype: "application/json", body: []byte(s)} }

// place is where the machine says it is, from the site in its name.
type place struct{ city, region, country, cc, loc, zone, aws string }

func placeOf(p *shell.Proc) place {
	m := p.Deps.Machine
	site := strings.SplitN(m.Domain, ".", 2)[0]
	l := map[string]place{
		"syd": {"Sydney", "New South Wales", "Australia", "AU", "-33.8678,151.2073", "Australia/Sydney", "ap-southeast-2"}, "mel": {"Melbourne", "Victoria", "Australia", "AU", "-37.8140,144.9633", "Australia/Melbourne", "ap-southeast-4"},
		"sin": {"Singapore", "Singapore", "Singapore", "SG", "1.2897,103.8501", "Asia/Singapore", "ap-southeast-1"}, "hnd": {"Tokyo", "Tokyo", "Japan", "JP", "35.6895,139.6917", "Asia/Tokyo", "ap-northeast-1"},
		"sjc": {"San Jose", "California", "United States", "US", "37.3394,-121.8950", "America/Los_Angeles", "us-west-1"}, "ams": {"Amsterdam", "North Holland", "The Netherlands", "NL", "52.3740,4.8897", "Europe/Amsterdam", "eu-central-1"},
		"fra": {"Frankfurt am Main", "Hesse", "Germany", "DE", "50.1155,8.6842", "Europe/Berlin", "eu-central-1"}, "iad": {"Ashburn", "Virginia", "United States", "US", "39.0437,-77.4875", "America/New_York", "us-east-1"},
	}
	if x, ok := l[site[:min(3, len(site))]]; ok {
		return x
	}
	return l["iad"]
}

// network is the made-up owner of the public address: a private AS number and a name from the seed.
func network(p *shell.Proc) (asn int, name string) {
	s := p.Deps.Machine.Seed
	return 64512 + s.Int("asn", 1022), s.Pick("asn/a", "Northline", "Bluegum", "Corvid", "Halden", "Meridian", "Tessera") + " " + s.Pick("asn/b", "Compute", "Data Centers", "Hosting", "Cloud Systems") + " " + s.Pick("asn/c", "LLC", "Ltd", "Inc")
}

// whatIsMyIP answers the services attackers ask for the machine's public address.
func whatIsMyIP(p *shell.Proc, u *url.URL) (reply, bool) {
	m := p.Deps.Machine
	host := strings.ToLower(u.Hostname())
	for _, x := range []string{"www.", "ipv4.", "ip4.", "v4.", "4."} {
		host = strings.TrimPrefix(host, x)
	}
	addr := m.PublicIP
	if !addr.IsValid() {
		addr = netip.AddrFrom4([4]byte{203, 0, 113, byte(1 + m.Seed.Int("public", 254))})
	}
	ip, at := addr.String(), placeOf(p)
	asn, org := network(p)
	as := fmt.Sprintf("AS%d %s", asn, org)
	path := strings.Trim(u.Path, "/")
	switch host {
	case "ifconfig.me", "ifconfig.co", "ifconfig.io", "ip.sb", "api.ip.sb", "ident.me", "ipecho.net", "myexternalip.com", "wtfismyip.com", "icanhazip.com", "checkip.amazonaws.com", "myip.dnsomatic.com", "ip.me", "inet-ip.info":
		if path == "country" || path == "country-iso" {
			return asText(pick(path == "country", at.country, at.cc) + "\n"), true
		}
		if strings.HasSuffix(path, "json") {
			return asJSON(map[string]any{"ip": ip, "ip_addr": ip, "country": at.country, "country_iso": at.cc, "city": at.city, "asn": fmt.Sprintf("AS%d", asn), "asn_org": org}), true
		}
		return asText(ip + pick(host == "ifconfig.me" || host == "ident.me" || host == "ipecho.net" || host == "myexternalip.com", "", "\n")), true
	case "api.ipify.org", "api64.ipify.org":
		if u.Query().Get("format") == "json" {
			return asJSON(map[string]string{"ip": ip}), true
		}
		return asText(ip), true
	case "myip.ipip.net":
		return asText(fmt.Sprintf("当前 IP：%s  来自于：%s %s %s\n", ip, at.country, at.region, at.city)), true
	case "ipinfo.io":
		f := map[string]string{"ip": ip, "city": at.city, "region": at.region, "country": at.cc, "loc": at.loc, "org": as, "timezone": at.zone}
		if path == ip {
			path = ""
		}
		path = strings.TrimPrefix(path, ip+"/")
		if v, ok := f[path]; ok {
			return asText(v + "\n"), true
		}
		if path != "" && path != "json" {
			return missing("{\n  \"status\": 404,\n  \"error\": {\n    \"title\": \"Wrong ip\",\n    \"message\": \"Please provide a valid IP address\"\n  }\n}"), true
		}
		var b strings.Builder
		b.WriteString("{\n")
		for _, k := range []string{"ip", "city", "region", "country", "loc", "org", "timezone"} {
			fmt.Fprintf(&b, "  %q: %q,\n", k, f[k])
		}
		b.WriteString("  \"readme\": \"https://ipinfo.io/missingauth\"\n}")
		return reply{code: 200, ctype: "application/json; charset=utf-8", body: []byte(b.String())}, true
	case "ip-api.com":
		lat, lon, _ := strings.Cut(at.loc, ",")
		keys := []string{"status", "country", "countryCode", "region", "regionName", "city", "zip", "lat", "lon", "timezone", "isp", "org", "as", "query"}
		f := map[string]string{"status": "success", "country": at.country, "countryCode": at.cc, "region": strings.ToUpper(at.region[:2]), "regionName": at.region, "city": at.city, "zip": "", "lat": lat, "lon": lon, "timezone": at.zone, "isp": org, "org": org, "as": as, "query": ip}
		if v := u.Query().Get("fields"); v != "" && strings.Trim(v, "0123456789") != "" {
			want := strings.Split(v, ",")
			keys = slices.DeleteFunc(keys, func(k string) bool { return !slices.Contains(want, k) })
		}
		kind, _, _ := strings.Cut(path, "/")
		var out []string
		for _, k := range keys {
			if kind == "json" {
				out = append(out, fmt.Sprintf("%q:%s", k, pick(k == "lat" || k == "lon", f[k], strconv.Quote(f[k]))))
			} else {
				out = append(out, f[k])
			}
		}
		switch kind {
		case "json":
			return reply{code: 200, ctype: "application/json; charset=utf-8", body: []byte("{" + strings.Join(out, ",") + "}")}, true
		case "csv":
			return asText(strings.Join(out, ",") + "\n"), true
		}
		return asText(strings.Join(out, "\n") + "\n"), true
	}
	return reply{}, false
}

// metadata answers 169.254.169.254 the way a cloud instance's service does. The keys open nothing.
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
		"": "dynamic\nmeta-data\nuser-data", "meta-data": "ami-id\nhostname\niam/\ninstance-id\ninstance-type\nlocal-hostname\nlocal-ipv4\nmac\nplacement/\npublic-ipv4\npublic-keys/\nsecurity-groups",
		"meta-data/ami-id": "ami-0" + m.Seed.Hex("aws/ami", 16), "meta-data/hostname": m.FQDN(), "meta-data/local-hostname": m.FQDN(), "meta-data/instance-id": id, "meta-data/instance-type": pick(world.B300(m), "p6-b300.48xlarge", "p6-b200.48xlarge"),
		"meta-data/local-ipv4": m.PrivateIP.String(), "meta-data/public-ipv4": m.PublicIP.String(), "meta-data/mac": m.MAC, "meta-data/placement": "availability-zone\nregion", "meta-data/placement/availability-zone": at.aws + "a", "meta-data/placement/region": at.aws,
		"meta-data/security-groups": "gpu-nodes", "meta-data/public-keys": "0=ops", "meta-data/iam": "info\nsecurity-credentials/", "meta-data/iam/security-credentials": role,
		"meta-data/iam/info": fmt.Sprintf("{\n  \"Code\" : \"Success\",\n  \"LastUpdated\" : %q,\n  \"InstanceProfileArn\" : \"arn:aws:iam::%s:instance-profile/%s\",\n  \"InstanceProfileId\" : \"AIPA%s\"\n}", when.Format(time.RFC3339), account, role, strings.ToUpper(m.Seed.Hex("aws/profile", 16))),
		"meta-data/iam/security-credentials/" + role: fmt.Sprintf("{\n  \"Code\" : \"Success\",\n  \"LastUpdated\" : %q,\n  \"Type\" : \"AWS-HMAC\",\n  \"AccessKeyId\" : %q,\n  \"SecretAccessKey\" : %q,\n  \"Token\" : %q,\n  \"Expiration\" : %q\n}", when.Format(time.RFC3339), "ASIA"+strings.TrimPrefix(b.AWSID, "AKIA"), b.AWSSecret,
			world.Token(m.Seed, "aws/session", "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", 340)+"==", when.Add(6*time.Hour).Format(time.RFC3339)),
		"user-data":                          "#cloud-config\nhostname: " + m.Hostname + "\nruncmd:\n  - mount -t nfs4 " + world.Peers(m)[8].IP.String() + ":/export/models /mnt/models\n  - echo 'HF_TOKEN=" + b.HF + "' >> /etc/environment\n",
		"dynamic":                            "instance-identity/",
		"dynamic/instance-identity":          "document\npkcs7\nsignature",
		"dynamic/instance-identity/document": fmt.Sprintf("{\n  \"accountId\" : %q,\n  \"architecture\" : \"x86_64\",\n  \"availabilityZone\" : %q,\n  \"instanceId\" : %q,\n  \"privateIp\" : %q,\n  \"region\" : %q\n}", account, at.aws+"a", id, m.PrivateIP.String(), at.aws),
	}
	if v, found := tree[path]; ok && found && strings.HasPrefix(u.Path, "/") {
		r := asText(v)
		r.server, r.ctype = "EC2ws", "text/plain"
		return r
	}
	return html(404, "404 - Not Found")
}

// local answers a request to the machine's own services. up is false when nothing listens on the port.
func local(p *shell.Proc, method string, u *url.URL, port int, body string) (r reply, up bool) {
	m, now := p.Deps.Machine, p.Now()
	if !slices.ContainsFunc(listening(p), func(s world.Socket) bool { return !s.UDP && int(s.Local.Port()) == port }) {
		return r, false
	}
	path := strings.TrimSuffix(u.Path, "/")
	model := world.Served(m)
	switch port {
	case 8000:
		if jobGone(p) {
			return r, false
		}
		start := telemetry.JobOf(m).Start.Unix()
		switch path {
		case "/v1/models":
			return asJSON(map[string]any{"object": "list", "data": []any{map[string]any{"id": model, "object": "model", "created": now.Unix(), "owned_by": "vllm", "root": telemetry.JobOf(m).Model, "parent": nil, "max_model_len": 131072}}}), true
		case "/version":
			return asJSON(map[string]string{"version": m.Versions.VLLM}), true
		case "/health", "/ping":
			return reply{code: 200, ctype: "application/json"}, true
		case "/metrics":
			return asText(fmt.Sprintf("# HELP vllm:num_requests_running Number of requests in model execution batches.\n# TYPE vllm:num_requests_running gauge\nvllm:num_requests_running{engine=\"0\",model_name=%q} %d.0\n# HELP vllm:prompt_tokens_total Number of prefill tokens processed.\n# TYPE vllm:prompt_tokens_total counter\nvllm:prompt_tokens_total{engine=\"0\",model_name=%[1]q} %[3]d.0\nprocess_start_time_seconds %[4]d.0\n", model, 11+now.Second()%17, telemetry.Counter(m, "vllm/prompt", 41000, now), start)), true
		case "/v1/chat/completions", "/v1/completions":
			if method != "POST" {
				return reply{code: 405, ctype: "application/json", body: []byte(`{"detail":"Method Not Allowed"}`)}, true
			}
			text := "Hello! How can I help you today?"
			c := map[string]any{"index": 0, "finish_reason": "stop", "message": map[string]string{"role": "assistant", "content": text}}
			kind := "chat.completion"
			if path == "/v1/completions" {
				c, kind = map[string]any{"index": 0, "finish_reason": "stop", "text": text}, "text_completion"
			}
			return asJSON(map[string]any{"id": "chatcmpl-" + m.Seed.Hex(fmt.Sprint("chat/", now.UnixNano()), 32), "object": kind, "created": now.Unix(), "model": model, "choices": []any{c}, "usage": map[string]int{"prompt_tokens": 3 + len(body)/6, "completion_tokens": 9, "total_tokens": 12 + len(body)/6}}), true
		}
		return missing(`{"detail":"Not Found"}`), true
	case 11434:
		switch path {
		case "":
			return asText("Ollama is running"), true
		case "/api/version":
			return asJSON(map[string]string{"version": "0.13.5"}), true
		case "/api/tags", "/api/ps":
			sum := m.Seed.Hex("ollama/digest", 64)
			return asJSON(map[string]any{"models": []any{map[string]any{"name": "llama3.3:70b", "model": "llama3.3:70b", "modified_at": m.Boot.Add(31 * time.Hour).UTC().Format(time.RFC3339), "size": int64(42520413916), "digest": sum, "details": map[string]string{"format": "gguf", "family": "llama", "parameter_size": "70.6B", "quantization_level": "Q4_K_M"}}}}), true
		}
		return reply{code: 404, ctype: "text/plain", body: []byte("404 page not found")}, true
	case 9400:
		if path != "/metrics" {
			return reply{code: 200, ctype: "text/html; charset=utf-8", body: []byte("<html>\n<head><title>GPU Exporter</title></head>\n<body>\n<h1>GPU Exporter</h1>\n<p><a href=\"./metrics\">Metrics</a></p>\n</body>\n</html>")}, true
		}
		var b strings.Builder
		for _, f := range []struct {
			name, help string
			v          func(g gpu) string
		}{
			{"DCGM_FI_DEV_SM_CLOCK", "SM clock frequency (in MHz).", func(g gpu) string { return strconv.Itoa(g.SMClockMHz) }}, {"DCGM_FI_DEV_GPU_TEMP", "GPU temperature (in C).", func(g gpu) string { return strconv.Itoa(g.TempC) }},
			{"DCGM_FI_DEV_POWER_USAGE", "Power draw (in W).", func(g gpu) string { return fmt.Sprintf("%.6f", g.PowerW) }}, {"DCGM_FI_DEV_GPU_UTIL", "GPU utilization (in %).", func(g gpu) string { return strconv.Itoa(g.UtilPct) }},
			{"DCGM_FI_DEV_FB_USED", "Framebuffer memory used (in MiB).", func(g gpu) string { return strconv.Itoa(g.MemUsedMiB) }},
		} {
			fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %[1]s gauge\n", f.name, f.help)
			for _, g := range gpus(p) {
				fmt.Fprintf(&b, "%s{gpu=\"%d\",UUID=%q,pci_bus_id=%q,device=\"nvidia%[2]d\",modelName=%[5]q,Hostname=%[6]q,DCGM_FI_DRIVER_VERSION=%[7]q} %[8]s\n", f.name, g.Index, g.UUID, g.BusID, m.GPUName, m.Hostname, m.Versions.Driver, f.v(g))
			}
		}
		return asText(b.String()), true
	case 10248:
		return pick(path == "/healthz", asText("ok"), reply{code: 404, ctype: "text/plain; charset=utf-8", body: []byte("404 page not found\n")}), true
	case 10250, 273:
		return reply{code: 401, ctype: "text/plain; charset=utf-8", body: []byte("Unauthorized")}, true
	case 9100:
		if path == "/metrics" {
			l := telemetry.LoadAt(m, now)
			return asText(fmt.Sprintf("# HELP node_load1 1m load average.\n# TYPE node_load1 gauge\nnode_load1 %.2f\n# HELP node_boot_time_seconds Node boot time, in unixtime.\n# TYPE node_boot_time_seconds gauge\nnode_boot_time_seconds %d\n# HELP node_uname_info Labeled system information as provided by the uname system call.\n# TYPE node_uname_info gauge\nnode_uname_info{machine=\"x86_64\",nodename=%q,release=%q,sysname=\"Linux\"} 1\n", l[0], m.Boot.Unix(), m.Hostname, m.Versions.Kernel)), true
		}
		return reply{code: 200, ctype: "text/html; charset=UTF-8", body: []byte("<html><head><title>Node Exporter</title></head><body><h1>Prometheus Node Exporter</h1><p><a href=\"/metrics\">Metrics</a></p></body></html>\n")}, true
	}
	return reply{code: 404, ctype: "text/plain; charset=utf-8", body: []byte("404 page not found\n")}, true
}

// dockerSocket answers curl --unix-socket /var/run/docker.sock.
func dockerSocket(p *shell.Proc, method string, u *url.URL) reply {
	m := p.Deps.Machine
	path := u.Path
	if f := strings.SplitN(path, "/", 3); len(f) == 3 && strings.HasPrefix(f[1], "v1.") {
		path = "/" + f[2]
	}
	switch {
	case path == "/_ping":
		return asText("OK")
	case path == "/version":
		return asJSON(map[string]string{"Version": m.Versions.Docker, "ApiVersion": "1.51", "MinAPIVersion": "1.24", "Os": "linux", "Arch": "amd64", "KernelVersion": m.Versions.Kernel})
	case path == "/containers/json":
		var l []any
		for _, c := range containers(p) {
			if c.Finished.IsZero() || u.Query().Get("all") != "" {
				l = append(l, map[string]any{"Id": c.ID, "Names": []string{"/" + c.Name}, "Image": c.Image, "Command": strings.Join(c.Args, " "), "Created": c.Created.Unix(), "State": pick(c.Finished.IsZero(), "running", "exited"), "Status": "Up " + ago(p.Now().Sub(c.Created))})
			}
		}
		return asJSON(l)
	case path == "/images/json":
		var l []any
		for _, i := range world.Images(m) {
			l = append(l, map[string]any{"Id": "sha256:" + i.ID, "RepoTags": []string{i.Repo + ":" + i.Tag}, "Created": i.Created.Unix(), "Size": i.Bytes})
		}
		return asJSON(l)
	case method == "POST" && path == "/containers/create":
		return reply{code: 400, ctype: "application/json", body: []byte(`{"message":"no image specified"}`)}
	}
	return missing(`{"message":"page not found"}`)
}
