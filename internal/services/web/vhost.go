package web

import (
	"net/http"
	"net/netip"
	"strings"
	"sync"

	"github.com/the-it-dept/honeypot/internal/identity"
)

// Every name under the zones leads here, and most who come have made theirs up from what companies call their servers:
// what answers is up to that. It follows from the name and the seed alone, so that a name is the same to everybody,
// and nothing is kept for one.

// means says what a word in a name promises: a service of this program (its name), a program of this package
// ("web/confluence"), or this site with one of its products for the whole of it ("site/laravel"). Where there are
// several, the install has one of them.
var means = func() map[string]string {
	out := map[string]string{}
	for _, l := range [][2]string{
		{"grafana metrics monitor monitoring graphs observability", "grafana"}, {"prometheus prom", "prometheus"}, {"jenkins ci cicd build builds", "jenkins"},
		{"kibana logs log elk logging", "kibana"}, {"elastic elasticsearch opensearch es", "elasticsearch"}, {"argocd argo cd gitops", "argocd"},
		{"vault secrets", "vault"}, {"minio s3 storage objects bucket buckets", "minio"}, {"portainer docker containers", "portainer"},
		{"n8n automation automate workflow workflows flows webhook webhooks hooks", "n8n"}, {"openwebui webui chat gpt ai", "openwebui"}, {"litellm llm", "litellm"},
		{"vllm inference", "vllm"}, {"ollama", "ollama"}, {"mlflow experiments", "mlflow"}, {"registry harbor cr", "registry"}, {"consul", "consul"}, {"nomad", "nomad"},
		{"jupyter jupyterhub jupyterlab notebook notebooks lab", "jupyter"}, {"ray", "ray"}, {"comfy comfyui", "comfyui"}, {"sd stablediffusion", "sdwebui"}, {"gradio", "gradio"},
		{"langflow", "langflow"}, {"qdrant", "qdrant"}, {"chroma chromadb", "chroma"}, {"mcp", "mcp"}, {"k8s kube kubernetes", "kube-apiserver"}, {"couchdb", "couchdb"}, {"clickhouse", "clickhouse"},

		{"whm whostmgr", "web/whm"}, {"cpanel cp hosting webdisk cpcontacts cpcalendars", "web/cpanel"}, {"webmail roundcube mail wmail imap", "web/roundcube"},
		{"git gitlab gitea code scm repo repos", "web/gitlab"}, {"confluence wiki docs kb knowledge", "web/confluence"}, {"jira issues tickets ticket support helpdesk servicedesk tracker", "web/jira"},
		{"keycloak sso auth idp iam identity oauth oidc saml login id", "web/keycloak"}, {"vpn sslvpn remote ra gw", "web/ivanti|web/citrix|web/globalprotect|site/fortigate"},
		{"fortigate fortinet", "site/fortigate"}, {"ivanti pulse", "web/ivanti"}, {"citrix netscaler", "web/citrix"}, {"globalprotect gp paloalto", "web/globalprotect"},
		{"nextcloud", "web/nextcloud"}, {"owncloud", "web/owncloud"}, {"cloud files drive share", "web/nextcloud|web/owncloud"}, {"zabbix nms", "web/zabbix"}, {"pma phpmyadmin mysql mariadb db database sql", "web/phpmyadmin"}, {"adminer", "web/adminer"},

		{"owa exchange autodiscover outlook ecp mapi", "site/owa"}, {"blog wp wordpress cms news", "site/wordpress"}, {"tomcat", "site/tomcat"}, {"nacos", "site/nacos"}, {"solr", "site/solr"}, {"druid", "site/druid"},
		{"geoserver gis maps", "site/geoserver"}, {"skywalking", "site/skywalking"}, {"weblogic", "site/weblogic"},
	} {
		for w := range strings.FieldsSeq(l[0]) {
			out[w] = l[1]
		}
	}
	return out
}()

// maybe are words that say little, and count only where a name has none of the others.
var maybe = func() map[string]string {
	out := map[string]string{}
	for _, l := range [][2]string{
		{"api apis backend service services svc gateway rest", "site/spring|site/spring|site/laravel"}, {"app apps web webapp my account accounts", "site/nextjs"},
		{"crm erp hr hrm billing invoice invoices pay payments shop store booking", "site/laravel"}, {"smtp mx pop ftp sftp ns dns ssh", ""}, {"admin panel console dashboard dash manage portal intranet internal", "web/portal"},
	} {
		for w := range strings.FieldsSeq(l[0]) {
			out[w] = l[1]
		}
	}
	return out
}()

// parts of a name that contain one of these have that meaning: "oldwebmail", "mygrafana".
var within = strings.Fields("phpmyadmin grafana jenkins webmail cpanel gitlab confluence keycloak nextcloud owncloud portainer prometheus kibana zabbix openwebui jupyter wordpress autodiscover exchange fortigate elasticsearch")

// stages are what names have more of than the thing itself.
var stages = func() map[string]bool {
	out := map[string]bool{}
	for w := range strings.FieldsSeq("www update dev devel develop development test testing stage staging stg demo qa uat sandbox sbx beta alpha preview preprod pre prod production prd live int new old en de fr eu us uk au m mobile the my x y z a b c gpu host node server srv vps vm box cluster hpc site home") {
		out[w] = true
	}
	return out
}()

// rare is what a name that says nothing leads to, where it is not the site: how often out of a thousand, give or take
// some on each install. A wildcard is there for one site, and the rest is what somebody set up under a name of their own.
var rare = []struct {
	of    string
	often int
}{{"site/nextjs", 55}, {"site/laravel", 40}, {"site/spring", 30}, {"web/portal", 45}, {"grafana", 20}, {"n8n", 15}, {"openwebui", 15}, {"web/gitlab", 12}, {"web/roundcube", 12}, {"web/keycloak", 10}, {"web/nextcloud", 10}, {"web/cpanel", 8}, {"web/phpmyadmin", 8}, {"minio", 6}, {"jenkins", 5}, {"web/confluence", 5}, {"web/jira", 5}, {"web/zabbix", 4}, {"portainer", 4}, {"registry", 3}}

// label is the part of a name before the zone, or false if it is none of ours: an address, the zone itself, the machine,
// or a name in somebody else's zone. ours says that the zone is known to be this machine's.
func label(m *identity.Machine, zones []string, host string) (at string, ours, ok bool) {
	host = strings.TrimSuffix(host, ".")
	if len(host) > 253 || !strings.Contains(host, ".") || host == strings.ToLower(m.FQDN()) {
		return "", false, false
	}
	if _, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return "", false, false
	}
	best := ""
	for _, z := range append([]string{m.Domain}, zones...) {
		z = strings.ToLower(strings.Trim(z, "."))
		if host == z {
			return "", false, false
		}
		if strings.HasSuffix(host, "."+z) && len(z) > len(best) {
			best = z
		}
	}
	switch {
	case best != "":
		return strings.TrimSuffix(host, "."+best), true, true
	case len(zones) > 0:
		return "", false, false
	}
	l := strings.Split(host, ".") // nobody told us the zone: it is the last two parts, or three as in example.com.au
	n := 2
	if len(l) > 3 && len(l[len(l)-1]) == 2 && len(l[len(l)-2]) <= 3 {
		n = 3
	}
	if len(l) <= n {
		return "", false, false
	}
	return strings.Join(l[:len(l)-n], "."), false, true
}

// words are the parts of a label, each as it is and without its number: "jenkins-ci2" has jenkins, ci2 and ci. A number
// inside one parts nothing, or a scanner's "9f3cd71b" would be about cd, and one made-up name in ten about two letters.
func words(label string) (l []string) {
	for _, w := range strings.FieldsFunc(label, func(r rune) bool { return (r < 'a' || r > 'z') && (r < '0' || r > '9') }) {
		l = append(l, w)
		if bare := strings.TrimRight(w, "0123456789"); bare != w && bare != "" {
			l = append(l, bare)
		}
	}
	return l
}

// meant is what answers for a host: "" for the site itself. called is the word that decided it, if one did.
func (s *site) meant(host string) (of, called string) {
	at, ours, ok := label(s.m, s.d.Zones, host)
	if !ok {
		return "", ""
	}
	parts := strings.Split(at, ".")
	for _, p := range parts {
		for _, w := range words(p) {
			if of, ok := means[w]; ok {
				return s.oneOf(of), w
			}
		}
		for _, w := range within {
			if strings.Contains(p, w) {
				return s.oneOf(means[w]), w
			}
		}
		if strings.HasPrefix(p, "whm") || strings.HasSuffix(p, "whm") {
			return means["whm"], "whm"
		}
	}
	bare := parts[:0:0]
	for _, p := range parts {
		for _, w := range words(p) {
			if of, ok := maybe[w]; ok {
				return s.oneOf(of), w
			}
		}
		if !stages[strings.TrimRight(p, "0123456789")] {
			bare = append(bare, p)
		}
	}
	if len(bare) == 0 || !ours { // www, or test.dev; and in a zone that we only suppose, a name may be anything
		return "", ""
	}
	name := strings.Join(bare, ".") // www.name is the same thing as name
	n := s.m.Seed.Int("web/name/"+name, 1000)
	for _, r := range rare {
		often := r.often * (60 + s.m.Seed.Int("web/rare/"+r.of, 80)) / 100
		if n -= often; n < 0 {
			return r.of, ""
		}
	}
	return "", ""
}

func (s *site) oneOf(of string) string {
	return s.m.Seed.Pick("web/means/"+of, strings.Split(of, "|")...)
}

// variants are the sites of names that are this one with another product, made when somebody first asks. There are no
// more of them than words in the tables above.
type variants struct {
	mu sync.Mutex
	of map[string]*site
}

// titles of those that the organisation made itself, by the word in the name.
var titled = map[string]string{"crm": "CRM", "erp": "ERP", "hr": "HR", "hrm": "HR", "billing": "Billing", "invoice": "Invoices", "invoices": "Invoices", "pay": "Payments", "payments": "Payments", "shop": "Shop", "store": "Store", "booking": "Bookings",
	"admin": "Admin", "panel": "Admin", "console": "Console", "dashboard": "Dashboard", "dash": "Dashboard", "manage": "Admin", "intranet": "Intranet", "internal": "Intranet"}

// variant is the site with nothing but product, for a name with called in it.
func (s *site) variant(product, called string) *site {
	key := product + " " + titled[called]
	s.variants.mu.Lock()
	defer s.variants.mu.Unlock()
	if v := s.variants.of[key]; v != nil {
		return v
	}
	m := *s.m
	m.Story = m.Story.Only(product)
	d := s.d
	d.Machine = &m
	v := newSite(d, s.caddy)
	v.d, v.challenge, v.only = s.d, s.challenge, product
	if t := titled[called]; t != "" {
		v.own.Title = m.Story.Called(t)
	}
	if s.variants.of == nil {
		s.variants.of = map[string]*site{}
	}
	s.variants.of[key] = v
	return v
}

// begins is where the front page of a site of one product leads, for those that are in a directory of their own.
var begins = map[string]string{"owa": "/owa/", "fortigate": "/remote/login", "tomcat": "", "nacos": "/nacos/", "solr": "/solr/", "druid": "/druid/", "geoserver": "/geoserver/", "weblogic": "/console/login/LoginForm.jsp"}

// alone are the products whose site has none of its organisation's own pages.
func (s *site) alone() bool {
	return begins[s.only] != "" || s.only == "tomcat" || s.only == "skywalking"
}

// byName lets what the name promises answer, and reports whether it did. Otherwise it is the site, or the one that q is
// for from here on.
func (q *req) byName() bool {
	of, called := q.s.meant(hostOf(q.r))
	kind, name, ok := strings.Cut(of, "/")
	switch {
	case of == "":
		return false
	case !ok:
		if !q.through(of) {
			return false
		}
		q.w.As(of)
	case kind == "site":
		if name == "wordpress" && q.s.m.Story.HasOn(name, q.port) {
			return false
		}
		if q.s = q.s.variant(name, called); name == "owa" {
			q.head = []string{"Server", "Microsoft-IIS/10.0", "X-Powered-By", "ASP.NET"}
		}
		q.w.As(name)
		return false
	case name == "portal":
		q.s = q.s.variant("graphql", called)
		q.w.As(name)
		return false
	default:
		p := q.s.program(name)
		if p == nil {
			return false
		}
		q.w.As(name)
		p.answer(q)
	}
	return true
}

// passes reports whether a request is for another service, which may take more than the pages here do.
func (s *site) passes(r *http.Request) bool {
	of, _ := s.meant(hostOf(r))
	return of != "" && !strings.Contains(of, "/")
}
