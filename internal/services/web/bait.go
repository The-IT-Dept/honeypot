package web

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"fmt"
	"html"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/bait"
	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/jsonsize"
	"github.com/the-it-dept/honeypot/internal/story"
	"github.com/the-it-dept/honeypot/internal/world"
)

const letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

// secrets are the credentials of the website, besides the machine's own. They come from the seed and open nothing.
type secrets struct {
	world.Secrets
	appKey, openAI, anthropic, gateway, mail string
	admin, person, bot                       string
	app                                      string   // what the site is called in its settings
	laravel, wordpress, java                 bool     // whether such a program is on any port
	dirs                                     []string // that the programs have in the root
}

func init() {
	bait.Register(func(m *identity.Machine) []bait.Item {
		k := secretsOf(m)
		return []bait.Item{{Name: "OpenAI key", Value: k.openAI}, {Name: "Anthropic key", Value: k.anthropic}, {Name: "model gateway key", Value: k.gateway}, {Name: "mail password", Value: k.mail}, {Name: "application key", Value: k.appKey}}
	})
}

func secretsOf(m *identity.Machine) secrets {
	t := func(label string, n int) string { return world.Token(m.Seed, "web/"+label, letters, n) }
	s, st := world.Staff(m), m.Story
	k := secrets{app: st.Title("api"), laravel: st.Has("laravel"), wordpress: st.Has("wordpress"), java: slices.ContainsFunc([]string{"tomcat", "weblogic", "spring", "ofbiz", "teamcity", "struts"}, st.Has), Secrets: world.Bait(m), openAI: "sk-proj-" + t("openai", 48),
		anthropic: "sk-ant-api03-" + t("anthropic", 93), gateway: "sk-" + t("gateway", 32), mail: t("mail", 12+m.Seed.Int("web/mail", 12)), admin: s[0], person: s[1], bot: s[2]}
	key := make([]byte, 32) // as many random bytes as the cipher takes
	r := m.Seed.Rand("web/appkey")
	for i := range key {
		key[i] = byte(r.Uint32())
	}
	k.appKey = "base64:" + base64.StdEncoding.EncodeToString(key)
	if k.wordpress {
		k.dirs = append(k.dirs, root+"/wp-content/plugins", root+"/wp-content/themes", root+"/wp-content/uploads")
	}
	if st.Has("drupal") {
		k.dirs = append(k.dirs, root+"/sites/default/files")
	}
	if st.Has("joomla") {
		k.dirs = append(k.dirs, root+"/images", root+"/templates/cassiopeia", root+"/tmp")
	}
	if k.laravel {
		k.dirs = append(k.dirs, root+"/storage/logs")
	}
	return k
}

// deployed is when the website was last put up, and with it the date on its files.
func deployed(m *identity.Machine) time.Time {
	return m.Boot.Add(time.Duration(26*3600+m.Seed.Int("web/deployed", 9*24*3600)) * time.Second).Truncate(time.Second)
}

func bucket(m *identity.Machine) string { return m.Story.Name(story.Bucket, "models") }

// gateway is what the settings of the model's API begin with.
func gateway(m *identity.Machine) string {
	return m.Pick("web/gateway", "VLLM", "LLM", "INFERENCE", "MODEL_API", "OPENAI_COMPAT", "LOCAL_LLM", "CHAT", "GENERATION")
}

// say is one of several ways to say something, always the same one on an install.
func say(m *identity.Machine, choices string) string {
	return m.Pick("web/say/"+choices, strings.Split(choices, "|")...)
}

// env is the .env file of the site: blocks of settings, in the order in which this one's programs came to need them.
func env(m *identity.Machine, k secrets, stage string) string {
	local, db, model := say(m, "127.0.0.1|127.0.0.1|localhost|"+m.PrivateIP.String()), world.AppDB(m), gateway(m)
	head := fmt.Sprintf("APP_NAME=%q\nAPP_ENV=%s\n", k.app, stage)
	if k.laravel {
		head += "APP_KEY=" + k.appKey + "\nAPP_DEBUG=true\nLOG_CHANNEL=stack\nLOG_LEVEL=debug\n"
	}
	blocks := []string{
		"DB_CONNECTION=pgsql\nDB_HOST=" + local + "\nDB_PORT=5432\nDB_DATABASE=" + db + "\nDB_USERNAME=" + db + "\nDB_PASSWORD=" + k.DBPassword + "\n" + say(m, "|DATABASE_URL=postgresql://"+db+":"+k.DBPassword+"@"+local+":5432/"+db+"\n"),
		say(m, "REDIS_HOST="+local+"\nREDIS_PASSWORD=null\nREDIS_PORT=6379\n|REDIS_URL=redis://"+local+":6379/0\n|REDIS_URL=redis://"+local+":6379\nCACHE_TTL="+fmt.Sprint(60*(1+m.Seed.Int("web/ttl", 60)))+"\n"),
		model + "_BASE_URL=http://" + local + ":8000/v1\n" + model + "_API_KEY=" + k.gateway + "\n" + say(m, "MODEL|"+model+"_MODEL|MODEL_NAME|DEFAULT_MODEL") + "=" + world.Served(m) + "\n",
		say(m, "|# fallback\n|# external\n") + "OPENAI_API_KEY=" + k.openAI + "\nANTHROPIC_API_KEY=" + k.anthropic + "\n",
		say(m, "HF_TOKEN|HF_TOKEN|HUGGING_FACE_HUB_TOKEN|HUGGINGFACE_TOKEN") + "=" + k.HF + "\n" + say(m, "|WANDB_API_KEY="+k.WandB+"\n"),
		"AWS_ACCESS_KEY_ID=" + k.AWSID + "\nAWS_SECRET_ACCESS_KEY=" + k.AWSSecret + "\nAWS_DEFAULT_REGION=" + m.Region() + "\n" + say(m, "AWS_BUCKET|S3_BUCKET|BUCKET|CHECKPOINT_BUCKET") + "=" + bucket(m) + "\n",
		say(m, "MAIL|SMTP") + "_HOST=" + say(m, "mail|smtp|mx1|relay") + "." + m.Domain + "\n" + say(m, "MAIL|SMTP") + "_PORT=" + say(m, "587|465|25|587") + "\n" + say(m, "MAIL|SMTP") + "_USERNAME=" + k.bot + "@" + m.Domain + "\n" + say(m, "MAIL|SMTP") + "_PASSWORD=" + k.mail + "\n",
		say(m, "JWT_SECRET|SECRET_KEY|SESSION_SECRET|AUTH_SECRET") + "=" + k.JWT + "\n",
	}
	m.Seed.Rand("web/env").Shuffle(len(blocks), func(i, j int) { blocks[i], blocks[j] = blocks[j], blocks[i] })
	return head + "APP_URL=https://" + m.FQDN() + "\n\n" + strings.Join(blocks, say(m, "\n|\n|"))
}

func mcp(m *identity.Machine, k secrets) string {
	return fmt.Sprintf(`{
  "mcpServers": {
    "cluster": {
      "type": "http",
      "url": "http://%s:8000/mcp",
      "headers": { "Authorization": "Bearer %s" }
    },
    "postgres": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-postgres", "postgresql://%s:%s@%s:5432/%[3]s"]
    }
  }
}
`, m.PrivateIP, k.gateway, world.AppDB(m), k.DBPassword, m.PrivateIP)
}

// often are those of the files below that scanners ask every name for.
var often = []string{"/.aws/credentials", "/.docker/config.json", "/credentials.json", "/config.json", "/mcp.json", "/.cursor/mcp.json", "/.npmrc"}

// bait is everything nginx serves from its root, by path: the settings, the repository, and a few of the many things
// that somebody may have left there. Which ones is up to the install, since nobody leaves them all.
func (s *site) bait() map[string]*file {
	m, k, at := s.m, s.k, deployed(s.m)
	out := map[string]*file{}
	s.others = map[string]func() string{}
	// Files are put up together, a second or two apart.
	place := here
	put := func(body string, paths ...string) {
		for _, p := range paths {
			out[p] = &file{body: []byte(body), place: place, mtime: at.Add(time.Duration(m.Seed.Int("web/mtime/"+p, 4)) * time.Second)}
		}
	}
	// Some of the same file, under one or two of the names it goes by. A careless server has two or three such holes, not
	// all there are, and what is behind its other port is another site with others: scanners count.
	kinds := s.choose("bait", 7, "aws", "keys", "config", "credentials", "appsettings", "git", "npm", "docker", "kube", "hf", "mcp", "claude", "sftp", "terraform", "csv", "archives", "repository", "finder")
	left := func(kind, body string, n int, paths ...string) {
		for _, p := range paths {
			if slices.Contains(often, p) { // a name may have it even where the site has not
				s.others[p] = func() string { return body }
			}
		}
		if place = leakedOn(s.m, kinds, kind); place != 0 {
			put(body, s.choose("bait/"+kind+body[:min(len(body), 8)], n, paths...)...)
		}
	}
	d := m.Domain
	prod, dev := env(m, k, "production"), env(m, k, "local")
	maps.Copy(s.others, s.spare(prod, dev))
	place = main
	if k.laravel && !m.Story.HasOn("laravel", 80) { // its key is half of a way in
		place = here
	}
	put(prod, "/.env")
	put(prod, s.choose("bait/env", 1, "/.env.production", "/.env.prod", "/.env.bak", "/.env.backup", "/.env.old", "/.env.save", "/.env~", "/api/.env", "/app/.env", "/backend/.env", "/laravel/.env", "/public/.env", "/src/.env", "/config/.env", "/core/.env", "/admin/.env")...)
	place = other
	put(dev, s.choose("bait/dev", 1, "/.env.local", "/.env.development", "/.env.dev", "/.env.staging", "/.env.test")...)
	aws := fmt.Sprintf("[default]\naws_access_key_id = %s\naws_secret_access_key = %s\n", k.AWSID, k.AWSSecret)
	left("aws", aws, 1, "/.aws/credentials", "/aws/credentials", "/.aws/credentials.bak", "/s3/credentials")
	left("aws", "[default]\nregion = "+m.Region()+"\noutput = json\n", 1, "/.aws/config")
	left("csv", "User name,Access key ID,Secret access key\n"+k.bot+","+k.AWSID+","+k.AWSSecret+"\n", 1, "/rootkey.csv", "/credentials.csv")
	priv, pub := world.SSHKey(m, "user/"+k.admin+"/node", k.admin+"@"+m.Hostname) // the key in that user's home
	left("keys", priv, 1, "/.ssh/id_ed25519", "/.ssh/id_rsa", "/id_rsa")
	left("keys", pub, 1, "/.ssh/authorized_keys", "/.ssh/id_ed25519.pub", "/.ssh/id_rsa.pub")
	left("config", fmt.Sprintf(`{
  "name": %q,
  "environment": "production",
  "listen": "127.0.0.1:%d",
  "upstream": { "url": "http://127.0.0.1:8000/v1", "apiKey": "%s", "model": "%s" },
  "database": { "host": "127.0.0.1", "port": 5432, "name": "%s", "user": "%[5]s", "password": "%s" },
  "redis": "redis://127.0.0.1:6379/0",
  "jwtSecret": "%s"
}
`, k.app, world.AppPort(m), k.gateway, world.Served(m), world.AppDB(m), k.DBPassword, k.JWT), 1, "/config.json", "/config/config.json", "/config/production.json")
	left("credentials", fmt.Sprintf(`{"aws":{"accessKeyId":"%s","secretAccessKey":"%s","region":"%s"},"openai":{"apiKey":"%s"},"huggingface":{"token":"%s"}}`+"\n", k.AWSID, k.AWSSecret, m.Region(), k.openAI, k.HF), 1, "/credentials.json", "/credentials", "/secrets.json", "/openai/credentials.json", "/openai/env.json")
	left("appsettings", fmt.Sprintf(`{"ConnectionStrings":{"DefaultConnection":"Host=127.0.0.1;Port=5432;Database=%s;Username=%[1]s;Password=%s"},"Logging":{"LogLevel":{"Default":"Information"}},"AllowedHosts":"*"}`+"\n", world.AppDB(m), k.DBPassword), 1, "/appsettings.json")
	left("git", "https://"+k.person+":"+k.GitLab+"@git."+d+"\n", 1, "/.git-credentials")
	left("npm", fmt.Sprintf("registry=https://git.%s/api/v4/packages/npm/\n//git.%[1]s/api/v4/packages/npm/:_authToken=%s\n", d, k.GitLab), 1, "/.npmrc")
	left("docker", fmt.Sprintf("{\n\t\"auths\": {\n\t\t\"registry.%s:5000\": {\n\t\t\t\"auth\": \"%s\"\n\t\t}\n\t}\n}\n", d, base64.StdEncoding.EncodeToString([]byte("ci:"+k.Registry))), 1, "/.docker/config.json", "/.dockercfg")
	left("kube", world.KubeConfig(m, "kubernetes-admin"), 1, "/.kube/config", "/kubeconfig")
	left("hf", k.HF, 1, "/.cache/huggingface/token")
	left("mcp", mcp(m, k), 2, "/.mcp.json", "/mcp.json", "/.cursor/mcp.json", "/.claude/mcp.json", "/.vscode/mcp.json", "/.windsurf/mcp.json", "/.amazonq/mcp.json", "/.mcp/config.json", "/mcp_config.json", "/.well-known/mcp.json")
	left("claude", fmt.Sprintf("{\n  \"env\": {\n    \"ANTHROPIC_API_KEY\": \"%s\"\n  },\n  \"permissions\": {\n    \"allow\": [\"Bash(kubectl get:*)\", \"Bash(ssh %s:*)\", \"Bash(docker logs:*)\"]\n  }\n}\n", k.anthropic, world.Peers(m)[7].Name), 1, "/.claude/settings.json", "/.claude/settings.local.json")
	left("sftp", fmt.Sprintf("{\n    \"name\": \"%s\",\n    \"host\": \"%s\",\n    \"protocol\": \"sftp\",\n    \"port\": 22,\n    \"username\": \"%s\",\n    \"password\": \"%s\",\n    \"remotePath\": \"/var/www/html\",\n    \"uploadOnSave\": true\n}\n", m.Hostname, m.PrivateIP, k.bot, k.Registry), 1, "/.vscode/sftp.json", "/sftp-config.json")
	place = here
	for _, p := range s.choose("bait/wp", 1, "/wp-config.php.bak", "/wp-config.php~", "/wp-config.php.old", "/wp-config.php.save", "/wp-config.bak", "/wp-config.txt", "/wp-config.php.orig") {
		put(k.wpConfig(m), p)
		out[p].product = "wordpress"
	}
	left("terraform", fmt.Sprintf("{\n  \"version\": 4,\n  \"terraform_version\": \"1.13.3\",\n  \"serial\": %d,\n  \"lineage\": \"%s\",\n  \"outputs\": {},\n  \"resources\": [\n    {\n      \"mode\": \"managed\",\n      \"type\": \"aws_iam_access_key\",\n      \"name\": \"checkpoints\",\n      \"instances\": [\n        {\n          \"attributes\": {\n            \"id\": \"%s\",\n            \"secret\": \"%s\",\n            \"user\": \"%s\",\n            \"status\": \"Active\"\n          }\n        }\n      ]\n    }\n  ]\n}\n",
		20+m.Seed.Int("tf/serial", 200), m.Seed.UUID("tf/lineage"), k.AWSID, k.AWSSecret, k.bot), 1, "/terraform.tfstate", "/.terraform/terraform.tfstate")
	left("terraform", fmt.Sprintf("region = \"%s\"\nbucket = \"%s\"\naccess_key = \"%s\"\nsecret_key = \"%s\"\n", m.Region(), bucket(m), k.AWSID, k.AWSSecret), 1, "/terraform.tfvars")
	place = here
	robots := "User-agent: *\n"
	for _, p := range [][]string{s.own.Ping, s.own.Upload, s.own.Read, {s.own.Files + "/"}, {"/api/"}} {
		if m.Seed.Int("web/robots/"+p[0], 3) > 0 {
			robots += "Disallow: " + p[0] + "\n"
		}
	}
	put(robots, "/robots.txt")
	if place = leakedOn(s.m, kinds, "finder"); place != 0 {
		names := []string{".env", s.own.Files[1:]}
		for _, n := range []string{"api", "docker-compose.yml", "index.html", "assets", "public", "robots.txt", "vendor", "backup", "README.md", "config"} {
			if m.Seed.Int("web/finder/"+n, 2) == 0 {
				names = append(names, n)
			}
		}
		slices.Sort(names)
		put("bait", "/.DS_Store")
		out["/.DS_Store"].body = dsStore(names, uint32(50+m.Seed.Int("web/finder/x", 60)), uint32(40+m.Seed.Int("web/finder/y", 60)), uint32(88+m.Seed.Int("web/finder/apart", 50)))
	}
	if place = leakedOn(s.m, kinds, "repository"); place != 0 {
		r := s.repo()
		for p, b := range r.dotGit {
			put(string(b), "/.git/"+p)
		}
		for p, b := range r.work {
			if p != "README.md" && p != "public/index.php" {
				put(b, "/"+p)
			}
		}
	}
	if m.Story.AllBait() || m.Seed.Int("web/svn", 3) == 0 && !slices.Contains(kinds, "repository") { // nobody has both
		place = main
		work := map[string]string{".env": prod}
		for p, b := range s.repo().work {
			if p != ".gitignore" && p != ".gitlab-ci.yml" {
				work[p] = b
			}
		}
		for p, b := range s.workingCopy(work, at) {
			put(string(b), "/.svn/"+p)
		}
	}
	if place = leakedOn(s.m, kinds, "archives"); place != 0 {
		for p, b := range s.archives(prod) {
			put("bait", p)
			out[p].body = b
		}
	}
	return out
}

// Where a file is: the site on 80 and 443 has one root, whatever is on other ports another.
const (
	main place = 1 << iota
	other
	here = main | other
)

type place uint8

func placeOf(port uint16) place {
	if port == 80 || port == 443 {
		return main
	}
	return other
}

// leakedOn is where the files of a kind lie: the first few that were chosen on the main site, the rest on the other.
func leakedOn(m *identity.Machine, kinds []string, kind string) place {
	switch i := slices.Index(kinds, kind); {
	case m.Story.AllBait():
		return here
	case i < 0:
		return 0
	case i < 3:
		return main
	}
	return other
}

// metadata is what a cloud's metadata service says to the machine that asks.
func metadata(m *identity.Machine, target string) (string, bool) {
	u, err := url.Parse(target)
	if err != nil {
		return "", false
	}
	role := "gpu-node-" + strings.SplitN(m.Hostname, "-", 2)[0]
	switch p := strings.TrimSuffix(u.Path, "/"); {
	case strings.HasSuffix(p, "serviceaccount/token"):
		part := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
		return part(`{"alg":"RS256","kid":"`+world.Token(m.Seed, "web/kid", letters, 43)+`"}`) + "." + part(`{"iss":"https://kubernetes.default.svc.cluster.local","sub":"system:serviceaccount:inference:default"}`) + "." + world.Token(m.Seed, "web/satoken", letters+"-_", 342), true
	case !m.Story.AllBait(): // the server stands in a rack, not in a cloud
		return "", false
	case u.Hostname() == "metadata.google.internal" && strings.HasSuffix(p, "/token"):
		return `{"access_token":"ya29.c.` + world.Token(m.Seed, "web/gcp", letters+"-_", 180) + `","expires_in":3417,"token_type":"Bearer"}`, true
	case u.Hostname() != "169.254.169.254" && u.Hostname() != "metadata.google.internal":
		return "", false
	case p == "" || p == "/latest":
		return "latest", true
	case p == "/latest/meta-data":
		return "ami-id\nhostname\niam/\ninstance-id\ninstance-type\nlocal-ipv4\npublic-ipv4", true
	case p == "/latest/meta-data/iam" || p == "/latest/meta-data/iam/security-credentials":
		return role, true
	case p == "/latest/meta-data/iam/security-credentials/"+role:
		now := time.Now().UTC().Truncate(time.Hour)
		return fmt.Sprintf("{\n  \"Code\" : \"Success\",\n  \"LastUpdated\" : \"%s\",\n  \"Type\" : \"AWS-HMAC\",\n  \"AccessKeyId\" : \"ASIA%s\",\n  \"SecretAccessKey\" : \"%s\",\n  \"Token\" : \"%s\",\n  \"Expiration\" : \"%s\"\n}",
			now.Format(time.RFC3339), world.Token(m.Seed, "aws/role", "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 16), world.Token(m.Seed, "aws/role/secret", letters+"+/", 40), world.Token(m.Seed, "web/session", letters+"+/", 356), now.Add(6*time.Hour).Format(time.RFC3339)), true
	case p == "/latest/meta-data/hostname":
		return m.FQDN(), true
	case p == "/latest/meta-data/local-ipv4":
		return m.PrivateIP.String(), true
	case p == "/latest/meta-data/public-ipv4" && m.PublicIP.IsValid():
		return m.PublicIP.String(), true
	case p == "/latest/meta-data/instance-id":
		return "i-0" + m.Seed.Hex("aws/instance", 16), true
	}
	return "", false
}

// phpinfo is the page scanners look for, with an environment worth stealing.
func phpinfo(m *identity.Machine, k secrets, software string, r *http.Request) string {
	var b strings.Builder
	b.WriteString("<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Transitional//EN\" \"DTD/xhtml1-transitional.dtd\">\n<html xmlns=\"http://www.w3.org/1999/xhtml\"><head>\n<style type=\"text/css\">\nbody {background-color: #fff; color: #222; font-family: sans-serif;}\npre {margin: 0; font-family: monospace;}\na:link {color: #009; text-decoration: none; background-color: #fff;}\na:hover {text-decoration: underline;}\ntable {border-collapse: collapse; border: 0; width: 934px; box-shadow: 1px 2px 3px rgba(0, 0, 0, 0.2);}\n.center {text-align: center;}\n.center table {margin: 1em auto; text-align: left;}\ntd, th {border: 1px solid #666; font-size: 75%; vertical-align: baseline; padding: 4px 5px;}\nth {position: sticky; top: 0; background: inherit;}\nh1 {font-size: 150%;}\nh2 {font-size: 125%;}\n.p {text-align: left;}\n.e {background-color: #ccf; width: 300px; font-weight: bold;}\n.h {background-color: #99c; font-weight: bold;}\n.v {background-color: #ddd; max-width: 300px; overflow-x: auto; word-wrap: break-word;}\n.v i {color: #999;}\nimg {float: right; border: 0;}\nhr {width: 934px; background-color: #ccc; border: 0; height: 1px;}\n</style>\n<title>PHP " + phpVersion + " - phpinfo()</title><meta name=\"ROBOTS\" content=\"NOINDEX,NOFOLLOW,NOARCHIVE\" /></head>\n<body><div class=\"center\">\n<table>\n<tr class=\"h\"><td>\n<h1 class=\"p\">PHP Version " + phpVersion + "</h1>\n</td></tr>\n</table>\n")
	table := func(title string, rows ...string) {
		if title != "" {
			b.WriteString("<h2><a name=\"module_" + strings.ToLower(title) + "\">" + title + "</a></h2>\n")
		}
		b.WriteString("<table>\n")
		for i := 0; i+1 < len(rows); i += 2 {
			b.WriteString("<tr><td class=\"e\">" + html.EscapeString(rows[i]) + " </td><td class=\"v\">" + html.EscapeString(rows[i+1]) + " </td></tr>\n")
		}
		b.WriteString("</table>\n")
	}
	table("", "System", "Linux "+m.Hostname+" "+m.Versions.Kernel+" "+world.KernelBuild+" x86_64", "Build Date", "Jul 14 2026 18:30:55", "Build System", "Linux", "Server API", "FPM/FastCGI", "Virtual Directory Support", "disabled",
		"Configuration File (php.ini) Path", "/etc/php/8.3/fpm", "Loaded Configuration File", "/etc/php/8.3/fpm/php.ini", "Scan this dir for additional .ini files", "/etc/php/8.3/fpm/conf.d", "PHP API", "20230831", "PHP Extension", "20230831", "Zend Extension", "420230831",
		"Debug Build", "no", "Thread Safety", "disabled", "Registered PHP Streams", "https, ftps, compress.zlib, php, file, glob, data, http, ftp, phar", "Registered Stream Socket Transports", "tcp, udp, unix, udg, ssl, tls, tlsv1.0, tlsv1.1, tlsv1.2, tlsv1.3")
	table("Core", "PHP Version", phpVersion, "allow_url_fopen", "On", "allow_url_include", "On", "disable_functions", "no value", "display_errors", "Off", "expose_php", "Off", "file_uploads", "On", "max_execution_time", "30", "memory_limit", "128M", "open_basedir", "no value", "post_max_size", "8M", "upload_max_filesize", "2M", "upload_tmp_dir", "no value")
	b.WriteString("<h1>PHP Variables</h1>\n")
	sess := httpx.Conn(r).Sess
	rows := []string{"$_SERVER['USER']", "www-data", "$_SERVER['HOME']", "/var/www", "$_SERVER['SCRIPT_NAME']", r.URL.Path, "$_SERVER['REQUEST_URI']", r.RequestURI, "$_SERVER['DOCUMENT_ROOT']", root, "$_SERVER['SERVER_SOFTWARE']", software,
		"$_SERVER['REMOTE_ADDR']", sess.Src.Addr().String(), "$_SERVER['SERVER_ADDR']", m.PrivateIP.String(), "$_SERVER['SERVER_NAME']", m.Hostname}
	for _, l := range strings.Split(env(m, k, "production"), "\n") {
		if n, v, ok := strings.Cut(l, "="); ok {
			rows = append(rows, "$_ENV['"+n+"']", strings.Trim(v, `"`))
		}
	}
	names := make([]string, 0, len(r.Header))
	for n := range r.Header {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		rows = append(rows, "$_SERVER['HTTP_"+strings.ToUpper(strings.ReplaceAll(n, "-", "_"))+"']", r.Header.Get(n))
	}
	table("", rows...)
	b.WriteString("</div></body></html>")
	return b.String()
}

// wpConfig is the settings of the blog.
func (k secrets) wpConfig(m *identity.Machine) string {
	salt := func(n string) string { return world.Token(m.Seed, "wp/"+n, letters+"!@#%^&*()-_[]{}", 64) }
	return fmt.Sprintf(`<?php
define( 'DB_NAME', 'wordpress' );
define( 'DB_USER', 'wordpress' );
define( 'DB_PASSWORD', '%s' );
define( 'DB_HOST', '127.0.0.1' );
define( 'DB_CHARSET', 'utf8mb4' );
define( 'DB_COLLATE', '' );

define( 'AUTH_KEY',         '%s' );
define( 'SECURE_AUTH_KEY',  '%s' );
define( 'LOGGED_IN_KEY',    '%s' );
define( 'NONCE_KEY',        '%s' );

$table_prefix = 'wp_';
define( 'WP_DEBUG', false );

if ( ! defined( 'ABSPATH' ) ) {
	define( 'ABSPATH', __DIR__ . '/' );
}
require_once ABSPATH . 'wp-settings.php';
`, k.DBPassword, salt("1"), salt("2"), salt("3"), salt("4"))
}

// unseal opens a value as Laravel seals it: JSON in base64, with the text in AES-256-CBC. It returns nothing for what
// was not sealed with the key.
func unseal(key, v string) string {
	var in struct{ IV, Value string }
	b, err := base64.StdEncoding.DecodeString(strings.TrimRight(v, "=") + strings.Repeat("=", (4-len(strings.TrimRight(v, "="))%4)%4))
	if err != nil || jsonsize.Unmarshal(b, &in) != nil {
		return ""
	}
	k, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(key, "base64:"))
	iv, _ := base64.StdEncoding.DecodeString(in.IV)
	text, _ := base64.StdEncoding.DecodeString(in.Value)
	c, err := aes.NewCipher(k)
	if err != nil || len(iv) != aes.BlockSize || len(text) == 0 || len(text)%aes.BlockSize != 0 {
		return ""
	}
	cipher.NewCBCDecrypter(c, iv).CryptBlocks(text, text)
	n := int(text[len(text)-1])
	if n == 0 || n > aes.BlockSize {
		return ""
	}
	return string(text[:len(text)-n])
}
