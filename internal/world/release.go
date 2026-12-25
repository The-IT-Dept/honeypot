package world

import (
	"fmt"
	"strings"

	"github.com/the-it-dept/honeypot/internal/identity"
)

// Program is a release of a program as the distribution ships it. What the service says of itself, what the shell's own
// commands print and what dpkg lists come from here, so that they cannot differ.
type Program struct {
	Version string
	Package string // the version of the package
	Build   string // what it says of its build
}

// Those with a Package are of Ubuntu 24.04, or of the project's own repository for it; ZooKeeper was unpacked into /opt.
var (
	Redis     = Program{"7.0.15", "5:7.0.15-1ubuntu0.24.04.6", "9d5b9ad0902a17d6"}
	Squid     = Program{"6.14", "6.14-0ubuntu0.24.04.5", ""}
	BIND      = Program{"9.18.39-0ubuntu0.24.04.9-Ubuntu", "1:9.18.39-0ubuntu0.24.04.9", ""}
	NgIRCd    = Program{"26.1", "26.1-2build1", ""}
	CouchDB   = Program{"3.5.1", "3.5.1~noble", "44f6a43d8"}
	ZooKeeper = Program{"3.8.4", "", "9316c2a7a97e1666d8f4593f34dd6fc36ecc436c, built on 2024-02-12 22:16 UTC"}
	Java      = Program{"21.0.13.1", "21.0.13.1+2-1~24.04.1", ""}
	MySQL     = Program{"8.0.46-0ubuntu0.24.04.6", "8.0.46-0ubuntu0.24.04.6", ""}
)

// CouchUUID is what the database server calls itself, on the wire and in its configuration.
func CouchUUID(m *identity.Machine) string { return m.Seed.Hex("couch/uuid", 32) }

// Contact is whom the machine's SNMP agent names.
func Contact(m *identity.Machine) string { return Staff(m)[0] + "@" + m.Domain }

// Proxied is a model that the LLM proxy offers, and where it sends requests for it.
type Proxied struct{ Name, Target, Base, Provider string }

// ProxiedModels are what the proxy's configuration lists: the one served here, and those of the providers that this
// install has an account with.
func ProxiedModels(m *identity.Machine) []Proxied {
	served := Served(m)
	l := []Proxied{{served, "hosted_vllm/" + served, "http://" + m.PrivateIP.String() + ":8000/v1", "hosted_vllm"}}
	r := m.Seed.Rand("litellm/models")
	providers := []struct{ name, models string }{
		{"openai", "gpt-5.1 gpt-5-mini gpt-5-nano gpt-4.1 gpt-4.1-mini gpt-4o gpt-4o-mini o3 o4-mini text-embedding-3-large text-embedding-3-small"},
		{"anthropic", "claude-opus-4-5-20251101 claude-sonnet-4-5-20250929 claude-haiku-4-5-20251001"},
		{"gemini", "gemini-2.5-pro gemini-2.5-flash gemini-2.5-flash-lite"}, {"xai", "grok-4"}, {"deepseek", "deepseek-chat deepseek-reasoner"}, {"mistral", "mistral-large-latest mistral-small-latest"}, {"groq", "llama-3.3-70b-versatile"},
	}
	rest := providers[1:]
	r.Shuffle(len(rest), func(i, j int) { rest[i], rest[j] = rest[j], rest[i] })
	for _, p := range providers[:2+r.IntN(4)] {
		names := strings.Fields(p.models)
		r.Shuffle(len(names), func(i, j int) { names[i], names[j] = names[j], names[i] })
		for _, n := range names[:1+r.IntN(len(names))] {
			name, date, _ := strings.Cut(n, "-20")
			if date == "" || r.IntN(4) == 0 {
				name = n
			}
			l = append(l, Proxied{name, p.name + "/" + n, "", p.name})
		}
	}
	return l
}

// proxyConfig is the file those models are listed in.
func proxyConfig(m *identity.Machine) string {
	var b strings.Builder
	b.WriteString("model_list:\n")
	for _, x := range ProxiedModels(m) {
		fmt.Fprintf(&b, "- model_name: %s\n  litellm_params:\n    model: %s\n", x.Name, x.Target)
		if x.Base != "" {
			fmt.Fprintf(&b, "    api_base: %s\n", x.Base)
		} else {
			fmt.Fprintf(&b, "    api_key: os.environ/%s_API_KEY\n", strings.ToUpper(x.Provider))
		}
	}
	return b.String()
}

// ProxySpent is what the proxy says was spent through it, in dollars.
func ProxySpent(m *identity.Machine) float64 {
	return float64(9000+m.Seed.Int("litellm/spent", 90000)) / 100
}

// ProxyKey is the hash of one of the keys it has given out.
func ProxyKey(m *identity.Machine, n int) string {
	return m.Seed.Hex(fmt.Sprint("litellm/key/", n), 64)
}

// ProxyDB is the password of the proxy's database, which is on the head node.
func ProxyDB(m *identity.Machine) string { return Token(m.Seed, "litellm/db", alnum, 20) }

// ProxyKeys are the secrets that file refers to, by the names of their variables: the key of the proxy and those of the
// providers. Where the organisation has one account with a provider, it is that account's.
func ProxyKeys(m *identity.Machine) [][2]string {
	key := func(name string, n int) string { return Token(m.Seed, "litellm/"+name, alnum, n) }
	l := [][2]string{{"LITELLM_MASTER_KEY", "sk-" + key("master", 32)}, {"LITELLM_SALT_KEY", "sk-" + key("salt", 32)},
		{"DATABASE_URL", "postgresql://litellm:" + ProxyDB(m) + "@" + m.Story.Host("head") + ":5432/litellm"}}
	seen := map[string]bool{"hosted_vllm": true}
	for _, x := range ProxiedModels(m) {
		if seen[x.Provider] {
			continue
		}
		seen[x.Provider] = true
		k := ""
		switch x.Provider { // each has a form of its own, which scanners know
		case "openai":
			k = OpenAIKey(m)
		case "anthropic":
			k = AnthropicKey(m)
		case "gemini":
			k = geminiKey(m)
		case "xai":
			k = "xai-" + key("xai", 80)
		case "deepseek":
			k = "sk-" + m.Seed.Hex("litellm/deepseek", 32)
		case "groq":
			k = "gsk_" + key("groq", 52)
		default:
			k = key(x.Provider, 32)
		}
		l = append(l, [2]string{strings.ToUpper(x.Provider) + "_API_KEY", k})
	}
	return l
}

func proxyEnv(m *identity.Machine) string {
	var b strings.Builder
	for _, e := range ProxyKeys(m) {
		b.WriteString(e[0] + "=" + e[1] + "\n")
	}
	return b.String()
}

// SideModel and VisionModel are the small ones that people here serve beside the machine's own to try another server.
func SideModel(m *identity.Machine) string {
	return m.Pick("model/side", "Qwen/Qwen2.5-7B-Instruct", "Qwen/Qwen2.5-14B-Instruct", "Qwen/Qwen2.5-Coder-7B-Instruct", "Qwen/Qwen2.5-32B-Instruct", "Qwen/Qwen2.5-Coder-14B-Instruct")
}

func VisionModel(m *identity.Machine) string {
	return m.Pick("model/vision", "OpenGVLab/InternVL3-8B", "OpenGVLab/InternVL2_5-8B", "OpenGVLab/InternVL3-14B", "Qwen/Qwen2.5-VL-7B-Instruct", "Qwen/Qwen2.5-VL-3B-Instruct")
}
