package world

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/the-it-dept/honeypot/internal/bait"
	"github.com/the-it-dept/honeypot/internal/identity"
)

// This file is the accounts that the organisation has with companies that sell the use of models. internal/accounts
// answers for them, and the keys lie in the files of the machine.

// Provider is one of them.
type Provider struct{ Name, Env, Title, Key string }

// paid are those there may be an account with besides OpenAI and Anthropic, which every install has.
var paid = []Provider{
	{Name: "gemini", Env: "GEMINI_API_KEY", Title: "Gemini"}, {Name: "xai", Env: "XAI_API_KEY", Title: "xAI"}, {Name: "deepseek", Env: "DEEPSEEK_API_KEY", Title: "DeepSeek"}, {Name: "mistral", Env: "MISTRAL_API_KEY", Title: "Mistral"}, {Name: "groq", Env: "GROQ_API_KEY", Title: "Groq"},
	{Name: "openrouter", Env: "OPENROUTER_API_KEY", Title: "OpenRouter"}, {Name: "perplexity", Env: "PERPLEXITY_API_KEY", Title: "Perplexity"}, {Name: "together", Env: "TOGETHER_API_KEY", Title: "Together"}, {Name: "fireworks", Env: "FIREWORKS_API_KEY", Title: "Fireworks"}, {Name: "cohere", Env: "COHERE_API_KEY", Title: "Cohere"},
	{Name: "cerebras", Env: "CEREBRAS_API_KEY", Title: "Cerebras"}, {Name: "elevenlabs", Env: "ELEVENLABS_API_KEY", Title: "ElevenLabs"}, {Name: "replicate", Env: "REPLICATE_API_TOKEN", Title: "Replicate"}, {Name: "moonshot", Env: "MOONSHOT_API_KEY", Title: "Moonshot"}, {Name: "dashscope", Env: "DASHSCOPE_API_KEY", Title: "DashScope"},
	{Name: "azure", Env: "AZURE_OPENAI_API_KEY", Title: "Azure OpenAI"},
}

// ProviderKey is the key of an account with a provider, in the form that its keys have, which scanners know them by.
func ProviderKey(m *identity.Machine, name string) string {
	key := func(chars string, n int) string { return Token(m.Seed, "litellm/"+name, chars, n) }
	digits := func(n int) string { return m.Seed.Hex("litellm/"+name, n) }
	switch name {
	case "openai":
		return OpenAIKey(m)
	case "anthropic":
		return AnthropicKey(m)
	case "gemini":
		return geminiKey(m)
	case "xai":
		return "xai-" + key(alnum, 80)
	case "deepseek", "dashscope":
		return "sk-" + digits(32)
	case "groq":
		return "gsk_" + key(alnum, 52)
	case "openrouter":
		return "sk-or-v1-" + digits(64)
	case "perplexity":
		return "pplx-" + key(alnum, 48)
	case "together":
		return "tgp_v1_" + key(alnum+"_-", 43)
	case "fireworks":
		return "fw_" + key(alnum, 22)
	case "cohere":
		return key(alnum, 40)
	case "cerebras":
		return "csk-" + key("abcdefghjkmnprtvwxy2345689", 48)
	case "elevenlabs":
		return "sk_" + digits(48)
	case "replicate":
		return "r8_" + key(alnum, 37)
	case "moonshot":
		return "sk-" + key(alnum, 48)
	case "azure":
		return key(alnum, 52) + "JQQJ99BLACYeBjFXJ3w3AAABACOG" + Token(m.Seed, "azure/tail", alnum, 4)
	}
	return key(alnum, 32) // Mistral's
}

// AzureHost is where the organisation's own deployments of OpenAI's models are.
func AzureHost(m *identity.Machine) string {
	return strings.ToLower(m.Story.Slug) + m.Pick("azure/openai", "-openai", "-aoai", "-llm", "-ai") + ".openai.azure.com"
}

// Providers are the accounts of this install: the two that all have, those that its LLM proxy uses, and some that people
// have tried.
func Providers(m *identity.Machine) []Provider {
	l := []Provider{{"openai", "OPENAI_API_KEY", "OpenAI", OpenAIKey(m)}, {"anthropic", "ANTHROPIC_API_KEY", "Anthropic", AnthropicKey(m)}}
	proxied := ProxiedModels(m)
	r := m.Seed.Rand("providers")
	rest := slices.Clone(paid)
	r.Shuffle(len(rest), func(i, j int) { rest[i], rest[j] = rest[j], rest[i] })
	more, helpers := 2+r.IntN(3), assistants(m)
	for _, p := range rest {
		used := p.Name == "gemini" && slices.ContainsFunc(helpers[:], func(l []string) bool { return slices.Contains(l, "gemini") })
		if !used && !slices.ContainsFunc(proxied, func(x Proxied) bool { return x.Provider == p.Name }) {
			if more == 0 {
				continue
			}
			more--
		}
		p.Key = ProviderKey(m, p.Name)
		l = append(l, p)
	}
	return l
}

// ProviderEnv is the lines of a file of settings with the keys in it.
func ProviderEnv(m *identity.Machine) string {
	var b strings.Builder
	for _, p := range Providers(m) {
		if p.Name == "azure" {
			b.WriteString("AZURE_OPENAI_ENDPOINT=https://" + AzureHost(m) + "\n")
		}
		b.WriteString(p.Env + "=" + p.Key + "\n")
	}
	return b.String()
}

// llmKeys is the file in which the command llm keeps keys.
func llmKeys(m *identity.Machine) string {
	var b strings.Builder
	b.WriteString("{\n  \"// Note\": \"This file stores secret API credentials. Do not share!\"")
	for _, p := range Providers(m) {
		if p.Name != "azure" {
			k, _ := json.Marshal(p.Key)
			b.WriteString(",\n  \"" + p.Name + "\": " + string(k))
		}
	}
	return b.String() + "\n}\n"
}

// providerLures are the keys that no other file has.
func providerLures(m *identity.Machine) (l []bait.Item) {
	for _, p := range Providers(m)[2:] {
		l = append(l, bait.Item{Name: p.Title + " key", Value: p.Key})
	}
	return l
}
