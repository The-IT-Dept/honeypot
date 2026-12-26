package ai

import (
	"crypto/hmac"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"net/http"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/ai/mind"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
)

func init() { web.Register("anythingllm", anythingllm) } // 3001

// AnythingLLM tells anybody how it is set up, the key of its vector database with it (CVE-2026-24477, before 1.10), and
// most of its owners keep the secret for its tokens that the example of its settings has, so that everybody can write
// himself one.

//go:embed pages/anythingllm.html
var anythingPage string

const anythingMost = 32 // workspaces, accounts, keys and chats that are kept for a source

// anythingRoom is what a source made in it.
type anythingRoom struct {
	mu     sync.Mutex
	spaces []web.O
	users  []web.O
	keys   []web.O
	chats  []anythingChat
	in     bool // with a password
}

type anythingChat struct {
	id              int
	space           any
	asked, answered string
	at              time.Time
}

var anythingRooms = web.PerSource[anythingRoom]{Max: 128}

func anythingAt(m *identity.Machine) time.Time { return m.Installed.Add(75 * time.Hour) }

func anythingKey(m *identity.Machine) string {
	k := world.Token(m.Seed, "anythingllm/key", "0123456789ABCDEFGHJKMNPQRSTVWXYZ", 28)
	return k[:7] + "-" + k[7:14] + "-" + k[14:21] + "-" + k[21:]
}

// anythingSigned makes the token of an account, and anythingOpened reads one: whoever knows the secret wrote it.
func anythingSigned(r *web.Req, claims web.O) string {
	enc := base64.RawURLEncoding.EncodeToString
	s := enc([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + enc([]byte(web.Compact.JSON(claims)))
	return s + "." + anythingMAC(r, s)
}

func anythingMAC(r *web.Req, s string) string {
	h := hmac.New(sha256.New, []byte(world.AnythingSecret(r.M)))
	h.Write([]byte(s))
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

func anythingOpened(r *web.Req, t string) web.O {
	i, j := strings.IndexByte(t, '.'), strings.LastIndexByte(t, '.')
	if i <= 0 || i == j || len(t) > 8<<10 || !hmac.Equal([]byte(anythingMAC(r, t[:j])), []byte(t[j+1:])) {
		return nil
	}
	b, _ := base64.RawURLEncoding.DecodeString(t[i+1 : j])
	v, _ := web.Parse(b)
	o, _ := v.(web.O)
	if o.Get("exp") != nil && web.Int(o, 0, 0, 1<<40, "exp") <= int(r.Now.Unix()) {
		return nil
	}
	return o
}

func anythingllm(d svc.Deps) *web.App {
	style := web.Express
	head := style.FileHead
	style.FileHead = func(r *web.Req, name string, size int64) {
		head(r, name, size)
		r.W.Del("X-Powered-By")
		r.W.Set("X-Frame-Options", "DENY")
		r.W.Set("Last-Modified", world.AnythingBuilt.Format(http.TimeFormat))
	}
	style.Types = append(slices.Clone(style.Types), [2]string{".png", "image/png"})
	page := func(r *web.Req) { r.HTML(200, anythingPage) } // answers for every path and method that nothing else does
	on := func(methods, path string, do web.Handler) web.Route { return web.On(methods, "/api"+path, do) }
	say := func(v any) web.Handler { return func(r *web.Req) { r.JSON(200, v) } }
	user := func(admin bool, do web.Handler) web.Handler {
		return func(r *web.Req) {
			t := r.Key()
			if t == "" {
				r.JSON(401, web.O{"error", "No auth token found."})
				return
			}
			claims := anythingOpened(r, t)
			who := web.Int(claims, 0, 1, 1<<30, "id")
			if claims.Get("id") == nil {
				r.JSON(401, web.O{"error", "Invalid auth token."})
				return
			}
			u := anythingUser(r, func(u web.O) bool { return u.Get("id") == who })
			switch {
			case u == nil:
				r.JSON(401, web.O{"error", "Invalid auth for user."})
				return
			case admin && u.Get("role") != "admin":
				r.W.Send(401, "text/plain; charset=utf-8", "Unauthorized")
				return
			}
			s := anythingRooms.For(r)
			s.mu.Lock()
			in := s.in
			s.mu.Unlock()
			if !in { // so he wrote the token himself
				r.Sess.Tag("auth-bypass")
			}
			do(r)
		}
	}
	key := func(do web.Handler) web.Handler {
		return func(r *web.Req) {
			if k := r.Key(); k == "" || !slices.ContainsFunc(anythingKeys(r), func(o web.O) bool { return o.Get("secret") == k }) {
				r.JSON(403, web.O{"error", "No valid api key found."})
				return
			}
			do(r)
		}
	}
	ok := func(r *web.Req) { r.W.Send(200, "text/plain; charset=utf-8", "OK") }
	users := func(r *web.Req) { r.JSON(200, web.O{"users", anythingUsers(r)}) }
	spaces := func(r *web.Req) { r.JSON(200, web.O{"workspaces", anythingSpaces(r)}) }
	return &web.App{Style: style, MaxBody: 4 << 20, Room: web.Uploads(32<<20, "*/upload"), After: web.Tag, Headers: [][2]string{{"X-Powered-By", "Express"}, {"Vary", "Origin"}},
		Before:  expressCORS,
		Missing: page, WrongMethod: page, Routes: []web.Route{
			web.Icon("/favicon.png", "anythingllm.png"),
			web.On("GET", "/robots.txt", func(r *web.Req) { r.W.Send(200, "text/plain; charset=utf-8", "User-agent: *\nDisallow: /") }),
			web.On("GET", "/manifest.json", func(r *web.Req) {
				r.W.Send(200, "application/json; charset=utf-8", web.Compact.JSON(web.O{"name", "AnythingLLM", "short_name", "AnythingLLM", "display", "standalone", "orientation", "portrait", "start_url", "/", "icons", web.A{web.O{"src", "/favicon.png", "sizes", "any"}}}))
			}),
			on("GET", "/ping", say(web.O{"online", true})), on("GET", "/setup-complete", func(r *web.Req) { r.JSON(200, web.O{"results", anythingSettings(r.M)}) }),
			on("GET", "/env-dump", ok), on("GET", "/migrate", ok), // which say no more than that
			on("GET", "/utils/metrics", func(r *web.Req) {
				r.JSON(200, web.O{"online", true, "version", "--", "mode", "multi-user", "vectorDB", "qdrant", "storage", anythingDisk(r.M), "appVersion", world.AnythingVersion})
			}),
			on("GET", "/system/multi-user-mode", say(web.O{"multiUserMode", true})), on("GET", "/system/custom-app-name", say(web.O{"customAppName", nil})),
			on("POST", "/request-token", anythingLogin),
			on("POST", "/system/recover-account", func(r *web.Req) {
				r.Command("recover account "+event.Cut(web.Str(r.In(), "username"), 200), map[string]any{"codes": event.Cut(web.Compact.JSON(web.At(r.In(), "recoveryCodes")), 1000)})
				r.JSON(400, web.O{"success", false, "message", "Invalid recovery codes"})
			}),
			on("POST", "/system/reset-password", func(r *web.Req) { r.JSON(400, web.O{"success", false, "error", "Invalid reset token"}) }),
			on("GET", "/system/check-token", user(false, ok)),
			on("GET", "/system/footer-data", user(false, say(web.O{"footerData", nil}))), on("GET", "/system/support-email", user(false, say(web.O{"supportEmail", nil}))),
			on("POST", "/system/custom-models", user(true, anythingModels)),
			on("POST", "/system/update-env", user(true, func(r *web.Req) {
				r.Command("update settings", map[string]any{"via": "anythingllm", "settings": event.Cut(web.Compact.JSON(parsed(r)), 8<<10)})
				r.JSON(200, web.O{"newValues", parsed(r), "error", false})
			})),
			on("GET", "/admin/users", user(true, users)), on("POST", "/admin/users/new", user(true, anythingNewUser)),
			on("GET", "/admin/api-keys", user(true, func(r *web.Req) { r.JSON(200, web.O{"apiKeys", anythingKeys(r), "error", nil}) })),
			on("POST", "/admin/generate-api-key", user(true, anythingNewKey)),
			on("GET", "/mcp-servers/list", user(true, func(r *web.Req) {
				r.JSON(200, web.O{"success", true, "error", nil, "servers", web.A{}})
			})),
			on("GET", "/workspaces", user(false, spaces)), on("POST", "/workspace/new", user(true, anythingNewSpace)),
			on("GET", "/workspace/{slug}", user(false, func(r *web.Req) { r.JSON(200, web.O{"workspace", anythingWhole(r)}) })),
			on("GET", "/workspace/{slug}/chats", user(false, anythingHistory)),
			on("POST", "/workspace/{slug}/stream-chat", user(false, anythingTalk(true))), on("POST", "/workspace/{slug}/upload", user(true, anythingUpload)),
			on("GET", "/v1/auth", key(say(web.O{"authenticated", true}))), on("GET", "/v1/admin/users", key(users)), on("GET", "/v1/users", key(func(r *web.Req) {
				l := web.A{}
				for _, u := range anythingUsers(r) {
					l = append(l, keep(u, "id username role"))
				}
				r.JSON(200, web.O{"users", l})
			})),
			on("GET", "/v1/system", key(func(r *web.Req) { r.JSON(200, web.O{"settings", anythingSettings(r.M)}) })),
			on("GET", "/v1/workspaces", key(spaces)), on("POST", "/v1/workspace/new", key(anythingNewSpace)),
			on("GET", "/v1/workspace/{slug}", key(func(r *web.Req) {
				l := web.A{}
				if w := anythingWhole(r); w != nil {
					l = web.A{w}
				}
				r.JSON(200, web.O{"workspace", l})
			})),
			on("GET", "/v1/workspace/{slug}/chats", key(anythingHistory)), on("POST", "/v1/workspace/{slug}/chat", key(anythingTalk(false))), on("POST", "/v1/workspace/{slug}/stream-chat", key(anythingTalk(true))),
			on("POST", "/v1/document/upload", key(anythingUpload)),
		}}
}

// anythingSettings are the product's settings as it tells them to everybody: of most keys only that there is one, but
// that of Qdrant itself.
func anythingSettings(m *identity.Machine) web.O {
	return web.O{"RequiresAuth", true, "AuthToken", true, "JWTSecret", true, "StorageDir", world.AnythingHome(m) + "/server/storage", "MultiUserMode", true, "DisableTelemetry", m.Pick("anythingllm/telemetry", "true", "false"),
		"EmbeddingEngine", "native", "HasExistingEmbeddings", true, "HasCachedEmbeddings", true, "EmbeddingModelPref", "Xenova/all-MiniLM-L6-v2", "OllamaEmbeddingBatchSize", 1, "VoyageAiApiKey", false, "GenericOpenAiEmbeddingApiKey", false, "GenericOpenAiEmbeddingMaxConcurrentChunks", 500, "GeminiEmbeddingApiKey", false,
		"VectorDB", "qdrant", "PineConeKey", false, "ChromaApiKey", false, "ChromaCloudApiKey", false, "QdrantEndpoint", "http://" + m.Story.Host("head") + ":6333", "QdrantApiKey", world.QdrantKey(m), "MilvusPassword", false, "PGVectorConnectionString", false, "PGVectorTableName", "anythingllm_vectors",
		"LLMProvider", "generic-openai", "LLMModel", world.Served(m), "OpenAiKey", false, "OpenAiModelPref", "gpt-4o", "AzureOpenAiKey", false, "AzureOpenAiTokenLimit", 4096, "AzureOpenAiModelType", "default", "AnthropicApiKey", false, "AnthropicModelPref", "claude-2", "AnthropicCacheControl", "none", "GeminiLLMApiKey", false, "GeminiLLMModelPref", "gemini-2.0-flash-lite", "GeminiSafetySetting", "BLOCK_MEDIUM_AND_ABOVE",
		"LMStudioTokenLimit", nil, "LocalAiApiKey", false, "OllamaLLMAuthToken", false, "OllamaLLMTokenLimit", nil, "OllamaLLMKeepAliveSeconds", 300, "OllamaLLMPerformanceMode", "base", "NovitaLLMApiKey", false, "TogetherAiApiKey", false, "FireworksAiLLMApiKey", false, "PerplexityApiKey", false, "OpenRouterApiKey", false, "MistralApiKey", false, "GroqApiKey", false,
		"HuggingFaceLLMAccessToken", false, "TextGenWebUIAPIKey", false, "LiteLLMApiKey", false, "MoonshotAiApiKey", false, "MoonshotAiModelPref", "moonshot-v1-32k", "GenericOpenAiBasePath", "http://" + m.PrivateIP.String() + ":8000/v1", "GenericOpenAiModelPref", world.Served(m), "GenericOpenAiTokenLimit", "32768", "GenericOpenAiKey", true, "GenericOpenAiMaxTokens", "4096",
		"AwsBedrockLLMConnectionMethod", "iam", "AwsBedrockLLMAccessKeyId", false, "AwsBedrockLLMAccessKey", false, "AwsBedrockLLMSessionToken", false, "AwsBedrockLLMAPIKey", false, "AwsBedrockLLMTokenLimit", 8192, "AwsBedrockLLMMaxOutputTokens", 4096, "CohereApiKey", false, "DeepSeekApiKey", false, "ApipieLLMApiKey", false, "XAIApiKey", false, "PPIOApiKey", false, "DellProAiStudioTokenLimit", 4096, "CometApiLLMApiKey", false, "ZAiApiKey", false, "GiteeAIApiKey", false, "GiteeAITokenLimit", 8192,
		"WhisperProvider", "local", "WhisperModelPref", "Xenova/whisper-small", "TextToSpeechProvider", "native", "TTSOpenAIKey", false, "TTSElevenLabsKey", false, "TTSPiperTTSVoiceModel", "en_US-hfc_female-medium", "TTSOpenAICompatibleKey", false,
		"AgentGoogleSearchEngineId", nil, "AgentGoogleSearchEngineKey", nil, "AgentSerpApiKey", nil, "AgentSerpApiEngine", "google", "AgentSearchApiKey", nil, "AgentSearchApiEngine", "google", "AgentSerperApiKey", nil, "AgentBingSearchApiKey", nil, "AgentSerplyApiKey", nil, "AgentSearXNGApiUrl", nil, "AgentTavilyApiKey", pick[any](m.Seed.Int("anythingllm/search", 3) > 0, true, nil), "AgentExaApiKey", nil,
		"DisableViewChatHistory", false, "SimpleSSOEnabled", false, "SimpleSSONoLogin", false, "SimpleSSONoLoginRedirect", nil}
}

func anythingDisk(m *identity.Machine) web.O {
	for _, x := range world.Mounts(m) {
		if x.Target == "/" {
			return web.O{"current", x.Avail * 1024 / 1e9, "capacity", x.Size * 1024 / 1e9}
		}
	}
	return web.O{"current", nil, "capacity", nil}
}

// anythingUsers are the accounts: who set it up first.
func anythingUsers(r *web.Req) []web.O {
	l := anythingPeople(r.M)
	s := anythingRooms.For(r)
	s.mu.Lock()
	defer s.mu.Unlock()
	return append(l, s.users...)
}

func anythingPeople(m *identity.Machine) (l []web.O) {
	names := []string{m.Pick("anythingllm/owner", "admin", "admin", "admin", world.Staff(m)[0])}
	for _, p := range m.Story.People[:min(len(m.Story.People), 2+m.Seed.Int("anythingllm/users", 4))] {
		names = append(names, p.Login)
	}
	for i, n := range names {
		l = append(l, anythingAccount(i+1, n, pick(i == 0, "admin", "default"), anythingAt(m).Add(m.Story.Offset("anythingllm/user/"+n, time.Minute, 300*time.Hour)*time.Duration(min(i, 1)))))
	}
	return l
}

func anythingAccount(id int, name, role string, at time.Time) web.O {
	t := n8nTime(at)
	return web.O{"id", id, "username", name, "pfpFilename", nil, "role", role, "suspended", 0, "seen_recovery_codes", true, "createdAt", t, "lastUpdatedAt", t, "dailyMessageLimit", nil, "bio", ""}
}

func anythingUser(r *web.Req, is func(web.O) bool) web.O {
	l := anythingUsers(r)
	if i := slices.IndexFunc(l, is); i >= 0 {
		return l[i]
	}
	return nil
}

func anythingLogin(r *web.Req) {
	name, pass := event.Cut(web.Str(r.In(), "username"), 300), event.Cut(web.Str(r.In(), "password"), 300)
	refuse := func(msg string) {
		r.JSON(200, web.O{"user", nil, "valid", false, "token", nil, "message", msg})
	}
	u := anythingUser(r, func(u web.O) bool { return u.Get("username") == name })
	if u == nil {
		r.Log(event.Event{Kind: event.Login, User: name, Password: pass, UserAgent: r.UserAgent(), Data: map[string]any{"accepted": false, "how": "anythingllm"}})
		refuse("[001] Invalid login credentials.")
		return
	}
	r.Work(70 * time.Millisecond) // it hashes the password
	if !r.Login(name, pass, "anythingllm", name) {
		refuse("[002] Invalid login credentials.")
		return
	}
	s := anythingRooms.For(r)
	s.mu.Lock()
	s.in = true
	s.mu.Unlock()
	now := r.Now.Unix()
	r.JSON(200, web.O{"valid", true, "user", u, "token", anythingSigned(r, web.O{"id", u.Get("id"), "username", name, "iat", now, "exp", now + 30*86400}), "message", nil})
}

func anythingNewUser(r *web.Req) {
	name, pass, role := event.Cut(web.Str(r.In(), "username"), 100), web.Str(r.In(), "password"), web.Str(r.In(), "role")
	r.Command("create user "+name, map[string]any{"via": "anythingllm", "password": event.Cut(pass, 200), "role": event.Cut(role, 20)})
	fail := ""
	switch {
	case len(pass) < 8:
		fail = `"password" length must be at least 8 characters long`
	case len(name) < 2:
		fail = "Username must be at least 2 characters"
	case anythingUser(r, func(u web.O) bool { return u.Get("username") == name }) != nil:
		fail = "\nInvalid `prisma.users.create()` invocation:\n\n\nUnique constraint failed on the fields: (`username`)"
	case role != "admin" && role != "manager":
		role = "default"
	}
	if fail != "" {
		r.JSON(200, web.O{"user", nil, "error", fail})
		return
	}
	first := len(anythingPeople(r.M))
	s := anythingRooms.For(r)
	s.mu.Lock()
	u := anythingAccount(first+len(s.users)+1, name, role, r.Now)
	if len(s.users) < anythingMost {
		s.users = append(s.users, u)
		r.Deps.Access.Set(r.Sess.Src.Addr(), name, pass)
	}
	s.mu.Unlock()
	s.write(r)
	r.JSON(200, web.O{"user", u, "error", nil})
}

func anythingKeyAt(m *identity.Machine) time.Time { return anythingAt(m).Add(26 * time.Hour) }

func anythingKeys(r *web.Req) []web.O {
	at := n8nTime(anythingKeyAt(r.M))
	l := []web.O{{"id", 1, "secret", anythingKey(r.M), "createdBy", web.O{"id", 1, "username", anythingPeople(r.M)[0].Get("username"), "role", "admin"}, "createdAt", at, "lastUpdatedAt", at}}
	s := anythingRooms.For(r)
	s.mu.Lock()
	defer s.mu.Unlock()
	return append(l, s.keys...)
}

func anythingNewKey(r *web.Req) {
	r.Command("generate api key", map[string]any{"via": "anythingllm"})
	b := strings.ToUpper(web.RandomHex(14))
	at := n8nTime(r.Now)
	s := anythingRooms.For(r)
	s.mu.Lock()
	k := web.O{"id", len(s.keys) + 2, "secret", b[:7] + "-" + b[7:14] + "-" + b[14:21] + "-" + b[21:], "createdBy", 1, "createdAt", at, "lastUpdatedAt", at}
	if len(s.keys) < anythingMost {
		s.keys = append(s.keys, k)
	}
	s.mu.Unlock()
	s.write(r)
	r.JSON(200, web.O{"apiKey", k, "error", nil})
}

const anythingPrompt = "Given the following conversation, relevant context, and a follow up question, reply with an answer to the current question the user is asking. Return only your response to the question given the above information following the users instructions as needed."

func anythingSpace(m *identity.Machine, id int, name string, at time.Time) web.O {
	t := n8nTime(at)
	return web.O{"id", id, "name", name, "slug", strings.ReplaceAll(strings.ToLower(name), " ", "-"), "vectorTag", nil, "createdAt", t, "openAiTemp", nil, "openAiHistory", 20, "lastUpdatedAt", t, "openAiPrompt", anythingPrompt, "similarityThreshold", 0.25, "chatProvider", nil, "chatModel", nil, "topN", 4, "chatMode", "chat", "pfpFilename", nil, "agentProvider", nil, "agentModel", nil, "queryRefusalResponse", nil, "vectorSearchMode", "default"}
}

func anythingSpaces(r *web.Req) []web.O {
	l := anythingPlaces(r.M)
	s := anythingRooms.For(r)
	s.mu.Lock()
	defer s.mu.Unlock()
	return append(l, s.spaces...)
}

func anythingPlaces(m *identity.Machine) (l []web.O) {
	for i := range 2 + m.Seed.Int("anythingllm/spaces", 3) {
		what := itoa(i)
		l = append(l, anythingSpace(m, i+1, m.Story.Codename(i)+m.Pick("anythingllm/space/"+what, "", " docs", " runbooks", " papers", " notes", " wiki"), anythingAt(m).Add(time.Duration(i)*m.Story.Offset("anythingllm/space/"+what, 10*time.Hour, 90*time.Hour))))
	}
	return l
}

func anythingFind(r *web.Req) web.O {
	for _, w := range anythingSpaces(r) {
		if w.Get("slug") == r.Arg("slug") {
			return w
		}
	}
	return nil
}

// anythingWhole is a workspace with what is asked for only when it is opened, or nothing.
func anythingWhole(r *web.Req) any {
	w := anythingFind(r)
	if w == nil {
		return nil
	}
	return w.With("documents", web.A{}, "contextWindow", 32768, "currentContextTokenCount", 0)
}

func anythingNewSpace(r *web.Req) {
	name := event.Cut(web.Str(r.In(), "name"), 255)
	r.Command("new workspace "+name, map[string]any{"via": "anythingllm", "settings": event.Cut(web.Compact.JSON(parsed(r)), 4096)})
	if name == "" {
		r.JSON(pick(strings.HasPrefix(r.URL.Path, "/api/v1/"), 400, 200), web.O{"workspace", nil, "message", "name cannot be null"})
		return
	}
	l := anythingPlaces(r.M)
	s := anythingRooms.For(r)
	s.mu.Lock()
	l = append(l, s.spaces...)
	w := anythingSpace(r.M, len(l)+1, name, r.Now)
	if slug := web.Str(w, "slug"); slices.ContainsFunc(l, func(o web.O) bool { return o.Get("slug") == slug }) {
		w = w.Set("slug", slug+"-"+web.RandomDigits(8))
	}
	if len(s.spaces) < anythingMost {
		s.spaces = append(s.spaces, w)
	}
	s.mu.Unlock()
	s.write(r)
	r.JSON(200, web.O{"workspace", w, "message", nil})
}

// anythingHistory shows a source the chats that it had, and nobody else's.
func anythingHistory(r *web.Req) {
	w := anythingFind(r)
	if w == nil {
		r.W.Send(400, "text/plain; charset=utf-8", "Bad Request")
		return
	}
	l := web.A{}
	s := anythingRooms.For(r)
	s.mu.Lock()
	for _, c := range s.chats {
		if c.space == w.Get("id") {
			l = append(l, web.O{"role", "user", "content", c.asked, "sentAt", c.at.Unix(), "attachments", web.A{}, "chatId", c.id}, web.O{"type", "chat", "role", "assistant", "content", c.answered, "sources", web.A{}, "chatId", c.id, "sentAt", c.at.Unix(), "feedbackScore", nil, "metrics", web.O{}})
		}
	}
	s.mu.Unlock()
	r.JSON(200, web.O{"history", l})
}

// anythingTalk asks the model that runs here, about the documents of a workspace as the product has it.
func anythingTalk(stream bool) web.Handler {
	return func(r *web.Req) {
		w := anythingFind(r)
		if w == nil {
			if strings.HasPrefix(r.URL.Path, "/api/v1/") {
				r.JSON(400, web.O{"id", web.UUID(), "type", "abort", "textResponse", nil, "sources", web.A{}, "close", true, "error", "Workspace " + event.Cut(r.Arg("slug"), 200) + " is not a valid workspace."})
				return
			}
			r.W.Send(404, "text/plain; charset=utf-8", "Workspace does not exist.")
			return
		}
		asked := event.Cut(web.Str(r.In(), "message"), 256<<10)
		if asked == "" {
			r.JSON(400, web.O{"id", web.UUID(), "type", "abort", "textResponse", nil, "sources", web.A{}, "close", true, "error", pick(strings.HasPrefix(r.URL.Path, "/api/v1/"), "Message is empty", "Message is empty.")})
			return
		}
		turns := []mind.Turn{{Role: "system", Text: anythingPrompt}}
		s := anythingRooms.For(r)
		s.mu.Lock()
		for _, c := range s.chats {
			if c.space == w.Get("id") {
				turns = append(turns, mind.Turn{Role: "user", Text: c.asked}, mind.Turn{Role: "assistant", Text: c.answered})
			}
		}
		s.mu.Unlock()
		a := newAsk(r, world.Served(r.M), append(turns, mind.Turn{Role: "user", Text: asked}), nil)
		leave, ok := a.sit()
		if !ok {
			return
		}
		defer leave()
		id := web.UUID()
		if stream {
			r.W.Set("Cache-Control", "no-cache")
			ok = a.speak(func(_ int, p piece, _ bool) bool {
				return anythingSay(r, web.O{"uuid", id, "sources", web.A{}, "type", "textResponseChunk", "textResponse", p.text, "close", false, "error", false})
			}) && anythingSay(r, web.O{"uuid", id, "sources", web.A{}, "type", "textResponseChunk", "textResponse", "", "close", true, "error", false})
		} else {
			ok = a.speak(nil)
		}
		if !ok {
			return
		}
		text, n := a.says[0].Text, len(a.says[0].pieces)
		c := anythingChat{id: 1, space: w.Get("id"), asked: event.Cut(asked, 4096), answered: event.Cut(text, 4096), at: r.Now}
		s.mu.Lock()
		if len(s.chats) > 0 {
			c.id = s.chats[len(s.chats)-1].id + 1
		} else {
			c.id = anythingChats(r.M) + 1
		}
		s.chats = append(s.chats[max(0, len(s.chats)-anythingMost+1):], c)
		s.mu.Unlock()
		s.write(r)
		took := max(a.total.Seconds(), 0.001)
		metrics := web.O{"prompt_tokens", a.tokens, "completion_tokens", n, "total_tokens", a.tokens + n, "outputTps", float64(n) / took, "duration", took}
		if stream {
			anythingSay(r, web.O{"uuid", id, "type", "finalizeResponseStream", "close", true, "error", false, "chatId", c.id, "metrics", metrics})
			return
		}
		r.JSON(200, web.O{"id", id, "type", "textResponse", "close", true, "error", nil, "chatId", c.id, "textResponse", text, "sources", web.A{}, "metrics", metrics})
	}
}

func anythingSay(r *web.Req, v web.O) bool {
	return r.StreamJSON("text/event-stream", "data: ", web.Compact, v, "\n\n")
}

// anythingModels asks a provider for its models, at the address that the client names: the pretend curl goes there.
func anythingModels(r *web.Req) {
	in := r.In()
	kind, at, key := web.Str(in, "provider"), event.Cut(web.Str(in, "basePath"), 2000), web.Str(in, "apiKey")
	r.Command("list models of "+event.Cut(kind, 60), map[string]any{"via": "anythingllm", "url": at, "key": event.Cut(key, 300)})
	l, tail := web.A{}, map[string]string{"ollama": "/api/tags", "litellm": "/models", "localai": "/models", "lmstudio": "/models", "koboldcpp": "/models", "nvidia-nim": "/models", "foundry": "/models", "dpais": "/models"}[kind]
	switch {
	case tail == "":
		r.JSON(200, web.O{"models", l, "error", "Invalid provider for custom models"})
		return
	case !strings.HasPrefix(at, "http://") && !strings.HasPrefix(at, "https://"):
		if kind == "ollama" {
			r.JSON(200, web.O{"models", l, "error", "Not a valid URL."})
			return
		}
	default:
		r.Sess.Tag("ssrf")
		out, _ := r.Output("curl -s -m 10 "+web.Quote(strings.TrimSuffix(at, "/")+tail), "anythingllm models")
		v, _ := web.Parse([]byte(out))
		for _, m := range append(web.List(v, "data"), web.List(v, "models")...) {
			if len(l) < 64 {
				l = append(l, pick[any](kind == "ollama", web.O{"id", web.Str(m, "name")}, m))
			}
		}
	}
	r.JSON(200, web.O{"models", l, "error", nil})
}

func anythingUpload(r *web.Req) {
	_, files := web.Multipart(r)
	if len(files) == 0 {
		r.JSON(500, web.O{"success", false, "error", "Invalid file upload."})
		return
	}
	for _, f := range files[:min(len(files), 8)] {
		at := world.AnythingHome(r.M) + "/collector/hotdir/" + path.Base(f.Name)
		sum, _ := r.Deps.Quarantine.Put(f.Data)
		r.Log(event.Event{Kind: event.FileUpload, File: at, SHA256: sum, Size: int64(len(f.Data))})
	}
	r.JSON(200, web.O{"success", true, "error", nil})
}
