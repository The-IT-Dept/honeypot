package accounts

import (
	"encoding/base64"
	"fmt"
	"math/rand/v2"
	"net/http"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/world"
)

// This file is what the companies' web servers write around an answer, and what they say to whoever has no key, the
// wrong one, or asks for what there is not. The words are theirs, asked for without a key in December 2026.

const (
	capitals = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	letters  = capitals + "abcdefghijklmnopqrstuvwxyz0123456789"
	base58   = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
	crock    = "0123456789abcdefghjkmnpqrstvwxyz"
)

func some(chars string, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = chars[rand.IntN(len(chars))] //nolint:gosec // not a secret
	}
	return string(b)
}

// requestID is the name that a company gives a request, by which its support finds it.
func requestID(of string) string {
	switch of {
	case "openai":
		return "req_" + web.RandomHex(16)
	case "anthropic":
		return "req_011C" + some(base58, 20)
	case "groq":
		return "req_01m" + some(crock, 23)
	case "together":
		return web.RandomHex(16) + "-" + pickOne("aws_as2", "cw_us2", "aws_us5")
	case "mistral", "elevenlabs", "cerebras":
		return web.RandomHex(16)
	case "gemini":
		return some(letters, 22)
	}
	return web.UUID()
}

func pickOne(l ...string) string { return l[rand.IntN(len(l))] } //nolint:gosec // not a secret

func (c *llm) organisation() string {
	switch s := func(n int) string { return world.Token(c.M.Seed, "models/org/"+c.p.name, letters, n) }; c.p.name {
	case "openai":
		return "user-" + strings.ToLower(world.Token(c.M.Seed, "openai/org", capitals+"0123456789", 24))
	case "groq":
		return "org_01j" + world.Token(c.M.Seed, "models/org/groq", crock, 23)
	case "anthropic", "xai", "azure":
		return c.M.Seed.UUID("anthropic/org" + pick(c.p.name == "anthropic", "", c.p.name))
	default:
		return "org-" + s(24)
	}
}

// lines is the head of an answer in the order that the servers write it in, with an empty line where the length goes.
// inside says that it came from the company's own servers, and not from the one that is in front of them.
func (c *llm) lines(ctype string, a Answer, inside bool) []string {
	now := c.Now.UTC()
	date := "Date: " + now.Format(http.TimeFormat)
	kind := "Content-Type: " + ctype
	pop := strings.ToUpper(c.M.Site())
	if len(pop) != 3 {
		pop = "IAD"
	}
	own := append(c.own(a, inside), a.Head...)
	switch c.p.edge {
	case "cloudflare":
		l := append([]string{date, kind, "", "Connection: keep-alive"}, own...)
		if c.host == "api.moonshot.cn" { // which is behind another's
			return append(l[:4:4], append([]string{"Set-Cookie: aliyungf_tc=" + web.RandomHex(32) + "; Path=/; HttpOnly"}, own...)...)
		}
		if d := map[string]string{"openai": "api.openai.com", "groq": "groq.com", "xai": "x.ai", "mistral": "mistral.ai", "openrouter": "openrouter.ai", "perplexity": "perplexity.ai", "cerebras": "api.cerebras.ai", "moonshot": "moonshot.ai"}[c.p.name]; d != "" && (c.p.name != "openai" || inside || a.Code == http.StatusMisdirectedRequest) {
			seconds := fmt.Sprintf("%d.%07d", now.Unix(), rand.IntN(1e7)) //nolint:gosec // not a secret
			l = append(l, "set-cookie: __cf_bm="+some(letters+"_.", 43)+"-"+seconds+"-1.0.1.1-"+some(letters+"_.", 171)+"; HttpOnly; SameSite=None; Partitioned; Secure; Path=/; Domain="+d+"; Expires="+now.Add(30*time.Minute).Format(http.TimeFormat))
		}
		l = append(l, "cf-cache-status: DYNAMIC", "Server: cloudflare", "CF-RAY: "+some("0123456789abcdef", 16)+"-"+pop)
		if c.p.name != "anthropic" && c.p.name != "xai" && c.p.name != "moonshot" {
			l = append(l, `alt-svc: h3=":443"; ma=86400`)
		}
		return l
	case "cloudfront":
		l := append([]string{kind, "", "Connection: keep-alive", date}, own...)
		return append(l, pick(a.Code < 400, "X-Cache: Miss from cloudfront", "X-Cache: Error from cloudfront"), "Via: 1.1 "+web.RandomHex(16)+".cloudfront.net (CloudFront)", fmt.Sprintf("X-Amz-Cf-Pop: %s%d-P%d", pop, 50+c.M.Seed.Int("models/pop", 12), 1+c.M.Seed.Int("models/pop/2", 6)), "X-Amz-Cf-Id: "+some(letters+"-_", 54)+"==")
	case "google":
		if ctype == "text/html" {
			return append([]string{kind, date, "Server: scaffolding on HTTPServer2", ""}, googleLast(rand.IntN(60)+20)...) //nolint:gosec // not a secret
		}
		return append([]string{"Vary: X-Origin", "Vary: Referer", "Content-Type: " + strings.TrimSuffix(ctype, "; charset=utf-8") + pick(strings.HasPrefix(ctype, "text/event"), "", "; charset=UTF-8"), date, "Server: scaffolding on HTTPServer2"}, append(googleLast(int(a.Wait.Milliseconds())+rand.IntN(40)+20), "Accept-Ranges: none", "Vary: Origin,Accept-Encoding", "Transfer-Encoding: chunked")...) //nolint:gosec // not a secret
	case "envoy":
		return append([]string{"cache-control: no-cache, no-store, no-transform, must-revalidate, private, max-age=0", "content-type: " + ctype, "expires: Thu, 01 Jan 1970 00:00:00 GMT", "pragma: no-cache", "vary: Origin", "x-accel-expires: 0"}, append(own, strings.ToLower(date[:4])+date[4:], "", fmt.Sprintf("x-envoy-upstream-service-time: %d", 1+a.Wait.Milliseconds()/2), "server: envoy", "Via: 1.1 google", `Alt-Svc: h3=":443"; ma=2592000`)...)
	case "uvicorn":
		return append([]string{strings.ToLower(date[:4]) + date[4:], "server: uvicorn", "", "content-type: " + ctype, "vary: Accept-Language", "access-control-allow-origin: *", "access-control-allow-headers: *", "access-control-allow-methods: POST, PATCH, OPTIONS, DELETE, GET, PUT", "access-control-max-age: 600", "Strict-Transport-Security: max-age=1800;", "x-trace-id: " + c.id, "x-region: us-central1"}, append(own, "Via: 1.1 google", `Alt-Svc: h3=":443"; ma=2592000`)...)
	case "istio":
		if !inside {
			return []string{"vary: Accept-Encoding", "date: " + date[6:], "server: istio-envoy", ""}
		}
		ms := int(a.Wait.Milliseconds())/3 + 3
		return append([]string{"vary: Origin,Access-Control-Request-Method,Access-Control-Request-Headers, Accept-Encoding", "x-request-id: " + c.id, "content-type: " + ctype, "", fmt.Sprintf("req-cost-time: %d", ms), fmt.Sprintf("req-arrive-time: %d", now.UnixMilli()), fmt.Sprintf("resp-start-time: %d", now.UnixMilli()+int64(ms)), fmt.Sprintf("x-envoy-upstream-service-time: %d", ms-1)}, append(own, "set-cookie: acw_tc="+c.id+web.RandomHex(16)+";path=/;HttpOnly;Max-Age=1800", "date: "+date[6:], "server: istio-envoy")...)
	case "azure":
		return append([]string{"", kind}, append(own, "apim-request-id: "+c.id, "Strict-Transport-Security: max-age=31536000; includeSubDomains; preload", "x-content-type-options: nosniff", "x-ms-region: "+pickRegion(c.M.Seed.Int("azure/region", 4)), date)...)
	}
	return append([]string{date, kind, "", "Connection: keep-alive", "Permissions-Policy: camera=(), microphone=(), geolocation=()", "Referrer-Policy: no-referrer", "Strict-Transport-Security: max-age=63072000", "Vary: Origin", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "X-Request-Id: " + c.id}, own...)
}

func pickRegion(i int) string {
	return [...]string{"East US", "East US 2", "Sweden Central", "North Central US"}[i]
}

func googleLast(ms int) []string {
	return []string{"X-XSS-Protection: 0", "X-Frame-Options: SAMEORIGIN", "X-Content-Type-Options: nosniff", fmt.Sprintf("Server-Timing: gfet4t7; dur=%d", ms), `Alt-Svc: h3=":443"; ma=2592000,h3-29=":443"; ma=2592000`}
}

// own are the lines that a company's own servers add.
func (c *llm) own(a Answer, inside bool) (l []string) {
	ok := a.Code == http.StatusOK && c.ours
	rate, used := c.p.rate, min(c.use.Now, c.p.rate)
	reset := fmt.Sprintf("%dms", 1000*60/max(rate, 1))
	limits := func(tokens int) []string {
		if !ok || c.model.id == "" {
			return nil
		}
		return []string{fmt.Sprintf("x-ratelimit-limit-requests: %d", rate), fmt.Sprintf("x-ratelimit-limit-tokens: %d", tokens), fmt.Sprintf("x-ratelimit-remaining-requests: %d", rate-used), fmt.Sprintf("x-ratelimit-remaining-tokens: %d", max(0, tokens-len(c.body)/4-16)), "x-ratelimit-reset-requests: " + reset, fmt.Sprintf("x-ratelimit-reset-tokens: %dms", 1+len(c.body)/200)}
	}
	switch c.p.name {
	case "openai":
		const strict = "Strict-Transport-Security: max-age=31536000; includeSubDomains; preload"
		switch {
		case !inside && a.Code == http.StatusMisdirectedRequest:
			return []string{"Cache-Control: private, max-age=0, no-store, no-cache, must-revalidate, post-check=0, pre-check=0", "Expires: Thu, 01 Jan 1970 00:00:01 GMT", "Referrer-Policy: same-origin", "X-Frame-Options: SAMEORIGIN", strict, "X-Content-Type-Options: nosniff"}
		case !inside:
			return []string{"Access-Control-Expose-Headers: CF-Ray", strict, "X-Content-Type-Options: nosniff"}
		case ok:
			l = append(l, "access-control-expose-headers: X-Request-ID", "openai-organization: "+c.organisation(), fmt.Sprintf("openai-processing-ms: %d", max(a.Wait.Milliseconds(), 9)), "openai-project: proj_"+world.Token(c.M.Seed, "openai/project", letters, 24), "openai-version: 2020-10-01")
			l = append(append(l, limits(500_000)...), "x-openai-proxy-wasm: v0.1")
		default:
			l = append(l, pick(a.Code == http.StatusUnauthorized, `WWW-Authenticate: Bearer realm="OpenAI API"`, "vary: Origin"), "access-control-expose-headers: X-Request-ID", "openai-processing-ms: "+fmt.Sprint(2+rand.IntN(4)), "openai-version: 2020-10-01") //nolint:gosec // not a secret
		}
		return append(l, "x-request-id: "+c.id, strict, "X-Content-Type-Options: nosniff")
	case "anthropic":
		strict := []string{"X-Robots-Tag: none", "Content-Security-Policy: default-src 'none'; frame-ancestors 'none'"}
		if !inside {
			return strict
		}
		if ok && c.model.id != "" {
			for _, x := range []struct {
				name string
				most int
			}{{"requests", rate}, {"tokens", 540_000}, {"input-tokens", 450_000}, {"output-tokens", 90_000}} {
				left := x.most
				switch x.name {
				case "requests":
					left -= used
				case "tokens", "input-tokens":
					left -= 1000 * ((len(c.body) + 2000) / 4000)
				}
				l = append(l, fmt.Sprintf("anthropic-ratelimit-%s-limit: %d", x.name, x.most), fmt.Sprintf("anthropic-ratelimit-%s-remaining: %d", x.name, max(left, 0)), fmt.Sprintf("anthropic-ratelimit-%s-reset: %s", x.name, c.Now.UTC().Add(time.Second).Format(time.RFC3339)))
			}
		}
		if ok {
			l = append(l, "anthropic-organization-id: "+c.organisation())
		} else {
			l = append(l, "x-should-retry: "+pick(a.Code == http.StatusTooManyRequests && a.Head != nil, "true", "false"), "Cache-Control: no-store")
		}
		return append(append(l, "request-id: "+c.id, "strict-transport-security: max-age=31536000; includeSubDomains; preload", fmt.Sprintf("server-timing: x-originResponse;dur=%d", max(a.Wait.Milliseconds(), 5))), strict...)
	case "groq":
		l = append(l, "Cache-Control: "+"private, max-age=0, no-store, no-cache, must-revalidate", "vary: Origin", "x-groq-region: "+[]string{"dls", "msp", "ylhg"}[c.M.Seed.Int("groq/region", 3)])
		return append(append(l, limits(12_000)...), "x-request-id: "+c.id, "via: 1.1 google", "Strict-Transport-Security: max-age=15552000")
	case "xai":
		if !inside {
			return []string{"x-trace-id: " + web.RandomHex(16), "Strict-Transport-Security: max-age=31536000"}
		}
		if ok {
			l = append(append(l, "x-request-id: "+c.id), limits(2_000_000)...)
		}
		return append(l, "Strict-Transport-Security: max-age=31536000", "vary: origin, access-control-request-method, access-control-request-headers", "access-control-allow-origin: *", "access-control-expose-headers: *")
	case "mistral":
		if inside {
			id := c.M.Seed.UUID("models/mistral/" + c.id)
			l = append(l, "mistral-correlation-id: "+id, "x-kong-request-id: "+id, "access-control-allow-origin: *")
			if ok {
				l = append(l, fmt.Sprintf("x-ratelimit-limit-req-minute: %d", rate), fmt.Sprintf("x-ratelimit-remaining-req-minute: %d", rate-used))
			}
		}
		return append(l, fmt.Sprintf("x-kong-response-latency: %d", pick(inside, 60+rand.IntN(90), rand.IntN(2))), "Strict-Transport-Security: max-age=15552000; includeSubDomains; preload", "X-Content-Type-Options: nosniff") //nolint:gosec // not a secret
	case "deepseek":
		return []string{"Server: elb", "x-ds-request-id: " + c.id, "vary: accept-encoding,origin, access-control-request-method, access-control-request-headers", "access-control-allow-credentials: true", "x-ds-trace-id: " + web.RandomHex(16), "Strict-Transport-Security: max-age=31536000; includeSubDomains; preload", "X-Content-Type-Options: nosniff"}
	case "openrouter":
		l = []string{"Access-Control-Allow-Origin: *"}
		if a.Code >= 400 {
			l = append(l, "x-openrouter-error-origin: client")
		} else if c.model.id != "" {
			l = append(l, "X-Generation-Id: "+c.id)
		}
		return append(l, `Permissions-Policy: payment=(self "https://checkout.stripe.com" "https://connect-js.stripe.com" "https://js.stripe.com" "https://*.js.stripe.com" "https://hooks.stripe.com")`, "Referrer-Policy: no-referrer, strict-origin-when-cross-origin", "X-Content-Type-Options: nosniff", "Strict-Transport-Security: max-age=63072000; includeSubDomains")
	case "perplexity":
		if inside {
			l = append(l, "access-control-allow-origin: *")
		}
		return append(l, "Strict-Transport-Security: max-age=31536000; includeSubDomains; preload")
	case "together":
		if strings.HasPrefix(c.path, "/v1/chat") || ok {
			return append(l, "Access-Control-Allow-Origin: *", "access-control-expose-headers: *", "request-id: "+c.id, "x-request-id: "+c.id, "Strict-Transport-Security: max-age=15552000; includeSubDomains", "Vary: accept-encoding")
		}
		return []string{"strict-transport-security: max-age=15552000; includeSubDomains", "content-security-policy: frame-ancestors 'none'", "x-frame-options: DENY", "access-control-allow-origin: *"}
	case "cerebras":
		l = append(l, limits(1_000_000)...)
		return append(l, "Strict-Transport-Security: max-age=15552000; includeSubDomains; preload")
	case "replicate":
		return []string{"x-xss-protection: 1; mode=block", "Strict-Transport-Security: max-age=15552000", "expect-ct: max-age=86400, enforce", "referrer-policy: same-origin", "x-content-type-options: nosniff", "x-frame-options: SAMEORIGIN"}
	case "moonshot":
		if inside {
			l = append(l, "Msh-Request-Id: "+c.id, "Msh-Trace-Mode: on")
		}
		return append(l, "Vary: Origin", "Strict-Transport-Security: max-age=31536000; includeSubDomains")
	case "huggingface":
		id := fmt.Sprintf("Root=1-%08x-%s", c.Now.Unix(), web.RandomHex(12))
		return []string{"X-Powered-By: huggingface-moon", "X-Request-Id: " + id, "cross-origin-opener-policy: same-origin", "Referrer-Policy: strict-origin-when-cross-origin", "Vary: Origin", "Access-Control-Allow-Origin: *", "Access-Control-Expose-Headers: X-Repo-Commit,X-HF-Warning,X-Request-Id,X-Error-Code,X-Error-Message,X-Total-Count,ETag,Link,Accept-Ranges,Content-Range,X-Linked-Size,X-Linked-ETag,X-Xet-Hash,RateLimit,RateLimit-Policy", "X-Robots-Tag: none", "Strict-Transport-Security: max-age=31536000"}
	case "azure":
		if ok && c.model.id != "" {
			return append(limits(120_000), "x-request-id: "+c.M.Seed.UUID("azure/"+c.id))
		}
	}
	return l
}

func (c *llm) text(code int, s string, more ...string) Answer {
	return Answer{Code: code, Head: append([]string{"Content-Type: text/plain; charset=utf-8"}, more...), Body: []byte(s)}
}

// missing is what there is at the root, and at a path that a company does not know.
func (c *llm) missing() Answer {
	root := c.path == "/"
	c.note(c.q.Method+" "+c.path, pick(root, "the front page", "no such path"))
	empty := c.text(404, "")
	switch c.p.name {
	case "openai":
		if root {
			return Answer{Code: http.StatusMisdirectedRequest, Body: []byte("{\n    \"message\": \"Welcome to the OpenAI API! Documentation is available at https://platform.openai.com/docs/api-reference\"\n}")}
		}
		return empty
	case "anthropic":
		if root {
			return Answer{Code: 404, Head: []string{"Content-Type: text/plain"}, Body: []byte(" ▐▛███▜▌   Anthropic API\n▝▜█████▛▘  POST /v1/messages\n  ▘▘ ▝▝    https://docs.anthropic.com\n")}
		}
		return c.claudeFail(404, "not_found_error", "Not Found")
	case "groq":
		if root {
			return c.made(200, web.GoLine, O{"message", "Welcome to the Groq API! Documentation is available at https://console.groq.com/docs/"})
		}
		return c.made(404, web.GoLine, O{"error", O{"message", "Unknown request URL: " + c.q.Method + " " + c.q.URL.Path + ". Please check the URL for typos, or see the docs at https://console.groq.com/docs/", "type", "invalid_request_error", "code", "unknown_url"}})
	case "gemini":
		if strings.HasPrefix(c.path, "/v1") {
			return c.googleFail(404, "NOT_FOUND", "Requested entity was not found.")
		}
		return Answer{Code: 404, Head: []string{"Content-Type: text/html"}}
	case "xai":
		if root {
			return Answer{Code: http.StatusMisdirectedRequest, Head: []string{"Content-Type: text/plain"}, Body: []byte("Welcome to the Grok API! Documentation is available at https://docs.grok.com/")}
		}
		return Answer{Code: 404, Head: []string{"Content-Type: text/plain"}, Body: []byte("The requested resource was not found. Please check the URL and try again. Documentation is available at https://docs.grok.com/")}
	case "mistral":
		return Answer{Code: 404, Head: []string{"Content-Type: application/json; charset=utf-8"}, Body: []byte("{\n  \"message\":\"no Route matched with those values\",\n  \"request_id\":\"" + web.RandomHex(16) + "\"\n}")}
	case "deepseek":
		return empty
	case "openrouter":
		if root {
			return Answer{Code: 200, Head: []string{"Content-Type: text/html; charset=utf-8"}, Body: []byte(`<!DOCTYPE html><html lang="en-US"><head><meta charSet="utf-8"/><meta name="viewport" content="width=device-width, initial-scale=1, minimum-scale=1"/><title>OpenRouter</title></head><body><div id="__next"></div><noscript>You need to enable JavaScript to run this app.</noscript></body></html>`)}
		}
		return c.made(404, web.Compact, O{"error", O{"message", "Not Found", "code", 404}})
	case "together":
		if root {
			return Answer{Code: http.StatusTemporaryRedirect, Head: []string{"location: https://api.together.ai/signin?redirectUrl=%2F"}, Body: []byte("https://api.together.ai/signin?redirectUrl=%2F")}
		}
		return c.made(404, web.Compact, O{"error", O{"message", "Not found", "type", "invalid_request_error", "param", nil, "code", "not_found"}})
	case "fireworks":
		return c.made(404, web.Compact, O{"error", O{"message", "Path not found: " + c.q.URL.Path, "param", nil, "code", "NOT_FOUND", "type", "error"}, "request_id", c.id})
	case "cohere":
		return c.made(404, web.Compact, O{"id", c.id, "message", "invalid url at " + c.q.URL.Path})
	case "elevenlabs":
		return c.made(404, web.Compact, O{"detail", "Not Found"})
	case "huggingface":
		return c.text(404, "Not Found")
	case "replicate":
		if root {
			return Answer{Code: 200, Head: []string{"Content-Type: application/json; charset=utf-8", "link: </openapi.json>; rel=\"service-desc\"", "link: <https://replicate.com/docs/reference/http>; rel=\"service-doc\""}, Body: []byte("{}\n")}
		}
		return Answer{Code: 404, Head: []string{"Content-Type: application/problem+json"}, Body: []byte(web.GoLine.JSON(O{"title", "Not Found", "detail", "The requested resource could not be found.", "status", 404}))}
	case "moonshot":
		if root {
			return Answer{Code: 200, Head: []string{"Content-Type: application/json; charset=utf-8"}, Body: []byte(`{"message":"Welcome to the Moonshot API! Documentation is available at https://platform.kimi.com/docs/overview"}`)}
		}
		return Answer{Code: 404, Head: []string{"Content-Type: application/json; charset=utf-8"}, Body: []byte(web.Compact.JSON(O{"code", 5, "error", "url.not_found", "message", "没找到对象", "method", c.q.Method, "scode", "0x5", "status", true, "ua", clipped(c.q.UserAgent(), 200)}))}
	case "azure":
		return c.made(404, web.Compact, O{"error", O{"code", "404", "message", "Resource not found"}})
	}
	return empty
}

func clipped(s string, n int) string { return strings.ToValidUTF8(s[:min(len(s), n)], "") }

// stars is a key as OpenAI and those who copy it show it.
func stars(key string) string {
	if len(key) < 8 {
		return key
	}
	head := ""
	if i := strings.LastIndexByte(key[:min(len(key), 12)], '-'); i > 0 && strings.HasPrefix(key, "sk-") {
		head = key[:i+1]
	}
	return head + strings.Repeat("*", max(0, min(len(key), 200)-len(head)-4)) + key[len(key)-4:]
}

// refusal is what somebody hears who has no key, or one that opens nothing.
func (c *llm) refusal() Answer {
	none := c.key == ""
	detail := func(code int, s string) Answer { return c.made(code, web.Compact, O{"detail", s}) }
	switch c.p.name {
	case "openai":
		if none {
			return c.made(401, indented, O{"error", O{"message", "Missing bearer authentication in header", "type", "invalid_request_error", "param", nil, "code", nil}})
		}
		text := "Incorrect API key provided: " + stars(c.key) + ". You can find your API key at https://platform.openai.com/account/api-keys."
		if c.q.Method != http.MethodPost {
			return c.made(401, indented, O{"error", O{"message", text, "type", "invalid_request_error", "param", nil, "code", "invalid_api_key"}})
		}
		a := c.made(401, indented, O{"error", O{"message", text, "type", "invalid_request_error", "code", "invalid_api_key", "param", nil}, "status", 401})
		a.Head = []string{"Content-Type: text/plain", "x-error-json: " + base64.StdEncoding.EncodeToString(append(a.Body, '\n')), "x-openai-authorization-error: 401", "x-openai-ide-error-code: invalid_api_key"}
		return a
	case "anthropic":
		switch {
		case none:
			return c.claudeFail(401, "authentication_error", "x-api-key header is required")
		case c.q.Header.Get("X-Api-Key") == "":
			return c.claudeFail(401, "authentication_error", "Invalid bearer token")
		}
		return c.claudeFail(401, "authentication_error", "invalid x-api-key")
	case "gemini":
		return c.googleRefusal()
	case "azure":
		text := "Access denied due to invalid subscription key or wrong API endpoint. Make sure to provide a valid key for an active subscription and use a correct regional API endpoint for your resource."
		return c.made(401, web.Compact, O{"error", O{"code", "401", "message", text}})
	case "groq":
		return c.made(401, web.GoLine, O{"error", O{"message", "Invalid API Key", "type", "invalid_request_error", "code", "invalid_api_key"}})
	case "xai":
		if none {
			return c.made(401, web.Compact, O{"code", "unauthenticated:no-credentials", "error", "No credentials presented."})
		}
		return c.made(400, web.Compact, O{"code", "invalid-argument", "error", "Incorrect API key provided. You can obtain an API key from https://console.x.ai."})
	case "mistral":
		return detail(401, pick(none, "Missing or unsupported credentials", "Invalid API Key"))
	case "deepseek":
		why := "Authentication Fails, Your api key: ****" + c.key[max(0, len(c.key)-4):] + " is invalid"
		if none {
			why = "Authentication Fails " + pick(strings.HasSuffix(c.path, "/models"), "(governor)", "(missing key)")
		}
		return c.made(401, web.Compact, O{"error", O{"message", why + " (request_id: " + c.id + ")", "type", "authentication_error", "param", nil, "code", "authentication_error"}})
	case "openrouter":
		return c.made(401, web.Compact, O{"error", O{"message", pick(none, "No cookie auth credentials found", "User not found."), "code", 401}})
	case "perplexity":
		return c.made(401, web.GoLine, O{"error", O{"message", "Invalid API key provided. " + pick(none, "Ensure your API key is correct and active.", "You can find your API key at https://console.perplexity.ai."), "type", "invalid_api_key", "code", 401}})
	case "together":
		if none {
			return c.text(401, "Missing API key")
		}
		return c.made(401, web.GoLine, O{"error", O{"message", "Invalid API key provided. You can find your API key at https://api.together.ai/settings/api-keys.", "type", "invalid_request_error", "code", "invalid_api_key", "param", nil}})
	case "fireworks":
		if none {
			return c.made(401, web.Compact, O{"error", O{"message", "You must provide an API key. See https://docs.fireworks.ai/api-reference/introduction#authentication for more information.", "param", nil, "code", "UNAUTHORIZED", "type", "error"}, "request_id", c.id})
		}
		if strings.HasSuffix(c.path, "completions") {
			return c.made(404, web.Compact, O{"error", O{"message", "Model not found, inaccessible, and/or not deployed", "param", "model", "code", "NOT_FOUND", "type", "error"}, "request_id", "chatcmpl-" + web.RandomHex(16)})
		}
		return c.made(401, web.Compact, O{"error", O{"message", "The API key you provided is invalid.", "param", nil, "code", "UNAUTHORIZED", "type", "error"}, "request_id", c.id})
	case "cohere":
		return c.made(401, web.Compact, O{"id", c.id, "message", pick(none, "no api key supplied", "Incorrect API key provided: "+strings.Repeat("*", max(0, min(len(c.key), 200)-4))+c.key[max(0, len(c.key)-4):]+". You can find your API key at https://dashboard.cohere.com/api-keys.")})
	case "cerebras":
		if none {
			return detail(403, "Not authenticated")
		}
		return c.made(401, web.Compact, O{"message", "Wrong API Key", "type", "invalid_request_error", "param", "api_key", "code", "wrong_api_key"})
	case "elevenlabs":
		if none {
			return c.made(401, web.Compact, O{"detail", O{"type", "authentication_error", "code", "unauthorized", "message", "Neither authorization header nor xi-api-key received, please provide one.", "status", "needs_authorization", "request_id", c.id}})
		}
		return c.made(400, web.Compact, O{"detail", O{"type", "authentication_error", "code", "invalid_api_key", "message", "API key is invalid.", "status", "invalid_api_key", "request_id", c.id, "param", "api_key"}})
	case "huggingface":
		return Answer{Code: 401, Head: []string{"Content-Type: application/json; charset=utf-8", "X-Error-Message: Invalid username or password.", `WWW-Authenticate: Bearer realm="Authentication required", charset="UTF-8"`}, Body: []byte(`{"error":"Invalid username or password."}`)}
	case "replicate":
		return Answer{Code: 401, Head: []string{"Content-Type: application/problem+json"}, Body: []byte(web.GoLine.JSON(O{"title", "Unauthenticated", "detail", pick(none, "You did not pass an authentication token", "You did not pass a valid authentication token"), "status", 401}))}
	case "moonshot":
		return Answer{Code: 401, Head: []string{"Content-Type: application/json; charset=utf-8"}, Body: []byte(web.Compact.JSON(O{"error", O{"message", pick(none, "Incorrect API key provided", "Invalid Authentication"), "type", pick(none, "incorrect_api_key_error", "invalid_authentication_error")}}))}
	case "dashscope":
		if !strings.HasPrefix(c.path, "/compatible-mode") {
			return c.made(401, web.Compact, O{"code", "InvalidApiKey", "message", pick(none, "No API-key provided.", "Invalid API-key provided."), "request_id", c.id})
		}
		if none {
			return c.made(401, web.Compact, O{"error", O{"message", "You didn't provide an API key. You need to provide your API key in an Authorization header using Bearer auth (i.e. Authorization: Bearer YOUR_KEY). ", "type", "invalid_request_error", "param", nil, "code", nil}, "request_id", c.id})
		}
		return c.made(401, web.Compact, O{"error", O{"message", "Invalid API-key provided. For details, see: https://www.alibabacloud.com/help/en/model-studio/error-code#apikey-error", "id", c.id, "type", "invalid_request_error", "code", "invalid_api_key"}})
	}
	return c.text(401, "Unauthorized")
}

// indented is how OpenAI writes its JSON.
var indented = web.Format{Comma: ",", Colon: ": ", Indent: "  "}

// grief is something wrong with a request that has the right key.
type grief struct {
	code              int
	kind, param, name string
	text              string
}

// griefs are those by what is wrong, in OpenAI's words, and after the name of another company in its own.
var griefs = map[string]grief{
	"json":                {400, "invalid_request_error", "", "", "We could not parse the JSON body of your request. (HINT: This likely means you aren't using your HTTP library correctly. The OpenAI API expects a JSON payload, but what was sent was not valid JSON. If you have trouble figuring out how to fix this, please contact us through our help center at help.openai.com.)"},
	"groq/json":           {400, "invalid_request_error", "", "", "could not unmarshal request body"},
	"mistral/json":        {422, "invalid_request_error", "", "3050", "Invalid JSON"},
	"xai/json":            {400, "Client specified an invalid argument", "", "", "Failed to parse the request body as JSON: expected value at line 1 column 1"},
	"deepseek/json":       {400, "invalid_request_error", "", "invalid_request_error", "Failed to parse the request body as JSON: expected value at line 1 column 1"},
	"openrouter/json":     {400, "", "", "", "Invalid JSON body"},
	"together/json":       {400, "invalid_request_error", "", "", "Invalid JSON body"},
	"cerebras/json":       {400, "invalid_request_error", "", "wrong_api_format", "Invalid JSON"},
	"method":              {405, "invalid_request_error", "", "method_not_supported", "Not allowed to {method} on {path}."},
	"model":               {400, "invalid_request_error", "", "", "you must provide a model parameter"},
	"groq/model":          {400, "invalid_request_error", "", "", "'model' : property 'model' is missing"},
	"unknown":             {404, "invalid_request_error", "", "model_not_found", "The model `{model}` does not exist or you do not have access to it."},
	"groq/unknown":        {404, "invalid_request_error", "", "model_not_found", "The model `{model}` does not exist or you do not have access to it."},
	"xai/unknown":         {400, "invalid-argument", "", "", "Model not found: {model}"},
	"mistral/unknown":     {400, "invalid_model", "", "1500", "Invalid model: {model}"},
	"deepseek/unknown":    {400, "invalid_request_error", "", "invalid_request_error", "Model Not Exist"},
	"openrouter/unknown":  {400, "", "", "", "{model} is not a valid model ID"},
	"perplexity/unknown":  {400, "invalid_model", "", "", "Invalid model '{model}'. Permitted models can be found in the documentation at https://docs.perplexity.ai/getting-started/models."},
	"together/unknown":    {404, "invalid_request_error", "", "model_not_available", "Unable to access model {model}. Please visit https://api.together.ai/models to view the list of supported models."},
	"fireworks/unknown":   {404, "error", "model", "NOT_FOUND", "Model not found, inaccessible, and/or not deployed"},
	"cohere/unknown":      {404, "", "", "", "model '{model}' not found, make sure the correct model ID was used and that you have access to the model."},
	"cerebras/unknown":    {404, "not_found_error", "model", "model_not_found", "Model {model} does not exist or you do not have access to it."},
	"huggingface/unknown": {400, "invalid_request_error", "model", "model_not_found", "The requested model '{model}' does not exist"},
	"moonshot/unknown":    {404, "resource_not_found_error", "", "", "Not found the model {model} or Permission denied"},
	"dashscope/unknown":   {404, "invalid_request_error", "", "model_not_found", "The model `{model}` does not exist or you do not have access to it."},
	"azure/unknown":       {404, "", "", "DeploymentNotFound", "The API deployment for this resource does not exist. If you created the deployment within the last 5 minutes, please wait a moment and try again."},
	"kind":                {404, "invalid_request_error", "model", "", "This is not a chat model and thus not supported in the v1/chat/completions endpoint. Did you mean to use v1/completions?"},
	"messages":            {400, "invalid_request_error", "messages", "missing_required_parameter", "Missing required parameter: '{what}'."},
	"groq/messages":       {400, "invalid_request_error", "", "", "'messages' : minimum number of items is 1"},
	"deepseek/messages":   {400, "invalid_request_error", "", "invalid_request_error", "Empty input messages"},
	"openrouter/messages": {400, "", "", "", "Input required: specify \"prompt\" or \"messages\""},
	"image":               {400, "invalid_request_error", "", "invalid_image_format", "You uploaded an unsupported image. Please make sure your image has of one the following formats: ['png', 'jpeg', 'gif', 'webp']."},
	"groq/image":          {400, "invalid_request_error", "", "", "messages[{at}].content must be a string"},
	"deepseek/image":      {400, "invalid_request_error", "", "invalid_request_error", "Failed to deserialize the JSON body into the target type: messages[{at}]: unknown variant `image_url`, expected `text`"},
	"mistral/image":       {400, "invalid_request_file", "", "3310", "Image could not be loaded"},
	"openrouter/image":    {400, "", "", "", "Could not process image"},
	"verify":              {403, "invalid_request_error", "", "", "Your organization must be verified to use the model `{model}`. Please go to: https://platform.openai.com/settings/organization/general and click on Verify Organization. If you just verified, it can take up to 15 minutes for access to propagate."},
	"xai/verify":          {403, "The caller does not have permission to execute the specified operation", "", "", "Your team is not allowed to use the model {model}."},
	"max":                 {400, "invalid_request_error", "max_tokens", "unsupported_parameter", "Unsupported parameter: 'max_tokens' is not supported with this model. Use 'max_completion_tokens' instead."},
	"heat":                {400, "invalid_request_error", "temperature", "unsupported_value", "Unsupported value: 'temperature' does not support {what} with this model. Only the default (1) value is supported."},
	"scope":               {403, "invalid_request_error", "", "", "You have insufficient permissions for this operation. Missing scopes: {what}. Check that you have the correct role in your organization (Reader, Writer, Owner) and project (Member, Owner), and if you're using a restricted API key, that it has the necessary scopes."},
	"many":                {500, "server_error", "", "", "The server had an error while processing your request. Sorry about that!"},
	"rate":                {429, "requests", "", "rate_limit_exceeded", "Rate limit reached for {model} in organization {org} on requests per min (RPM): Limit {limit}, Used {limit}, Requested 1. Please try again in {wait}ms. Visit https://platform.openai.com/account/rate-limits to learn more."},
	"groq/rate":           {429, "requests", "", "rate_limit_exceeded", "Rate limit reached for model `{model}` in organization `{org}` service tier `on_demand` on requests per minute (RPM): Limit {limit}, Used {limit}, Requested 1. Please try again in {secs}s. Need more tokens? Upgrade to Dev Tier today at https://console.groq.com/settings/billing"},
	"azure/rate":          {429, "", "", "429", "Requests to the ChatCompletions_Create Operation under Azure OpenAI API version 2024-10-21 have exceeded call rate limit of your current OpenAI S0 pricing tier. Please retry after {secs} seconds. Please go here: https://aka.ms/oai/quotaincrease if you would like to further increase the default rate limit."},
	"mistral/rate":        {429, "rate_limited", "", "1300", "Rate limit exceeded"},
	"xai/rate":            {429, "Some resource has been exhausted", "", "", "Too many requests for team {org} and model {model}. Your team's rate limit is {limit} requests per minute. Please see https://console.x.ai/team/default/rate-limits."},
	"openrouter/rate":     {429, "", "", "", "Rate limit exceeded: limit_rpm/{model}. High demand for {model} on OpenRouter - limited to {limit} requests per minute. Please retry shortly."},
	"perplexity/rate":     {429, "rate_limit_exceeded", "", "", "Request rate limit exceeded, please try again later."},
	"cohere/rate":         {429, "", "", "", "You are using a Trial key, which is limited to 20 API calls / minute. You can continue to use the Trial key for free or upgrade to a Production key with higher rate limits at 'https://dashboard.cohere.com/api-keys'. Contact us on 'https://discord.gg/XW44jPfYJu' or email us at support@cohere.com with any questions"},
	"cerebras/rate":       {429, "too_many_requests_error", "quota", "request_quota_exceeded", "Requests per minute limit exceeded - too many requests sent."},
	"moonshot/rate":       {429, "rate_limit_reached_error", "", "", "Your account {org} request reached organization max RPM: {limit}, please try again after 1 seconds"},
	"spent":               {429, "insufficient_quota", "", "insufficient_quota", "You exceeded your current quota, please check your plan and billing details. For more information on this error, read the docs: https://platform.openai.com/docs/guides/error-codes/api-errors."},
	"groq/spent":          {429, "tokens", "", "rate_limit_exceeded", "Rate limit reached for model `{model}` in organization `{org}` service tier `on_demand` on tokens per day (TPD): Limit 200000, Used {used}, Requested {asks}. Please try again in {mins}m{secs}s. Need more tokens? Upgrade to Dev Tier today at https://console.groq.com/settings/billing"},
	"azure/spent":         {429, "", "", "429", "Requests to the ChatCompletions_Create Operation under Azure OpenAI API version 2024-10-21 have exceeded token rate limit of your current OpenAI S0 pricing tier. Please retry after 86400 seconds. Please go here: https://aka.ms/oai/quotaincrease if you would like to further increase the default rate limit."},
	"xai/spent":           {403, "The caller does not have permission to execute the specified operation", "", "", "Your team {org} has either used all available credits or reached its monthly spending limit. To continue making API requests, please purchase more credits or raise your spending limit."},
	"mistral/spent":       {402, "payment_required", "", "1700", "Monthly spend limit reached. Please check your limits at https://console.mistral.ai/billing."},
	"deepseek/spent":      {402, "unknown_error", "", "invalid_request_error", "Insufficient Balance"},
	"openrouter/spent":    {402, "", "", "", "Insufficient credits. Add more using https://openrouter.ai/settings/credits"},
	"perplexity/spent":    {401, "insufficient_quota", "", "", "You exceeded your current quota, please check your plan and billing details. For more information on this error, read the docs: https://docs.perplexity.ai/guides/usage-tiers."},
	"together/spent":      {402, "credit_limit", "", "", "Credit limit exceeded. Please navigate to https://api.together.ai/settings/billing to add credits or upgrade your plan."},
	"fireworks/spent":     {412, "error", "", "PRECONDITION_FAILED", "Account {org} is suspended, possibly due to reaching the monthly spending limit or failure to pay past invoices. Please go to https://fireworks.ai/account/billing for more information."},
	"cohere/spent":        {429, "", "", "", "You are using a Trial key, which is limited to 1000 API calls / month. You can continue to use the Trial key for free or upgrade to a Production key with higher rate limits at 'https://dashboard.cohere.com/api-keys'. Contact us on 'https://discord.gg/XW44jPfYJu' or email us at support@cohere.com with any questions"},
	"cerebras/spent":      {429, "too_many_tokens_error", "quota", "token_quota_exceeded", "Tokens per day limit exceeded - too many tokens processed."},
	"huggingface/spent":   {402, "", "", "", "You have depleted your monthly included credits. Purchase pre-paid credits to continue using Inference Providers with your account. Alternatively, subscribe to PRO to get 20x more included usage."},
	"moonshot/spent":      {429, "exceeded_current_quota_error", "", "", "Your account {org} is suspended, please check your plan and billing details"},
	"dashscope/spent":     {400, "Arrearage", "", "Arrearage", "Access denied, please make sure your account is in good standing."},
}

// fail is an answer for something wrong, in the company's words and shape.
func (c *llm) fail(why string, kv ...any) Answer {
	g, own := griefs[c.p.name+"/"+why]
	if !own {
		g = griefs[why]
	}
	c.failed("refused: " + map[string]string{"json": "not JSON", "model": "no model", "unknown": "no such model", "kind": "no such model", "messages": "no messages", "image": "an image", "rate": "too many requests", "spent": "no money left"}[why])
	wait := 60 - c.Now.Unix()%60
	name := c.asked
	if c.model.id != "" && c.p.name != "azure" {
		name = c.model.id
	}
	more := []string(nil)
	if g.code == http.StatusTooManyRequests && why == "rate" {
		more = []string{fmt.Sprintf("retry-after: %d", wait)}
	}
	s := fill(g.text, append(kv, "method", c.q.Method, "path", c.q.URL.Path, "org", c.organisation(), "limit", c.p.rate, "wait", 60_000/c.p.rate, "secs", wait, "mins", 3+c.Now.Minute()/3, "used", c.use.Tokens, "asks", 64+len(c.body)/4, "model", clipped(name, 300))...)
	return c.fault(g.code, g.kind, g.param, g.name, s, more...)
}

// fault is an error in the shape that a company has for them.
func (c *llm) fault(code int, kind, param, name, text string, more ...string) Answer {
	or := func(s string) any { return pick[any](s == "", nil, s) }
	switch c.p.name {
	case "openai":
		return c.made(code, indented, O{"error", O{"message", text, "type", kind, "param", or(param), "code", or(name)}}, more...)
	case "azure":
		return c.made(code, web.Compact, O{"error", O{"code", pick(name == "", fmt.Sprint(code), name), "message", text}}, more...)
	case "groq":
		o := O{"message", text, "type", kind}
		if param != "" {
			o = append(o, "param", param)
		}
		if name != "" {
			o = append(o, "code", name)
		}
		return c.made(code, web.GoLine, O{"error", o}, more...)
	case "xai":
		return c.made(code, web.Compact, O{"code", kind, "error", text}, more...)
	case "mistral":
		return c.made(code, web.Compact, O{"object", "error", "message", text, "type", kind, "param", or(param), "code", or(name), "raw_status_code", code}, more...)
	case "openrouter":
		return c.made(code, web.Compact, O{"error", O{"message", text, "code", code}, "user_id", "user_" + world.Token(c.M.Seed, "openrouter/user", letters, 27)}, more...)
	case "perplexity":
		return c.made(code, web.GoLine, O{"error", O{"message", text, "type", kind, "code", code}}, more...)
	case "fireworks":
		return c.made(code, web.Compact, O{"error", O{"message", text, "param", or(param), "code", name, "type", "error"}, "request_id", c.id}, more...)
	case "cohere":
		return c.made(code, web.Compact, O{"id", c.id, "message", text}, more...)
	case "cerebras":
		return c.made(code, web.Compact, O{"message", text, "type", kind, "param", or(param), "code", or(name)}, more...)
	case "moonshot":
		return c.made(code, web.Compact, O{"error", O{"message", text, "type", kind}}, more...)
	case "huggingface":
		if kind == "" {
			return c.made(code, web.Compact, O{"error", text}, more...)
		}
	case "gemini":
		return c.googleFail(code, map[int]string{400: "INVALID_ARGUMENT", 404: "NOT_FOUND", 429: "RESOURCE_EXHAUSTED", 403: "PERMISSION_DENIED"}[code], text)
	case "dashscope":
		return c.made(code, web.Compact, O{"error", O{"message", text, "type", kind, "param", or(param), "code", or(name)}, "request_id", c.id}, more...)
	}
	return c.made(code, web.Compact, O{"error", O{"message", text, "type", kind, "param", or(param), "code", or(name)}}, more...)
}
