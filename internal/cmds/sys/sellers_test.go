package sys

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/testkit/raced"
	"github.com/the-it-dept/honeypot/internal/world"
)

// The companies that sell models are there for every client, at one address and with one certificate.
func TestSellersOfModels(t *testing.T) {
	b := newSeat(t)
	open, claude := world.OpenAIKey(b.d.Machine), world.AnthropicKey(b.d.Machine)
	const theirs = "sk-made-up-0123456789abcdefghij"
	b.has("getent ahosts api.x.ai; dig +short api.x.ai", "104.18.18.80    STREAM api.x.ai", "\n104.18.18.80\n104.18.19.80\n")
	b.has("curl -v https://api.x.ai/v1/models 2>&1", "Connected to api.x.ai (104.18.18.80) port 443", "subject: CN=x.ai", "issuer: C=US; O=Google Trust Services; CN=WE1", "* IPv4: 104.18.18.80, 104.18.19.80", "* ALPN: server accepted h2", "* [HTTP/2] [1] [:path: /v1/models]", "> GET /v1/models HTTP/2\n", "< HTTP/2 401 \n< date: ", "< cf-ray: ", "No credentials presented.")
	b.has("echo | openssl s_client -connect api.deepseek.com:443 -servername api.deepseek.com 2>&1", "s:CN = *.deepseek.com", "Amazon RSA 2048 S24", "a:PKEY: rsaEncryption, 2048 (bit); sigalg: RSA-SHA256", "depth=2 C = US, O = Amazon, CN = Amazon Root CA 1\n", "Verify return code: 0 (ok)")
	b.has("curl -s --http1.1 -o /dev/null -D - -w '%{http_version}' https://api.x.ai/v1/models", "HTTP/1.1 401 Unauthorized\r\n", "1.1")
	b.has("curl -s -o /dev/null -w '%{http_version}' https://api.x.ai/v1/models", "2")
	b.has("curl -s -o /dev/null -w '%{http_version}' https://huggingface.co/api/whoami-v2", "2")
	b.has("curl -s -o /dev/null -w '%{http_version}' https://sts.amazonaws.com/", "1.1")
	b.lacks("echo | openssl s_client -quiet -connect api.x.ai:443 2>/dev/null", "400 Bad Request")
	b.has("curl -sv --resolve api.x.ai:443:192.0.2.9 https://api.x.ai/ -o /dev/null -w '%{remote_ip} %{http_code}' 2>&1", "* Added api.x.ai:443:192.0.2.9 to DNS cache", "Trying 192.0.2.9:443", "192.0.2.9 421")
	b.has("curl -s --connect-to ::api.groq.com: https://api.x.ai/ -w '%{remote_ip}'", "104.18.38.236")
	b.has("curl -sI http://api.openai.com/v1/models", "HTTP/1.1 301 Moved Permanently", "Location: https://api.openai.com/v1/models")
	b.has("curl -s https://team-of-somebody.openai.azure.com/openai/models?api-version=2024-10-21 -H 'api-key: "+theirs+"'", "Access denied due to invalid subscription key")
	b.has("cd /tmp; curl -sf -D h https://api.groq.com/openai/v1/models; echo $?; cat h", "22\n", "HTTP/2 401 ", "x-groq-region: ")
	b.has("wget -qO- --header='Authorization: Bearer "+open+"' https://api.openai.com/v1/models", `"id": "gpt-6-luna"`)
	b.has(`printf 'GET /v1/models HTTP/1.1\r\nHost: api.mistral.ai\r\nAuthorization: Bearer x\r\nConnection: close\r\n\r\n' | openssl s_client -quiet -connect api.mistral.ai:443 2>/dev/null`, `{"detail":"Invalid API Key"}`)
	b.has(`curl -sN https://api.anthropic.com/v1/messages -H 'x-api-key: `+claude+`' -H 'anthropic-version: 2023-06-01' -d '{"model":"claude-opus-5-6","max_tokens":50,"stream":true,"messages":[{"role":"user","content":"Say hello"}]}'`, "event: message_start\n", "event: message_stop\n")
	b.has(`curl -s https://api.openai.com/v1/chat/completions -H 'Authorization: Bearer `+theirs+`' -d '{"model":"gpt-6-luna","messages":[{"role":"user","content":"What is on the menu?"}]}'`, "Incorrect API key provided")
	b.stop()
	found := false
	for _, e := range b.mem.Events() {
		if e.Kind == event.Prompt && e.Command == "What is on the menu?" {
			found = e.Data["outcome"] == "refused: not a key"
		}
		if e.Kind == event.Command || e.Kind == event.Download { // which have the line as it was typed
			continue
		}
		if s, _ := json.Marshal(e); strings.Contains(string(s), theirs) {
			t.Errorf("the key is in the log: %s", s)
		}
	}
	if !found {
		t.Error("what was asked with a key of somebody's is not in the log")
	}
}

// The clients for Python get the same.
func TestSellersOfModelsInPython(t *testing.T) {
	b := newSeat(t)
	b.run("pip install --break-system-packages openai anthropic httpx")
	b.has("cat > /tmp/a.py <<'E'\n"+`import anthropic, httpx, openai, requests, urllib.request
c = anthropic.Anthropic(api_key="`+world.AnthropicKey(b.d.Machine)+`")
ask = dict(model="claude-sonnet-5-6", max_tokens=60, messages=[{"role": "user", "content": "What is 2+2?"}])
print("one", c.messages.create(**ask).content[0].type)
with c.messages.stream(**ask) as s:
    print("two", len("".join(s.text_stream)) > 0, s.get_final_message().stop_reason)
print("three", c.models.list().data[0].id)
try:
    anthropic.Anthropic(api_key="x").models.list()
except anthropic.AuthenticationError as e:
    print("four", e.status_code)
r = httpx.get("https://api.groq.com/openai/v1/models", headers={"Authorization": "Bearer x"})
print("five", r, r.json()["error"]["code"])
o = openai.OpenAI(api_key="`+world.OpenAIKey(b.d.Machine)+`")
print("six", len(o.responses.create(model="gpt-6-luna", input="What is 2+2?").output_text) > 0)
print("seven", requests.get("https://api.mistral.ai/v1/models").json())
try:
    urllib.request.urlopen("https://api.deepseek.com/user/balance")
except Exception as e:
    print("eight", e)
`+"E\npython3 /tmp/a.py", "one text\n", "two True end_turn\n", "three claude-opus-5-6\n", "four 401\n", "five <Response [401 Unauthorized]> invalid_api_key\n", "six True\n", "seven {'detail': 'Missing or unsupported credentials'}\n", "eight HTTP Error 401: Unauthorized\n")
}

// A model takes its time, and whoever does not have that much is told so.
func TestAModelTakesTime(t *testing.T) {
	quick := pause
	t.Cleanup(func() { pause = quick })
	b := newSeat(t)
	pause = func(ctx context.Context, p *shell.Proc, d time.Duration) bool { return p.Sleep(ctx, d) }
	ask := `https://api.anthropic.com/v1/messages -H 'x-api-key: ` + world.AnthropicKey(b.d.Machine) + `' -H 'anthropic-version: 2023-06-01' -d '{"model":"claude-opus-5-6","max_tokens":9,"messages":[{"role":"user","content":"Say hello"}]}'`
	start := time.Now()
	b.has("curl -s -w '%{http_code}' -o /dev/null "+ask, "200")
	if d := time.Since(start); d < 300*time.Millisecond || d > raced.Limit(8*time.Second) {
		t.Errorf("it took %v", d)
	}
	b.has("curl -sS -m 0.3 "+ask+"; echo $?", "curl: (28) Operation timed out after 3", " milliseconds with 0 bytes received", "28\n")
}

// A prompt may be longer than what curl holds of a file that it sends elsewhere.
func TestALongPromptArrives(t *testing.T) {
	b := newSeat(t)
	b.has(`(printf '{"model":"claude-opus-5-6","max_tokens":9,"messages":[{"role":"user","content":"Say hello '; head -c 1500000 /dev/zero | tr '\0' a; printf '"}]}') > /tmp/q
for w in "curl -s -d @/tmp/q" "wget -qO- --post-file=/tmp/q"; do $w --header='x-api-key: `+world.AnthropicKey(b.d.Machine)+`' --header='anthropic-version: 2023-06-01' https://api.anthropic.com/v1/messages; echo; done`, `"input_tokens":3750`, "max_tokens")
}

// Whoever tries many keys at once is not turned away at the door: that would not be the company's doing.
func TestManyAskAtOnce(t *testing.T) {
	b := newSeat(t)
	out := b.run(`for i in $(seq 1 150); do curl -s -o /dev/null -w '%{http_code}\n' https://api.openai.com/v1/models -H "Authorization: Bearer sk-$i" & done; wait`)
	if n := strings.Count(out, "401\n"); n < 140 || strings.Contains(out, "000") {
		t.Errorf("%d of 150 have an answer: %s", n, out)
	}
}
