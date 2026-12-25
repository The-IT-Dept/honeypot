package accounts

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"
)

// Every address that any of the companies knows is asked for at each of them, with each method and with bodies in every
// shape and of the wrong kinds, by somebody with the right key: there is an answer, and it is a whole one.
func TestEveryAddressAtEverySeller(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	tails := strings.Fields("/ // /models /models/ /models/x /models/x/y /models/%00 /models/: /chat/completions /completions /responses /embeddings /images/generations /audio/speech /moderations /me /files /usage /organization/costs /messages /messages/count_tokens /messages/batches /messages/batches/x /chat /embed /check-api-key /key /credits /auth/key /account /predictions /predictions/x /models/a/b/predictions /user /user/subscription /voices /text-to-speech/x /speech-to-text /users/me/balance /api-key /openai/models /openai/chat/completions /files/x /cachedContents")
	bases := strings.Fields("- /v1 /v2 /beta /v1beta /v1alpha /api/v1 /openai /openai/v1 /openai/deployments/gpt-4o /openai/deployments/ /inference/v1 /compatibility/v1 /compatible-mode/v1 /anthropic /anthropic/v1 /v1beta/openai /models")
	for name, m := range holders(t) {
		v, _ := visitor(m)
		p := &providers[slices.IndexFunc(providers, func(p provider) bool { return p.name == name })]
		model := ""
		for _, w := range offers()[name] {
			if w.kind == "" && w.ends.IsZero() {
				model = w.id
				break
			}
		}
		odd := []string{"null", "0", "-1", "1e400", `""`, `"x"`, "[]", "[null]", "{}", `[[[{}]]]`, `{"type":"x"}`, `[{"role":"user","content":"hi"}]`, `[{"role":"user","content":[{"type":"text","text":"hi"},null,7]}]`, `[{"name":"f","input_schema":null}]`, `[{"type":"function","function":{"name":"f","parameters":{"type":"object","properties":{"a":7}}}}]`, "true", `[{"parts":[{"text":"hi"}]}]`, `[{"functionDeclarations":[{"name":"f"}]}]`}
		keys := strings.Fields("messages prompt input contents system instructions tools tool_choice stream stream_options max_tokens max_output_tokens stop stop_sequences temperature thinking generationConfig systemInstruction response_format dimensions encoding_format texts requests content message chat_history parameters text version metadata")
		do := func(method, path, body string, head ...string) {
			defer func() {
				if e := recover(); e != nil {
					t.Errorf("%s %s%s %.300s: %v", method, name, path, body, e)
				}
			}()
			v.Now = v.Now.Add(time.Minute)
			v.Save("models/"+name, llmUse{}) // the money must not end before the questions
			a := v.asks(p, v.keyFor(name), method, path, body, head...)
			if a.Code < 200 || a.Code > 599 {
				t.Errorf("%s %s%s %.300s: %d", method, name, path, body, a.Code)
			}
			for _, l := range a.Head {
				if strings.ContainsAny(l, "\r\n") {
					t.Errorf("%s%s: a line of the head has two: %q", name, path, l)
				}
			}
		}
		for _, b := range bases {
			for _, s := range tails {
				path := strings.TrimPrefix(b, "-") + s
				if strings.Contains(path, "%") {
					continue
				}
				for _, method := range []string{"GET", "HEAD", "DELETE", "POST"} {
					do(method, path+"?limit=2&after_id=x&pageToken=Ch-5&pageSize=1", "")
				}
				for range 12 {
					l := []string{fmt.Sprintf("%q:%q", "model", model)}
					for _, k := range keys {
						if r.IntN(4) == 0 {
							l = append(l, fmt.Sprintf("%q:%s", k, odd[r.IntN(len(odd))]))
						}
					}
					if r.IntN(2) == 0 {
						l = append(l, `"messages":[{"role":"user","content":"hi"}],"max_tokens":20`)
					}
					do("POST", path, "{"+strings.Join(l, ",")+"}", "Prefer", "wait", "X-Dashscope-Sse", pick(r.IntN(2) == 0, "enable", ""))
				}
			}
		}
	}
}
