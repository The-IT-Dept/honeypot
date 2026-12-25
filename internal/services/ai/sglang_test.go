package ai

import (
	"fmt"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/services/ai/web/webtest"
	"github.com/the-it-dept/honeypot/internal/world"
)

func TestSGLangAnswersInItsOwnWords(t *testing.T) {
	c := webtest.New(t, "sglang")
	m := world.SideModel(c.Deps.Machine)
	if v := c.JSON(200, "GET", "/get_model_info", ""); web.Str(v, "model_path") != m || !web.Bool(v, "is_generation") {
		t.Errorf("%v", v)
	}
	if v := c.JSON(200, "GET", "/get_server_info", ""); web.Str(v, "version") != sglangVersion || web.Str(v, "model_path") != m || len(v.(map[string]any)) < 200 {
		t.Errorf("%v", v)
	}
	_, body := c.Do("GET", "/metrics", "")
	has(t, body, "sglang:num_running_reqs{", "sglang:prompt_tokens_total{")
	_, body = c.Do("POST", "/v1/chat/completions", `{"model":"any","messages":[{"role":"user","content":"Say hi."}],"max_tokens":20}`)
	if has(t, body, `"reasoning_content":null`, `"matched_stop":`, `"metadata":{"weight_version":"default"}`, `"reasoning_tokens":0`); strings.Contains(body, "service_tier") || strings.Contains(body, "chatcmpl") {
		t.Error(body)
	}
	_, body = c.Do("POST", "/v1/chat/completions", `{"model":"any","messages":[{"role":"user","content":"Say hi."}],"stream":true}`)
	has(t, body, `"object":"chat.completion.chunk"`, `"matched_stop":151645`, "data: [DONE]")
	v := c.JSON(200, "POST", "/generate", `{"text":"The capital of France is","sampling_params":{"max_new_tokens":8}}`)
	if web.Str(v, "text") == "" || web.Str(v, "meta_info", "finish_reason", "type") == "" {
		t.Errorf("%v", v)
	}
	if e, _ := c.Find(event.Prompt); !strings.Contains(e.Command, "The capital of France is") {
		t.Errorf("%+v", e)
	}
}

// The body is what pickle.dumps gives for an object whose __reduce__ is (os.system, ("id > /tmp/w",)).
func TestSGLangUnpacksWhatItIsSent(t *testing.T) {
	c := webtest.New(t, "sglang")
	c.Do("POST", "/update_weights_from_tensor", `{"serialized_named_tensors":["gASVJgAAAAAAAACMBXBvc2l4lIwGc3lzdGVtlJOUjAtpZCA+IC90bXAvd5SFlFKULg=="],"load_format":null,"flush_cache":true}`)
	if !c.Ran("id > /tmp/w") {
		t.Errorf("%+v", c.Events)
	}
	if v := c.JSON(200, "POST", "/update_weights_from_tensor", `{"serialized_named_tensors":["gARdlC4="]}`); web.Str(v, "message") != "Success" {
		t.Errorf("%v", v)
	}
}

func TestLMDeployLoadsThePictureThatAQuestionNames(t *testing.T) {
	c := webtest.New(t, "lmdeploy")
	m := web.Str(c.JSON(200, "GET", "/v1/models", ""), "data", "0", "id")
	ask := func(url string) string {
		_, body := c.Do("POST", "/v1/chat/completions", fmt.Sprintf(`{"model":%q,"messages":[{"role":"user","content":[{"type":"text","text":"what is this?"},{"type":"image_url","image_url":{"url":%q}}]}],"max_tokens":60}`, m, url))
		return body
	}
	has(t, ask("http://192.0.2.4:6379/"), `"finish_reason":"stop"`, "black", `"gen_tokens":null`)
	if !c.Ran("http://192.0.2.4:6379/") {
		t.Errorf("%+v", c.Events)
	}
	ask("/etc/passwd")
	if e, _ := c.Find(event.Command); !strings.Contains(e.Command, "open picture /etc/passwd") {
		t.Errorf("%+v", e)
	}
	c.JSON(404, "POST", "/v1/chat/completions", `{"model":"other","messages":[{"role":"user","content":"hi"}]}`)
	has(t, fmt.Sprint(c.JSON(400, "GET", "/terminate", "")), "can not be terminated")
	_, body := c.Do("GET", "/openapi.json", "")
	has(t, body, "Chat Completions V1", "available_models_v1_models_get")
}
