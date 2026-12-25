package ai

import (
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/ai/web/webtest"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

// samples reads a metrics page.
func samples(t *testing.T, page string) map[string]float64 {
	t.Helper()
	l := map[string]float64{}
	for line := range strings.Lines(page) {
		if line = strings.TrimSpace(line); line == "" || line[0] == '#' {
			continue
		}
		at := strings.LastIndexByte(line, ' ')
		v, err := strconv.ParseFloat(line[at+1:], 64)
		if err != nil {
			t.Fatalf("%q: %v", line, err)
		}
		if _, twice := l[line[:at]]; twice {
			t.Fatalf("%q comes twice", line)
		}
		l[line[:at]] = v
	}
	return l
}

// TestVLLMMetrics reads the page twice: what a real server counts goes up, buckets hold what the smaller ones do, and
// the parts add up to the whole.
func TestVLLMMetrics(t *testing.T) {
	c := webtest.New(t, "vllm")
	_, page := c.Do("GET", "/metrics", "") //nolint:bodyclose // Do has closed it
	first := samples(t, page)
	time.Sleep(1100 * time.Millisecond)
	_, page = c.Do("GET", "/metrics", "") //nolint:bodyclose // Do has closed it
	second := samples(t, page)
	grew, last, family := 0, 0.0, ""
	for line := range strings.Lines(page) {
		k, _, _ := strings.Cut(strings.TrimSpace(line), "} ")
		k += "}"
		if name, _, ok := strings.Cut(k, "_bucket{"); ok {
			if name != family || strings.Contains(k, `le="0.1"`) && strings.Contains(k, "handler") {
				family, last = name, 0
			}
			if second[k] < last {
				t.Errorf("%s holds %v, the bucket before it %v", k, second[k], last)
			}
			last = second[k]
		}
	}
	for k, v := range second {
		if strings.Contains(k, "_total{") || strings.Contains(k, "_count") || strings.Contains(k, "_sum") || strings.Contains(k, "_bucket{") {
			if v < first[k] {
				t.Errorf("%s went from %v to %v", k, first[k], v)
			}
			if v > first[k] {
				grew++
			}
		}
	}
	if grew < 40 {
		t.Errorf("%d numbers grew in a second", grew)
	}
	served := box.JobOf(c.Deps, netip.MustParseAddr("198.51.100.7"), time.Now()).Served
	l := `{engine="0",model_name="` + served + `"}`
	if a, b := second["vllm:request_prompt_tokens_sum"+l], second["vllm:prompt_tokens_total"+l]; a == 0 || a != b {
		t.Errorf("prompts have %v tokens, or %v", a, b)
	}
	if a, b := second["vllm:request_prompt_tokens_count"+l], second["vllm:e2e_request_latency_seconds_count"+l]; a == 0 || a != b {
		t.Errorf("%v requests, or %v", a, b)
	}
}

// TestOllamaTimesItsEmbeddings asks for the same text again and again: no time comes twice, and only the first request
// waits for the model.
func TestOllamaTimesItsEmbeddings(t *testing.T) {
	c := webtest.New(t, "ollama")
	model := ""
	for _, w := range ollamaModels(c.Deps.Machine) {
		if w.Embeds {
			model = w.Name
		}
	}
	if model == "" {
		model = "bge-m3:latest"
		c.JSON(200, "POST", "/api/pull", `{"model":"bge-m3:latest","stream":false}`)
	}
	seen := map[any]bool{}
	for i := range 6 {
		a := c.JSON(200, "POST", "/api/embed", `{"model":"`+model+`","input":"hello"}`).(map[string]any)
		total, load := a["total_duration"].(float64), a["load_duration"].(float64)
		if seen[total] || seen[load] || total <= load {
			t.Errorf("request %d took %v, %v of it to load", i, total, load)
		}
		if cold := load > 1e8; cold != (i == 0) {
			t.Errorf("request %d waited %v for the model", i, load)
		}
		seen[total], seen[load] = true, true
	}
}
