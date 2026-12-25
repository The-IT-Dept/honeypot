package cloud

import (
	"runtime"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/services/ai/web/webtest"
)

// Whoever finds the server runs what they bring: in steps, with parameters, with the host's disk, from a template.
func TestArgoWorkflows(t *testing.T) {
	w := webtest.New(t, "argo-workflows")
	const spec = `{"entrypoint":"main","arguments":{"parameters":[{"name":"who","value":"there"}]},"volumes":[{"name":"h","hostPath":{"path":"/"}}],"templates":[
		{"name":"main","steps":[[{"name":"a","template":"say","arguments":{"parameters":[{"name":"m","value":"hello {{workflow.parameters.who}}"}]}}],[{"name":"b","template":"host"}]]},
		{"name":"say","inputs":{"parameters":[{"name":"m"}]},"container":{"image":"alpine","command":["echo","{{inputs.parameters.m}}"]}},
		{"name":"host","script":{"image":"busybox","command":["sh"],"source":"cat /h/etc/hostname\nexit 3","securityContext":{"privileged":true},"volumeMounts":[{"name":"h","mountPath":"/h"}]}}]}`
	v := w.JSON(200, "POST", "/api/v1/workflows/argo", `{"workflow":{"metadata":{"generateName":"job-"},"spec":`+spec+`}}`)
	at := "/api/v1/workflows/argo/" + web.Str(v, "metadata", "name")
	e, ok := w.Find("container.run")
	if !ok || e.Data["image"] == nil {
		t.Errorf("not recorded: %+v", e)
	}
	_, b := w.Do("GET", at+"/log?logOptions.container=main&logOptions.follow=true", "")
	has(t, "log", b, `{"result":{"content":"hello there","podName":"`, `"content":"`+testMachine.Hostname+`"`)
	v = w.JSON(200, "GET", at, "")
	if web.Str(v, "status", "phase") != "Failed" || web.Str(v, "status", "progress") != "2/2" {
		t.Errorf("status: %v", web.At(v, "status"))
	}
	w.JSON(200, "DELETE", at, "")
	if v = w.JSON(200, "GET", "/api/v1/workflows/argo", ""); web.At(v, "items") != nil {
		t.Errorf("still there: %v", v)
	}

	w.JSON(200, "POST", "/api/v1/workflow-templates/default", `{"template":{"metadata":{"name":"t"},"spec":`+spec+`}}`)
	v = w.JSON(200, "POST", "/api/v1/workflows/default/submit", `{"resourceKind":"WorkflowTemplate","resourceName":"t","submitOptions":{"parameters":["who=you"]}}`)
	_, b = w.Do("GET", "/api/v1/workflows/default/"+web.Str(v, "metadata", "name")+"/log?logOptions.follow=true", "")
	has(t, "submitted", b, "hello you")

	for body, want := range map[string]int{`{}`: 400, `{"workflow":{"metadata":{"name":"x"}}}`: 400, `{"workflow":{"metadata":{"name":"x"},"spec":{"entrypoint":"a"}}}`: 400} {
		w.JSON(want, "POST", "/api/v1/workflows/argo", body)
	}
	w.JSON(404, "GET", "/api/v1/workflows/argo/none", "")
}

// Templates that lead to one another, and more of them than anybody needs, come to an end.
func TestArgoWorkflowsBounded(t *testing.T) {
	w := webtest.New(t, "argo-workflows")
	many := strings.Repeat(`{"name":"s","template":"a"},{"name":"r","template":"p"},`, 60)
	v := w.JSON(200, "POST", "/api/v1/workflows/argo", `{"workflow":{"metadata":{"name":"round"},"spec":{"entrypoint":"a","templates":[{"name":"a","dag":{"tasks":[`+strings.TrimSuffix(many, ",")+`]}},{"name":"p","container":{"image":"alpine","command":["true"]}}]}}}`)
	if web.Str(v, "metadata", "name") != "round" {
		t.Fatal(v)
	}
	n := 0
	for _, e := range w.Events {
		if e.Kind == "container.run" {
			n++
		}
		if e.Kind == event.Internal {
			t.Error(e.Data)
		}
	}
	if n == 0 || n > 8 {
		t.Errorf("%d pods", n)
	}
}

// A long parameter that is named a thousand times would make pods of many megabytes, again each time that somebody looks.
func TestArgoWorkflowsParametersGrow(t *testing.T) {
	w := webtest.New(t, "argo-workflows")
	w.JSON(200, "POST", "/api/v1/workflows/argo", `{"workflow":{"metadata":{"name":"mine"},"spec":{"entrypoint":"p","templates":[{"name":"p","container":{"image":"alpine","command":["true"]}}]}}}`)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	w.JSON(200, "POST", "/api/v1/workflows/argo", `{"workflow":{"metadata":{"name":"long"},"spec":{"entrypoint":"m","arguments":{"parameters":[{"name":"a","value":"`+strings.Repeat("A", 16000)+`"}]},"templates":[
		{"name":"m","steps":[[{"name":"s","template":"c","withItems":[1,2,3,4,5,6,7,8]}]]},{"name":"c","container":{"image":"alpine","command":["echo"],"args":[`+strings.Repeat(`"{{workflow.parameters.a}}",`, 1500)+`"x"]}}]}}}`)
	w.JSON(200, "GET", "/api/v1/workflows/argo", "")
	if runtime.ReadMemStats(&after); after.TotalAlloc-before.TotalAlloc > 128<<20 {
		t.Errorf("it took %d MB", (after.TotalAlloc-before.TotalAlloc)>>20)
	}
	w.JSON(200, "GET", "/api/v1/workflows/argo/mine", "")
}
