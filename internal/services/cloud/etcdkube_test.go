package cloud_test

import (
	"encoding/base64"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/services/ai/web/webtest"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

// What is written to etcd is in the cluster, whatever the API server would have said to it, and what is deleted is not.
func TestEtcdIsTheCluster(t *testing.T) {
	api := webtest.New(t, "kube-apiserver")
	db := webtest.With(t, "etcd", api.Deps)
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	put := func(k, v string) { db.JSON(200, "POST", "/v3/kv/put", `{"key":"`+b64(k)+`","value":"`+b64(v)+`"}`) }

	const pod = "/api/v1/namespaces/default/pods/probe"
	api.JSON(404, "GET", pod, "")
	put("/registry/pods/default/probe", `{"kind":"Pod","apiVersion":"v1","metadata":{"name":"probe","namespace":"default"},"spec":{"containers":[{"name":"c","image":"busybox","command":["sleep","99"]}]}}`)
	if v := api.JSON(200, "GET", pod, ""); web.Str(v, "spec", "containers", "0", "image") != "busybox" {
		t.Errorf("%v", v)
	}
	got := db.JSON(200, "POST", "/v3/kv/range", `{"key":"`+b64("/registry/pods/default/probe")+`"}`)
	raw, _ := base64.StdEncoding.DecodeString(web.Str(got, "kvs", "0", "value"))
	if !strings.HasPrefix(string(raw), "k8s\x00") {
		t.Errorf("kept as %.40q", raw)
	}
	put("/registry/configmaps/default/copy", string(raw)) // not one that could be read
	api.JSON(404, "GET", "/api/v1/namespaces/default/configmaps/copy", "")
	db.JSON(200, "POST", "/v3/kv/deleterange", `{"key":"`+b64("/registry/pods/default/probe")+`"}`)
	api.JSON(404, "GET", pod, "")

	begun := time.Now()
	db.JSON(200, "POST", "/v3/kv/deleterange", `{"key":"AA==","range_end":"AA=="}`)
	t.Log(time.Since(begun))
	if v := db.JSON(200, "POST", "/v3/kv/range", `{"key":"AA==","range_end":"AA=="}`); web.Str(v, "count") != "" {
		t.Errorf("%s are left", web.Str(v, "count"))
	}
}

// Two values of one length that were written in one second, by one visitor and by another, are two values.
func TestEtcdKeepsThemApart(t *testing.T) {
	db := webtest.New(t, "etcd")
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	files := box.Home(db.Deps).Homes.For(shell.HomeKey(netip.MustParseAddr("127.0.0.1")))
	at := time.Now().Unix()
	for _, v := range []string{"first", "other"} {
		box.ChangeCluster(files, func(c *box.Cluster) {
			c.Made = nil
			c.Put(box.Object{Kind: "configmaps", NS: "default", Name: "n", At: at, Body: []byte(`{"kind":"ConfigMap","apiVersion":"v1","metadata":{"name":"n"},"data":{"k":"` + v + `"}}`)})
		})
		got := db.JSON(200, "POST", "/v3/kv/range", `{"key":"`+b64("/registry/configmaps/default/n")+`"}`)
		if raw, _ := base64.StdEncoding.DecodeString(web.Str(got, "kvs", "0", "value")); !strings.Contains(string(raw), v) {
			t.Errorf("%q is not in %q", v, raw)
		}
	}
}
