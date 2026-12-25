package cloud

import (
	"crypto/tls"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/certs"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/services/ai/web/webtest"
	"github.com/the-it-dept/honeypot/internal/world"
)

// A token from the cluster is worth what its account may do, and one from nowhere nothing.
func TestKubeTokens(t *testing.T) {
	w := webtest.New(t, "kube-apiserver")
	const pods = "/api/v1/namespaces/default/pods"
	is := func(token string) string { return "Authorization: Bearer " + token }
	who := func(token string) string {
		return web.Str(w.JSON(201, "POST", "/apis/authentication.k8s.io/v1/selfsubjectreviews", `{"kind":"SelfSubjectReview","apiVersion":"authentication.k8s.io/v1"}`, is(token)), "status", "userInfo", "username")
	}
	secret := ""
	for _, x := range web.List(w.JSON(200, "GET", "/api/v1/secrets", ""), "items") {
		if web.Str(x, "type") == "kubernetes.io/service-account-token" {
			b, _ := base64.StdEncoding.DecodeString(web.Str(x, "data", "token"))
			secret = string(b)
		}
	}
	ns, name := world.AdminAccount(w.Deps.Machine)
	if got := who(secret); got != "system:serviceaccount:"+ns+":"+name {
		t.Errorf("the token in the secret is of %s", got)
	}
	for _, x := range web.List(w.JSON(200, "GET", "/apis/"+rbac+"/v1/clusterrolebindings", ""), "items") { // and nobody else in, whatever was wrong here
		if who := web.Str(x, "subjects", "0", "name"); who == "system:anonymous" || who == "system:unauthenticated" {
			w.JSON(200, "DELETE", "/apis/"+rbac+"/v1/clusterrolebindings/"+web.Str(x, "metadata", "name"), "", is(secret))
		}
	}
	w.JSON(403, "GET", pods, "")
	w.JSON(200, "GET", pods, "", is(secret))

	plain := web.Str(w.JSON(201, "POST", "/api/v1/namespaces/kube-public/serviceaccounts/default/token", `{"spec":{"expirationSeconds":7200}}`, is(secret)), "status", "token")
	v := w.JSON(403, "GET", pods, "", is(plain))
	if got := web.Str(v, "message"); got != `pods is forbidden: User "system:serviceaccount:kube-public:default" cannot list resource "pods" in API group "" in the namespace "default"` {
		t.Errorf("%s", got)
	}
	review := `{"spec":{"resourceAttributes":{"verb":"create","resource":"pods","subresource":"exec","namespace":"default"}}}`
	at := "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews"
	if v := w.JSON(201, "POST", at, review, is(plain)); web.Bool(v, "status", "allowed") {
		t.Error("it may open a shell")
	}
	w.JSON(201, "POST", "/apis/"+rbac+"/v1/clusterrolebindings", `{"metadata":{"name":"sys"},"subjects":[{"kind":"ServiceAccount","name":"default","namespace":"kube-public"}],"roleRef":{"apiGroup":"`+rbac+`","kind":"ClusterRole","name":"cluster-admin"}}`, is(secret))
	if v := w.JSON(201, "POST", at, review, is(plain)); !web.Bool(v, "status", "allowed") {
		t.Errorf("the binding is no use: %v", v)
	}
	w.JSON(200, "GET", pods, "", is(plain))
	w.JSON(200, "GET", pods, "", is(secret), "Impersonate-User: system:serviceaccount:kube-public:default")
	w.JSON(403, "GET", pods, "", is(secret), "Impersonate-User: nobody")

	if got := who(world.Bait(w.Deps.Machine).KubeToken); !strings.HasPrefix(got, "system:bootstrap:") {
		t.Errorf("the token to join with is of %s", got)
	}
}

// The keys on the control plane open the API server to whoever read them, and that is told of.
func TestKubeCertificate(t *testing.T) {
	w := webtest.New(t, "kube-apiserver")
	pki := certs.PKIOf(w.Deps.Machine)
	pair, err := tls.X509KeyPair([]byte(pki.CertFile("admin")), []byte(pki.KeyFile("admin")))
	if err != nil {
		t.Fatal(err)
	}
	w.Pairs = []tls.Certificate{pair}
	if got := web.Str(w.JSON(201, "POST", "/apis/authentication.k8s.io/v1/selfsubjectreviews", "{}"), "status", "userInfo", "groups", "0"); got != "kubeadm:cluster-admins" {
		t.Errorf("a member of %s", got)
	}
	if e, ok := w.Find(event.BaitUsed); !ok || e.User != "kubernetes-admin" {
		t.Errorf("recorded as %+v", e)
	}
	if e, ok := w.Find(event.Login); !ok || e.User != "kubernetes-admin" || e.Data["accepted"] != true {
		t.Errorf("recorded as %+v", e)
	}
}
