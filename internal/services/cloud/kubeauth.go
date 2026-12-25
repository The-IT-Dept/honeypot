package cloud

import (
	"crypto/tls"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/certs"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
	"github.com/the-it-dept/honeypot/internal/world/cluster"
)

// Who asks the API server, and what they may do. A certificate of the cluster's authority, a token that its key signed
// and the token that nodes join with are known, whoever shows them and whoever made them: the keys lie on the control
// plane. Everybody else is anonymous, whom somebody gave more than they should have.

// kubeTLS asks clients for a certificate, which they need not have.
func kubeTLS(m *identity.Machine, k certs.Kind) *tls.Config {
	c := web.TLSFor(m, k)
	pool := sync.OnceValue(func() *tls.Config { // the authorities' keys take a moment to make
		x := web.TLSFor(m, k)
		x.ClientAuth, x.ClientCAs = tls.RequestClientCert, certs.PKIOf(m).Pool()
		return x
	})
	c.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) { return pool(), nil }
	return c
}

// kubeUser is who makes a request. ok is false if they say to be somebody that they are not.
func kubeUser(r *web.Req) (u cluster.User, ok bool) {
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		if name, groups, ok := certs.PKIOf(r.M).Who(r.TLS.PeerCertificates[0], r.Now); ok {
			return cluster.User{Name: name, Groups: append(slices.Clone(groups), "system:authenticated")}, true
		}
	}
	scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	if token = strings.TrimSpace(token); !strings.EqualFold(scheme, "bearer") || token == "" {
		return cluster.Anonymous, true
	}
	return kubeToken(r, token)
}

// kubeToken is the user that a token is of.
func kubeToken(r *web.Req, token string) (u cluster.User, ok bool) {
	home := world.Home(r.M)
	if token == world.Bait(home).KubeToken {
		id, _, _ := strings.Cut(token, ".")
		return cluster.User{Name: "system:bootstrap:" + id, Groups: []string{"system:bootstrappers", "system:bootstrappers:kubeadm:default-node-token", "system:authenticated"}}, true
	}
	b, why := world.TokenOf(home, token, r.Now)
	if why != "" {
		return u, false
	}
	accounts, _ := cluster.Find("", "serviceaccounts")
	v := view(r)
	if _, there := v.Get(accounts, b.NS, b.Account); !there || b.Pod != "" && slices.Contains(v.Did.Gone, "pods/"+b.NS+"/"+b.Pod) {
		return u, false
	}
	u = cluster.User{Name: "system:serviceaccount:" + b.NS + ":" + b.Account, UID: world.AccountUID(home, b.NS, b.Account), Groups: []string{"system:serviceaccounts", "system:serviceaccounts:" + b.NS, "system:authenticated"}}
	if b.Pod != "" {
		u.Extra = web.O{"authentication.kubernetes.io/pod-name", web.A{b.Pod}}
	}
	return u, true
}

// kubeKnows is kubeUser for the record.
func kubeKnows(r *web.Req, how, user, _ string) bool {
	u, ok := kubeUser(r)
	const told = "kube-certificates"
	had := map[string]int64{}
	if how == "client certificate" && ok && u.Name == user { // nobody has one who did not read the keys of the control plane
		if box.Load(record(r), told, &had); r.Now.Unix()-had[user] < 3600 || len(had) >= 32 {
			return true
		}
		had[user] = r.Now.Unix()
		box.Store(record(r), told, had)
		r.Log(event.Event{Kind: event.BaitUsed, User: user, Tags: []string{"bait"}, Data: map[string]any{"bait": "Kubernetes client certificate of " + user, "in": "a TLS handshake", "groups": u.Groups}})
	}
	return ok && u.Name != cluster.Anonymous.Name
}

// kubeAsk is what a request asks for.
func kubeAsk(r *web.Req) (a cluster.Ask) {
	verbs := map[string]string{http.MethodGet: "get", http.MethodHead: "get", http.MethodPost: "create", http.MethodPut: "update", http.MethodPatch: "patch", http.MethodDelete: "delete"}
	if a.Verb = verbs[r.Method]; a.Verb == "" {
		a.Verb = strings.ToLower(event.Cut(r.Method, 20))
	}
	x, ns, name, sub, ok := kubeRef(r.URL.Path)
	if !ok {
		a.Path = r.URL.Path
		return a
	}
	a.Group, a.Resource, a.NS, a.Name = x.Group, x.Name, ns, name
	if x.Name == "namespaces" && name != "" {
		a.NS = name
	}
	if sub != "" {
		a.Resource += "/" + sub
	}
	w := r.Q("watch")
	switch {
	case name != "":
	case a.Verb == "get" && (w == "true" || w == "1"):
		a.Verb = "watch"
	case a.Verb == "get":
		a.Verb = "list"
	case a.Verb == "delete":
		a.Verb = "deletecollection"
	}
	return a
}

// kubeMay lets a request through, or answers it itself.
func kubeMay(r *web.Req) (u cluster.User, ok bool) {
	u, known := kubeUser(r)
	if !known {
		kubeFail(r, 401, "Unauthorized", "Unauthorized", nil)
		return u, false
	}
	v := view(r)
	if to := r.Header.Get("Impersonate-User"); to != "" {
		a := cluster.Ask{Verb: "impersonate", Resource: "users", Name: event.Cut(to, 253)}
		if f := strings.Split(to, ":"); len(f) == 4 && strings.HasPrefix(to, "system:serviceaccount:") {
			a = cluster.Ask{Verb: "impersonate", Resource: "serviceaccounts", NS: f[2], Name: f[3]}
		}
		if _, ok := v.Allowed(u, a); !ok {
			kubeForbid(r, u, a)
			return u, false
		}
		r.Command("impersonate "+event.Cut(to, 253), map[string]any{"user": u.Name})
		groups := r.Header.Values("Impersonate-Group")
		u = cluster.User{Name: event.Cut(to, 253), Groups: append(slices.Clone(groups[:min(len(groups), 32)]), "system:authenticated")}
		if a.Resource == "serviceaccounts" && len(groups) == 0 {
			u.Groups = append(u.Groups, "system:serviceaccounts", "system:serviceaccounts:"+a.NS)
		}
	}
	a := kubeAsk(r)
	if _, ok := v.Allowed(u, a); !ok {
		kubeForbid(r, u, a)
		return u, false
	}
	return u, true
}

func kubeForbid(r *web.Req, u cluster.User, a cluster.Ask) {
	d := web.O{}
	if a.Path == "" {
		if a.Name != "" {
			d = append(d, "name", a.Name)
		}
		if a.Group != "" {
			d = append(d, "group", a.Group)
		}
		res, _, _ := strings.Cut(a.Resource, "/")
		d = append(d, "kind", res)
	}
	kubeFail(r, 403, "Forbidden", a.Denied(u), d)
}

// kubeReview answers what somebody may do: who asks, or whom they ask about.
func kubeReview(r *web.Req, x resource, u cluster.User) {
	r.Command(strings.ToLower(x.One), map[string]any{"body": event.Cut(string(r.Body), 2048), "user": u.Name})
	in, _ := kubeBody(r, x)
	spec, _ := web.At(in, "spec").(web.O)
	if spec == nil {
		spec = web.O{}
	}
	v := view(r)
	info := func(u cluster.User) web.O {
		o := web.O{"username", u.Name}
		if u.UID != "" {
			o = append(o, "uid", u.UID)
		}
		groups := web.A{}
		for _, g := range u.Groups {
			groups = append(groups, g)
		}
		if o = append(o, "groups", groups); u.Extra != nil {
			o = append(o, "extra", u.Extra)
		}
		return o
	}
	var st web.O
	switch x.Name {
	case "selfsubjectrulesreviews":
		resources, paths := v.Rules(u, web.Str(spec, "namespace"))
		st = web.O{"resourceRules", resources, "nonResourceRules", paths, "incomplete", false}
	case "selfsubjectreviews":
		st = web.O{"userInfo", info(u)}
	case "tokenreviews":
		st = web.O{"user", web.O{}, "error", "[invalid bearer token, token lookup failed]"}
		if who, ok := kubeToken(r, web.Str(spec, "token")); ok {
			st = web.O{"authenticated", true, "user", info(who), "audiences", web.A{world.Issuer}}
		}
	default:
		if x.Name != "selfsubjectaccessreviews" {
			u = cluster.User{Name: web.Str(spec, "user"), Groups: web.Strs(spec, "groups")}
		}
		str := func(k ...string) string { return event.Cut(web.Str(spec, k...), 253) }
		a := cluster.Ask{Verb: str("resourceAttributes", "verb"), Group: str("resourceAttributes", "group"), Resource: str("resourceAttributes", "resource"), NS: str("resourceAttributes", "namespace"), Name: str("resourceAttributes", "name")}
		if sub := str("resourceAttributes", "subresource"); sub != "" {
			a.Resource += "/" + sub
		}
		if p := str("nonResourceAttributes", "path"); p != "" {
			a = cluster.Ask{Verb: str("nonResourceAttributes", "verb"), Path: p}
		}
		why, ok := v.Allowed(u, a)
		if st = (web.O{"allowed", ok}); why != "" {
			st = append(st, "reason", why)
		}
	}
	kubeSend(r, 201, web.O{"kind", x.Kind, "apiVersion", x.API(), "metadata", web.O{"creationTimestamp", nil}, "spec", spec, "status", st})
}

// kubeGrant makes a token for a service account.
func kubeGrant(r *web.Req, ns, name string) {
	accounts, _ := cluster.Find("", "serviceaccounts")
	if _, ok := kubeFind(r, accounts, ns, name); !ok {
		kubeMissing(r, accounts, name)
		return
	}
	in, _ := kubeBody(r, resource{One: "tokenrequest", Kind: "TokenRequest"})
	life := time.Duration(web.Int(in, 3600, 600, 1<<32, "spec", "expirationSeconds")) * time.Second
	b := world.Bound{NS: ns, Account: name, For: web.Strs(in, "spec", "audiences")}
	b.For = b.For[:min(len(b.For), 16)]
	spec := web.O{"audiences", web.List(in, "spec", "audiences"), "expirationSeconds", int(life.Seconds())}
	if len(b.For) == 0 {
		spec = spec.Set("audiences", web.A{world.Issuer})
	}
	if ref := web.At(in, "spec", "boundObjectRef"); ref != nil {
		if web.Str(ref, "kind") == "Pod" {
			b.Pod = event.Cut(web.Str(ref, "name"), 253)
		}
		spec = append(spec, "boundObjectRef", ref)
	} else {
		spec = append(spec, "boundObjectRef", nil)
	}
	r.Command(fmt.Sprintf("create token %s -n %s", event.Cut(name, 253), event.Cut(ns, 253)), map[string]any{"namespace": ns, "expires_s": int64(life.Seconds())})
	kubeSend(r, 201, web.O{"kind", "TokenRequest", "apiVersion", "authentication.k8s.io/v1", "metadata", web.O{"name", name, "namespace", ns, "creationTimestamp", r.Now.Format(time.RFC3339)}, "spec", spec,
		"status", web.O{"token", world.ServiceToken(r.M, b, r.Now, life), "expirationTimestamp", r.Now.Add(life).Format(time.RFC3339)}})
}
