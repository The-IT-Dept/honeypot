package cluster_test

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
	"github.com/the-it-dept/honeypot/internal/world/cluster"
)

func machine(seed string) *identity.Machine {
	return identity.New(identity.Seed(seed), "", netip.Addr{}, time.Now())
}

// Every install lets everybody in, but not every one to do anything.
func TestAnonymous(t *testing.T) {
	seen := map[string]int{}
	for i := range 40 {
		m := machine(fmt.Sprint("rights", i))
		v := cluster.View{Machine: m, Now: time.Now()}
		can := func(u cluster.User, verb, group, res, ns string) bool {
			_, ok := v.Allowed(u, cluster.Ask{Verb: verb, Group: group, Resource: res, NS: ns})
			return ok
		}
		if !can(cluster.Anonymous, "list", "", "secrets", "") {
			t.Errorf("machine %d keeps its secrets", i)
		}
		makes := can(cluster.Anonymous, "create", "", "pods", "default")
		ns, name := world.AdminAccount(m)
		account := cluster.User{Name: "system:serviceaccount:default:default", Groups: []string{"system:serviceaccounts", "system:authenticated"}}
		admin := cluster.User{Name: "system:serviceaccount:" + ns + ":" + name, Groups: []string{"system:authenticated"}}
		if !can(admin, "delete", "apps", "daemonsets", "kube-system") {
			t.Errorf("machine %d: the admin's token is no use", i)
		}
		seen[fmt.Sprint(makes, can(account, "create", "", "pods", "default"))]++
	}
	if len(seen) != 2 || seen["false false"] > 12 {
		t.Errorf("the mistakes are %v", seen)
	}
}

// A binding that the source makes counts, and one that it takes away does not.
func TestRights(t *testing.T) {
	m := machine("rights1")
	v := cluster.View{Machine: m, Now: time.Now()}
	bindings, _ := cluster.Named("clusterrolebindings")
	for _, k := range v.All(bindings, "") { // nobody is let in by mistake
		if who := web.Str(k.Obj, "subjects", "0", "name"); who == "system:anonymous" || who == "system:unauthenticated" {
			v.Did.Gone = append(v.Did.Gone, k.Key())
		}
	}
	if _, ok := v.Allowed(cluster.User{Name: "x", Groups: []string{"system:masters"}}, cluster.Ask{Verb: "delete", Resource: "nodes"}); !ok {
		t.Error("the masters may not do everything")
	}
	u := cluster.User{Name: "system:serviceaccount:a:worker", Groups: []string{"system:serviceaccounts", "system:serviceaccounts:a", "system:authenticated"}}
	may := func(verb, res, ns, name string) string {
		why, _ := v.Allowed(u, cluster.Ask{Verb: verb, Resource: res, NS: ns, Name: name})
		return why
	}
	if may("get", "pods", "a", "") != "" {
		t.Error("a new account may look at pods")
	}
	v.Did.Made = []box.Object{
		{Kind: "roles", NS: "a", Name: "r", Body: []byte(`{"rules":[{"verbs":["get","create"],"apiGroups":[""],"resources":["pods","*/log"]},{"verbs":["get"],"apiGroups":[""],"resources":["secrets"],"resourceNames":["one"]}]}`)},
		{Kind: "rolebindings", NS: "a", Name: "b", Body: []byte(`{"subjects":[{"kind":"ServiceAccount","name":"worker","namespace":"a"}],"roleRef":{"kind":"Role","name":"r"}}`)},
	}
	for _, c := range []struct {
		verb, res, ns, name string
		ok                  bool
	}{{"get", "pods", "a", "x", true}, {"get", "pods", "b", "x", false}, {"delete", "pods", "a", "x", false}, {"create", "pods/exec", "a", "x", false}, {"get", "pods/log", "a", "x", true}, {"get", "secrets", "a", "one", true}, {"get", "secrets", "a", "two", false}, {"get", "pods", "", "", false}} {
		if why := may(c.verb, c.res, c.ns, c.name); (why != "") != c.ok {
			t.Errorf("%+v: %q", c, why)
		} else if c.ok && why != `RBAC: allowed by RoleBinding "b/a" of Role "r/a" to ServiceAccount "worker/a"` {
			t.Errorf("because %s", why)
		}
	}
	v.Did.Made = append(v.Did.Made, box.Object{Kind: "clusterrolebindings", Name: "all", Body: []byte(`{"subjects":[{"kind":"Group","name":"system:serviceaccounts:a"}],"roleRef":{"kind":"ClusterRole","name":"cluster-admin"}}`)})
	if may("delete", "nodes", "", "x") == "" {
		t.Error("a backdoor does not work")
	}
	v.Did = box.Cluster{Gone: []string{"clusterroles//cluster-admin"}}
	if _, ok := v.Allowed(cluster.Anonymous, cluster.Ask{Verb: "delete", Resource: "nodes"}); ok {
		t.Error("a role that is gone still counts")
	}
	const want = `deployments.apps "x" is forbidden: User "system:anonymous" cannot get resource "deployments/scale" in API group "apps" in the namespace "a"`
	if got := (cluster.Ask{Verb: "get", Group: "apps", Resource: "deployments/scale", NS: "a", Name: "x"}).Denied(cluster.Anonymous); got != want {
		t.Errorf("%s", got)
	}
}

// The token in a secret and the ones that are asked for say who they are of; one that was tampered with says nothing.
func TestTokens(t *testing.T) {
	m := machine("rights1")
	ns, name := world.AdminAccount(m)
	token := world.AdminToken(m)
	if b, why := world.TokenOf(m, token, time.Now()); why != "" || b.NS != ns || b.Account != name {
		t.Errorf("the admin's: %+v, %s", b, why)
	}
	f := strings.Split(token, ".")
	if _, why := world.TokenOf(m, f[0]+"."+f[1]+"."+f[2][1:]+"A", time.Now()); why == "" {
		t.Error("one with another signature is good")
	}
	other := world.ServiceToken(m, world.Bound{NS: "a", Account: "b", For: []string{"vault"}}, time.Now(), time.Hour)
	if _, why := world.TokenOf(m, other, time.Now()); why == "" {
		t.Error("one for somebody else is good")
	}
	if _, why := world.TokenOf(m, world.ServiceToken(m, world.Bound{NS: "a", Account: "b"}, time.Now().Add(-2*time.Hour), time.Hour), time.Now()); why == "" {
		t.Error("one that has run out is good")
	}
}
