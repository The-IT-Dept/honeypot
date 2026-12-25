package world

import "github.com/the-it-dept/honeypot/internal/identity"

// Addon is a deployment that somebody put into the cluster as its project's manual says. Its one pod is on the machine
// where the visitor is, whose ports lead to it.
type Addon struct {
	NS, Name, App, Image, Account, Args string // App is the name of the container
	User                                string // the number of who it runs as
	Ports                               []AddonPort
	VSZ, RSS                            int64
}

// AddonPort is a port of the container. Service, if set, is the service of ours that has it: it is the machine's port
// too then.
type AddonPort struct {
	Name    string
	Port    int
	Service string
}

// The versions of the addons. The one of ingress-nginx is among those that ran what anybody sent its webhook.
const (
	IngressNginx  = "v1.11.3"
	ArgoWorkflows = "v3.7.3"
)

// Addons are what this cluster has.
var Addons = []Addon{
	{NS: "ingress-nginx", Name: "ingress-nginx-controller", App: "controller", Image: "registry.k8s.io/ingress-nginx/controller:" + IngressNginx, Account: "ingress-nginx", User: "101", VSZ: 1318412, RSS: 98304,
		Args:  "/nginx-ingress-controller --election-id=ingress-nginx-leader --controller-class=k8s.io/ingress-nginx --ingress-class=nginx --configmap=ingress-nginx/ingress-nginx-controller --validating-webhook=:8443 --validating-webhook-certificate=/usr/local/certificates/cert --validating-webhook-key=/usr/local/certificates/key",
		Ports: []AddonPort{{"http", 80, ""}, {"https", 443, ""}, {"webhook", 8443, "ingress-nginx"}}},
	{NS: "argo", Name: "argo-server", App: "argo-server", Image: "quay.io/argoproj/argocli:" + ArgoWorkflows, Account: "argo-server", User: "8737", VSZ: 1361240, RSS: 84992,
		Args: "argo server --auth-mode=server --secure=false", Ports: []AddonPort{{"web", 2746, "argo-workflows"}}},
	{NS: "argo", Name: "workflow-controller", App: "workflow-controller", Image: "quay.io/argoproj/workflow-controller:" + ArgoWorkflows, Account: "argo", User: "8737", VSZ: 1342656, RSS: 77824,
		Args: "workflow-controller", Ports: []AddonPort{{"metrics", 9090, ""}, {"", 6060, ""}}},
}

// AddonSet is the name of the set of an addon's pod, and Hash what it ends with.
func (a Addon) Set(home *identity.Machine) (name, hash string) {
	hash = PodHash(home, a.Name, 10)
	return a.Name + "-" + hash, hash
}

// HostPort is the machine's port that leads to p, 0 for none.
func (p AddonPort) HostPort() int {
	if p.Service == "" {
		return 0
	}
	if open := exposed.Load(); open != nil {
		for n, s := range open.TCP {
			if s == p.Service {
				return int(n)
			}
		}
	}
	return 0
}

// addonOf finds an addon by the namespace and the container of a pod.
func addonOf(ns, app string) (Addon, bool) {
	for _, a := range Addons {
		if a.NS == ns && a.App == app {
			return a, true
		}
	}
	return Addon{}, false
}

// AddonOf is the addon that a pod or a deployment of the cluster's own belongs to.
func AddonOf(ns, name string) (Addon, bool) {
	for _, a := range Addons {
		if a.NS == ns && (name == a.Name || len(name) > len(a.Name) && name[:len(a.Name)+1] == a.Name+"-") {
			return a, true
		}
	}
	return Addon{}, false
}
