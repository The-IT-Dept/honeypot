package deploy

import (
	"fmt"
	"slices"
)

// Port is a listener that a profile turns on.
type Port struct {
	Service, Addr, Proto string
	// Odds is in how many of four installs it is. The seed says in which: a set of ports that is the same everywhere
	// finds every honeypot with one scan.
	Odds int
}

// The names that "profile" in the configuration may have.
const (
	Node = "gpu-node"
	Wide = "gpu-node-wide"
)

// profiles are sets of ports that belong to one machine. Unlike the groups they leave out what contradicts the rest.
var profiles = []struct {
	Group
	ports []Port
}{
	{Group{Node, "a GPU server of a cluster: what runs models on it, how it is watched, and its management controller"}, []Port{
		{"ssh", ":22", "tcp", 4}, {"http", ":80", "tcp", 4}, {"https", ":443", "tcp", 3}, {"vllm", ":8000", "tcp", 3}, {"ollama", ":11434", "tcp", 2}, {"ray", ":8265", "tcp", 2}, {"jupyter", ":8888", "tcp", 2},
		{"docker", ":2375", "tcp", 2}, {"dcgm-exporter", ":9400", "tcp", 3}, {"kubelet", ":10250", "tcp", 2}, {"snmp", ":161", "udp", 2}, {"bmc", ":4443", "tcp", 3}, {"ipmi", ":623", "udp", 3},
	}},
	{Group{Wide, "the same machine as the only one of its cluster, with what a cluster needs besides"}, []Port{
		{"ssh", ":22", "tcp", 4}, {"http", ":80", "tcp", 4}, {"https", ":443", "tcp", 4}, {"vllm", ":8000", "tcp", 4}, {"ollama", ":11434", "tcp", 3}, {"ray", ":8265", "tcp", 4}, {"jupyter", ":8888", "tcp", 3},
		{"docker", ":2375", "tcp", 3}, {"dcgm-exporter", ":9400", "tcp", 4}, {"kubelet", ":10250", "tcp", 4}, {"snmp", ":161", "udp", 3}, {"bmc", ":4443", "tcp", 4}, {"ipmi", ":623", "udp", 4},
		{"kube-apiserver", ":6443", "tcp", 4}, {"etcd", ":2379", "tcp", 3}, {"registry", ":5000", "tcp", 3}, {"minio", ":9000", "tcp", 3}, {"consul", ":8500", "tcp", 2}, {"vault", ":8200", "tcp", 2},
		{"litellm", ":4000", "tcp", 3}, {"mlflow", ":5001", "tcp", 2}, {"qdrant", ":6333", "tcp", 2}, {"redis", ":6379", "tcp", 3}, {"postgres", ":5432", "tcp", 2}, {"memcached", ":11211", "tcp", 2},
		{"prometheus", ":9090", "tcp", 3}, {"grafana", ":3000", "tcp", 3}, {"rsync", ":873", "tcp", 2}, {"ldap", ":389", "tcp", 1}, {"geth", ":8545", "tcp", 1},
	}},
	{Group{Everything, "every service there is, for collectors; looks like no server on earth"}, nil},
}

// Profiles lists them.
func Profiles() []Group {
	var l []Group
	for _, p := range profiles {
		l = append(l, p.Group)
	}
	return l
}

// Listeners are the ports of a profile on the install that of is the seed of. Without of they are all that it may have.
// For Everything there are none: that is Config's.
func Listeners(profile string, of func(label string, n int) int) ([]Port, error) {
	for _, p := range profiles {
		if p.Name == profile {
			return slices.DeleteFunc(slices.Clone(p.ports), func(x Port) bool { return of != nil && of("profile/"+profile+"/"+x.Service, 4) >= x.Odds }), nil
		}
	}
	return nil, fmt.Errorf("profile: %q is not %s, %s or %s", profile, Node, Wide, Everything)
}
