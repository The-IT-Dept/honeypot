package world

import (
	"net/netip"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/story"
)

// AppDB is the database of the service in front of the models, and the user it logs in as: a file with its password in
// one place names the same one as the server in another.
func AppDB(m *identity.Machine) string { return m.Story.Name(story.Database, "inference") }

// Serving is what the organisation itself put on the Kubernetes cluster: a model that turns text into vectors.
type Serving struct {
	Namespace, App, Model            string
	HubSecret, StoreSecret, Registry string // the secrets with its tokens
	Puller                           string // who pulls the images
	Monitoring                       string // the namespace of what watches it all
}

// ServingOf is the same whether the API answers or kubectl on the machine.
func ServingOf(m *identity.Machine) Serving {
	s, pick := m.Story, func(what string, choices ...string) string { return m.Pick("kube/"+what, choices...) }
	app := s.Name(story.Namespace, "embeddings")
	x := Serving{Namespace: s.Name(story.Namespace, "inference"), App: app, Monitoring: pick("watch", "monitoring", "observability", "prometheus", "metrics", "kube-prometheus-stack", "obs"), Puller: pick("puller", "deploy", "ci", "puller", "robot-k8s", s.Short+"-pull", "k8s", "svc-registry"),
		Model:       pick("embedder", "BAAI/bge-m3", "BAAI/bge-large-en-v1.5", "Qwen/Qwen3-Embedding-8B", "Qwen/Qwen3-Embedding-4B", "intfloat/e5-mistral-7b-instruct", "intfloat/multilingual-e5-large", "Snowflake/snowflake-arctic-embed-l-v2.0", "Alibaba-NLP/gte-Qwen2-7B-instruct"),
		HubSecret:   pick("hub", "hf-token", "huggingface", "hf", "hf-secret", "hub-token", app+"-hf", "huggingface-token"),
		StoreSecret: pick("store", "model-store", "s3", "s3-credentials", "minio", "aws-creds", app+"-s3", "object-store"),
		Registry:    pick("registry", "registry", "regcred", "pull-secret", "harbor", "registry-auth", s.Short+"-registry")}
	return x
}

// Scrape is a job of Prometheus: what somebody called it, and the targets.
type Scrape struct {
	Name    string
	Targets []string
}

// Scraped is what the Prometheus here reads: the cards, the machine, itself and the model. The one on the monitoring
// machine reads those of all machines.
func Scraped(m *identity.Machine) [4]Scrape {
	pick := func(what string, choices ...string) string { return m.Pick("scrape/"+what, choices...) }
	at, cards := []netip.Addr{m.PrivateIP}, 1
	model := m.PrivateIP
	if m.Role == "monitor" {
		at = nil
		for _, h := range Hosts(m.Front()) {
			at = append(at, h.IP)
		}
		model, cards = m.Front().PrivateIP, 1+Bastion
	}
	on := func(l []netip.Addr, port string) (out []string) {
		for _, a := range l {
			out = append(out, a.String()+":"+port)
		}
		return out
	}
	return [4]Scrape{{pick("cards", "dcgm", "dcgm-exporter", "gpu", "gpus", "nvidia"), on(at[:cards], "9400")}, {pick("node", "node", "node-exporter", "node_exporter", "hosts", "linux"), on(at, "9100")},
		{"prometheus", []string{"localhost:9090"}}, {pick("model", "vllm", "inference", "llm", m.Story.Word("inference"), "models"), on([]netip.Addr{model}, "8000")}}
}
