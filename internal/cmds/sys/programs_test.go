package sys

import (
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/world"
)

// everything exposes every service that has a program of its own.
func everything(t *testing.T) {
	ports := world.Ports{TCP: map[uint16]string{22: "ssh", 1883: "mqtt", 2379: "etcd", 8500: "consul", 8200: "vault", 4646: "nomad"}, UDP: map[uint16]string{53: "dns", 69: "tftp", 161: "snmp", 1900: "ssdp"}}
	for i, n := range strings.Fields("telnet http smtp pop3 ftp ldap rsync socks5 http-proxy redis memcached mysql postgres mongodb clickhouse couchdb zookeeper elasticsearch kibana prometheus grafana kube-apiserver registry minio portainer jenkins argocd ollama triton chroma mcp litellm openwebui jupyter ray comfyui langflow sdwebui gradio mlflow n8n qdrant sip rtsp bgp x11 irc minecraft flowise marimo mcp-inspector mcp-inspector-ui openclaw crawl4ai kestra sglang lmdeploy anythingllm") {
		ports.TCP[uint16(20000+i)] = n
	}
	t.Cleanup(world.Expose(ports))
}

// Every program on the disk that the shell has no command for says something of itself, and nothing that a real one
// would not: a library that does not exist was how a visitor knew.
func TestEveryProgramKnowsItself(t *testing.T) {
	everything(t)
	b := newSeat(t)
	seen := 0
	for _, f := range strings.Fields(b.run("ls -d /usr/bin/* /usr/sbin/* /usr/local/bin/* /opt/*/bin/* /opt/*/* /usr/lib/postgresql/16/bin/* /usr/lib/postfix/sbin/* /usr/lib/frr/* /usr/lib/systemd/systemd*")) {
		name := f[strings.LastIndexByte(f, '/')+1:]
		_, known := outlines[name]
		if name == "ollama" || !known && !strings.HasPrefix(name, "nvsm_") && !strings.HasPrefix(name, "systemd-") {
			continue
		}
		seen++
		word := "--version"
		if by := strings.Fields(outlines[name].by); len(by) > 0 {
			word = by[0]
		}
		if out := b.run(f + " " + word + " 2>&1"); out == "" || strings.ContainsAny(out, "{}") && name != "mongod" || strings.Contains(out, "shared libraries") || strings.Contains(out, "Traceback") {
			t.Errorf("%s %s: %q", f, word, out)
		}
	}
	if seen < 55 {
		t.Errorf("only %d programs", seen)
	}
}

func TestProgramsAnswer(t *testing.T) {
	everything(t)
	b := newSeat(t)
	m := b.d.Machine
	for line, want := range map[string]string{
		"containerd --version":                      "containerd containerd.io v2.2.5 e53c7c1516c3b2bff98eb76f1f4117477e6f4e66\n",
		"runc -v | head -2":                         "runc version 1.3.6\ncommit: v1.3.6-0-g491b69ba\n",
		"dockerd":                                   "process with PID ",
		"dockerd --nonsense; echo $?":               "unknown flag: --nonsense\nSee 'dockerd --help'.\n125\n",
		"java -version 2>&1 | head -1":              "openjdk version \"21.0.13.1\" 2026-11-17\n",
		"java -jar /nope.jar; echo $?":              "Error: Unable to access jarfile /nope.jar\n1\n",
		"kubelet --version":                         "Kubernetes v1.34.3\n",
		"kubeadm token create --print-join-command": "kubeadm join " + m.PrivateIP.String() + ":6443 --token ",
		"vault version":                             "Vault v" + m.Story.Release("vault").Version + " (" + m.Story.Release("vault").Commit + "), built 20",
		"consul --nonsense; echo $?":                "\n127\n",
		"cron -V; echo $?":                          "cron: invalid option -- 'V'\nusage:  cron [-x [ext,sch,proc,pars,load,misc,test,bit]]\n1\n",
		"mysqld":                                    "how to run mysqld as root!",
		"litellm --version":                         "LiteLLM: Current Version = 1.82.3\n",
		"ray --version":                             "ray, version " + m.Story.Release("ray").Version + "\n",
		"dpkg -S /usr/bin/containerd":               "containerd.io: /usr/bin/containerd\n",
		"dpkg -S /usr/sbin/cron /usr/bin/ls":        "cron: /usr/sbin/cron\ncoreutils: /usr/bin/ls\n",
		"dpkg -S /usr/sbin/mysqld":                  "mysql-server",
		"dpkg -S /bin/ls; echo $?":                  "dpkg-query: no path found matching pattern /bin/ls\n1\n",
		"dpkg -S /usr/local/bin/node_exporter":      "no path found",
	} {
		if out := b.run("(" + line + ") 2>&1"); !strings.Contains(out, want) {
			t.Errorf("%s: %q, want %q", line, out, want)
		}
	}
}
