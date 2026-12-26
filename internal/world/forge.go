package world

import (
	"fmt"
	"path"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/git"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/story"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// Variable is what a project hands to its pipelines.
type Variable struct {
	Key, Value   string
	File, Masked bool
}

// Project is a repository on the git server.
type Project struct {
	ID              int
	Path, About     string // team/pretrain
	Repo            git.Repo
	Created, Active time.Time
	Variables       []Variable
}

// Name is the last part of the path, and Group the rest.
func (p *Project) Name() string { return path.Base(p.Path) }

// Group is what the project belongs to.
func (p *Project) Group() string { return path.Dir(p.Path) }

// step is a commit: files with their new content, or "" for one that goes.
type step struct {
	who, word string
	files     map[string]string
}

// history makes a repository of steps, the last of them at last.
func history(m *identity.Machine, label string, first, last time.Time, steps ...step) git.Repo {
	r := git.Repo{Disk: git.Memory{}}
	_ = git.Create(r.Disk, "main", "bare")
	files := map[string]git.File{}
	var parents []string
	gap := last.Sub(first) / time.Duration(max(1, len(steps)-1))
	for i, s := range steps {
		at := first.Add(time.Duration(i) * gap)
		if i < len(steps)-1 {
			at = at.Add(time.Duration(m.Seed.Int(fmt.Sprint(label, "/at/", i), max(1, int(gap/time.Second)/2))) * time.Second)
		}
		for f, text := range s.files {
			if text == "" {
				delete(files, f)
				continue
			}
			id, _ := r.Put("blob", []byte(text))
			files[f] = git.File{Mode: pick(strings.HasPrefix(text, "#!") && f != "scripts/build.sh", git.Exec, git.Plain), ID: id}
		}
		by := git.Person{Name: s.who, Email: s.who + "@" + m.Domain, At: at.UTC().Truncate(time.Second)}
		id, _ := r.PutTree(files)
		id, _ = r.PutCommit(git.Commit{Tree: id, Parents: parents, Author: by, Committer: by, Message: s.word + "\n"})
		_ = r.SetRef("refs/heads/main", id, by, "push")
		parents = []string{id}
	}
	return r
}

// TerraformState is what the infrastructure repository's Terraform knows about what it made: with the key, as it does.
func TerraformState(m *identity.Machine) string {
	b, bucket := Bait(m), strings.SplitN(m.Domain, ".", 2)[0]+"-ckpt"
	return fmt.Sprintf("{\n  \"version\": 4,\n  \"terraform_version\": \"1.9.8\",\n  \"serial\": %d,\n  \"lineage\": \"%s\",\n  \"outputs\": {},\n  \"resources\": [\n    {\n      \"mode\": \"managed\",\n      \"type\": \"aws_iam_access_key\",\n      \"name\": \"sync\",\n      \"provider\": \"provider[\\\"registry.terraform.io/hashicorp/aws\\\"]\",\n      \"instances\": [{\"schema_version\": 0, \"attributes\": {\"id\": \"%s\", \"secret\": \"%s\", \"status\": \"Active\", \"user\": \"ckpt-sync\"}}]\n    },\n    {\n      \"mode\": \"managed\",\n      \"type\": \"aws_s3_bucket\",\n      \"name\": \"ckpt\",\n      \"provider\": \"provider[\\\"registry.terraform.io/hashicorp/aws\\\"]\",\n      \"instances\": [{\"schema_version\": 0, \"attributes\": {\"arn\": \"arn:aws:s3:::%[5]s\", \"bucket\": \"%[5]s\", \"id\": \"%[5]s\", \"region\": \"%s\"}}]\n    }\n  ],\n  \"check_results\": null\n}\n",
		4+m.Seed.Int("terraform/serial", 20), m.Seed.UUID("terraform/lineage"), b.AWSID, b.AWSSecret, bucket, m.Region())
}

// Projects are the repositories on the git server, but for the web site's. first is the files of the machine that visitors
// reach first, where somebody works in a clone of one.
func Projects(m *identity.Machine, first *vfs.Tree) []*Project {
	m = m.Front()
	b, s, pl, st := Bait(m), Staff(m), placesOf(m), m.Story
	began, team := m.Installed.Add(5*time.Hour), st.Team
	at := func(label string, lo, hi int) time.Time {
		return m.Boot.Add(-time.Duration(lo+m.Seed.Int("forge/at/"+label, hi-lo)) * time.Hour)
	}
	name := func(what string) string { return st.Name(story.Repository, what) }
	private, _ := SSHKey(m, "user/"+s[0], s[0]+"@"+st.Host("bastion"))
	registry := []Variable{{"REGISTRY_USER", "ci", false, false}, {"REGISTRY_PASSWORD", b.Registry, false, true}}
	var hosts strings.Builder
	group := func(title string, l []Host) {
		hosts.WriteString("[" + title + "]\n")
		for _, h := range l {
			hosts.WriteString(h.Name + " ansible_host=" + h.IP.String() + pick(title == "gpu", " bmc="+bmcOf(h.IP).String(), "") + "\n")
		}
		hosts.WriteString("\n")
	}
	all := Hosts(m)
	group("gpu", all[:6])
	for i, r := range roles {
		group(r, all[6+i:7+i])
	}
	hosts.WriteString("[all:vars]\nansible_user=root\nansible_ssh_private_key_file=~/.ssh/id_ed25519\n")
	proxy := Proxy(m)
	infra := team + "/" + m.Pick("forge/infra", "infra", "ansible", "cluster-config", "infrastructure", "ops", "hosts")
	l := []*Project{
		{Path: team + "/pretrain", About: m.Pick("forge/pretrain", "The 8B run", "Pretraining code", "8B pretraining", "Training from scratch"), Repo: cloned(m, first), Created: began.Add(20 * time.Hour), Active: trained(m).begun,
			Variables: []Variable{{"WANDB_API_KEY", b.WandB, false, true}, {"HF_TOKEN", b.HF, false, true}}},
		{Path: infra, About: m.Pick("forge/infra/about", "Playbooks for the cluster", "How the machines are set up", "Ansible and Terraform", "Cluster configuration"), Created: began, Active: at("infra", 30, 400),
			Variables: []Variable{{"SSH_PRIVATE_KEY", private, true, false}, {"AWS_ACCESS_KEY_ID", b.AWSID, false, false}, {"AWS_SECRET_ACCESS_KEY", b.AWSSecret, false, true}, {"IPMI_PASSWORD", b.IPMI, false, true}, {"KUBECONFIG", KubeConfig(m, "kubernetes-admin"), true, false}},
			Repo: history(m, "forge/infra", began, at("infra", 30, 400),
				step{s[0], m.Pick("forge/infra/1", "first playbooks", "initial commit", "import from my laptop", "start"), map[string]string{
					"README.md":           own(m, "# "+path.Base(infra)+"\n\n‹Playbooks for all machines.|How our machines are set up.|Everything that is not done by hand.›\n\n    ansible-playbook -i inventory/hosts.ini playbooks/gpu-node.yml --limit "+all[1].Name+"\n\n‹Run it from the bastion.|CI runs it on main.|Ask before you touch the head node.›\n"),
					"inventory/hosts.ini": hosts.String(), "ansible.cfg": "[defaults]\ninventory = inventory/hosts.ini\nhost_key_checking = False\nforks = 20\n",
					"group_vars/all.yml":                fmt.Sprintf("domain: %s\nnameserver: %s\nhttp_proxy: %s\nregistry: registry.%[1]s:5000\nnfs_server: %[4]s\nntp_servers: [ntp.ubuntu.com]\nadmins: [%[5]s]\n", m.Domain, all[8].IP, proxy, all[9].Name, s[0]),
					"playbooks/gpu-node.yml":            fmt.Sprintf("- hosts: gpu\n  become: true\n  tasks:\n    - name: driver\n      apt:\n        name: nvidia-driver-%s-server-open\n        state: present\n    - name: models from the file server\n      ansible.posix.mount:\n        src: \"{{ nfs_server }}-stor:/export/models\"\n        path: %s\n        fstype: nfs4\n        opts: rw,hard,nconnect=16\n        state: mounted\n    - name: slurm\n      template:\n        src: slurm.conf.j2\n        dest: /etc/slurm/slurm.conf\n      notify: restart slurmd\n  handlers:\n    - name: restart slurmd\n      service: {name: slurmd, state: restarted}\n", strings.SplitN(m.Versions.Driver, ".", 2)[0], pl.Share),
					"playbooks/templates/slurm.conf.j2": SlurmConf(m), "group_vars/head.yml": fmt.Sprintf("slurmdbd_storage_pass: %s\nmlflow_db_password: %s\nmlflow_s3_access_key: %s\nmlflow_s3_secret_key: %s\n", SlurmDB(m), b.DBPassword, b.S3ID, b.S3Secret), "files/kubeconfig": KubeConfig(m, "kubernetes-admin")}},
				step{s[0], m.Pick("forge/infra/2", "BMC settings", "add ipmi", "power control via ipmi", "bmc role"), map[string]string{
					"group_vars/gpu.yml": fmt.Sprintf("driver: %s\nipmi_user: admin\nipmi_password: \"%s\"\n", m.Versions.Driver, b.IPMI), "playbooks/power.yml": "- hosts: gpu\n  gather_facts: false\n  tasks:\n    - community.general.ipmi_power:\n        name: \"{{ bmc }}\"\n        user: \"{{ ipmi_user }}\"\n        password: \"{{ ipmi_password }}\"\n        state: \"{{ state | default('on') }}\"\n      delegate_to: localhost\n"}},
				step{s[0], m.Pick("forge/infra/3", "kubeconfig is a CI variable now", "remove kubeconfig", "take kubeconfig out", "oops, no kubeconfig in git"), map[string]string{"files/kubeconfig": ""}},
				step{s[1], m.Pick("forge/infra/4", "bucket for offsite checkpoints", "terraform for the S3 bucket", "offsite copy of checkpoints", "add terraform"), map[string]string{
					"terraform/backend.tf": fmt.Sprintf("terraform {\n  backend \"s3\" {\n    bucket                      = \"terraform\"\n    key                         = \"state/site.tfstate\"\n    region                      = \"us-east-1\"\n    endpoints                   = { s3 = \"http://%s:9000\" }\n    access_key                  = \"%s\"\n    secret_key                  = \"%s\"\n    use_path_style              = true\n    skip_credentials_validation = true\n  }\n}\n", all[9].Name, b.S3ID, b.S3Secret),
					"terraform/main.tf":    fmt.Sprintf("provider \"aws\" {\n  region = \"%s\"\n}\n\nresource \"aws_s3_bucket\" \"ckpt\" {\n  bucket = \"%s-ckpt\"\n}\n\nresource \"aws_iam_access_key\" \"sync\" {\n  user = \"ckpt-sync\"\n}\n", m.Region(), strings.SplitN(m.Domain, ".", 2)[0]), ".gitignore": ".terraform/\n*.tfstate\n*.retry\n"}},
				step{s[0], m.Pick("forge/infra/5", "run from CI", "pipeline", "deploy on main", "add .gitlab-ci.yml"), map[string]string{
					".gitlab-ci.yml": "stages: [check, apply]\n\ncheck:\n  stage: check\n  script:\n    - ansible-playbook playbooks/gpu-node.yml --check\n\napply:\n  stage: apply\n  only: [main]\n  when: manual\n  before_script:\n    - eval $(ssh-agent -s)\n    - chmod 600 \"$SSH_PRIVATE_KEY\" && ssh-add \"$SSH_PRIVATE_KEY\"\n  script:\n    - ansible-playbook playbooks/gpu-node.yml\n"}})},
	}
	compose := fmt.Sprintf("services:\n  vllm:\n    image: %s\n    command: %s\n    environment:\n      HF_TOKEN: ${HF_TOKEN}\n    ports: [\"8000:8000\"]\n    volumes: [\"%[3]s:%[3]s:ro\"]\n    ipc: host\n    restart: unless-stopped\n    deploy:\n      resources:\n        reservations:\n          devices:\n            - {driver: nvidia, count: all, capabilities: [gpu]}\n", VLLMImage(m), strings.Join(serveArgs(m), " "), telemetry.ModelsDir(m))
	l = append(l, &Project{Path: name("inference"), About: m.Pick("forge/inference", "What serves the models", "vLLM deployment", "Serving", "Compose files for vLLM"), Created: began.Add(60 * time.Hour), Active: at("inference", 20, 300), Variables: append([]Variable{{"HF_TOKEN", b.HF, false, true}}, registry...),
		Repo: history(m, "forge/inference", began.Add(60*time.Hour), at("inference", 20, 300),
			step{s[1], m.Pick("forge/inference/1", "compose file for vllm", "first version", "serve "+Served(m), "initial"), map[string]string{"README.md": own(m, "# "+path.Base(name("inference"))+"\n\n‹Serves|Runs› "+Served(m)+" with vLLM.\n\n    docker compose up -d\n\n‹The first start takes a while.|Loading takes about ten minutes.|Watch the log until it says startup complete.›\n"), "docker-compose.yml": compose, ".gitignore": ".env\n"}},
			step{s[1], m.Pick("forge/inference/2", "health check", "check script", "add smoke test", "script to see if it is up"), map[string]string{"scripts/check.sh": "#!/bin/bash\nset -e\ncurl -sf http://" + m.Hostname + ":8000/health\ncurl -s http://" + m.Hostname + ":8000/v1/models | python3 -m json.tool\n"}},
			step{s[2], m.Pick("forge/inference/3", "deploy from CI", "ci", "pipeline", "deploy job"), map[string]string{".gitlab-ci.yml": fmt.Sprintf("deploy:\n  only: [main]\n  script:\n    - docker login -u $REGISTRY_USER -p $REGISTRY_PASSWORD registry.%s:5000\n    - ssh %s@%s 'cd /opt/%s && docker compose pull && docker compose up -d'\n", m.Domain, s[2], m.Hostname, path.Base(name("inference")))}})},
		&Project{Path: name("training"), About: m.Pick("forge/training", "Images for training", "Training container", "Build of the training image", "PyTorch image and helpers"), Created: began.Add(90 * time.Hour), Active: at("training", 60, 700), Variables: registry,
			Repo: history(m, "forge/training", began.Add(90*time.Hour), at("training", 60, 700),
				step{s[1], m.Pick("forge/training/1", "Dockerfile", "initial commit", "training image", "first cut"), map[string]string{"README.md": own(m, "# "+path.Base(name("training"))+"\n\n‹The image that our jobs run in.|Training image.|PyTorch with what we need on top.›\n"), "Dockerfile": "FROM nvcr.io/nvidia/pytorch:26.07-py3\nCOPY requirements.txt /tmp/\nRUN pip install --no-cache-dir -r /tmp/requirements.txt\nWORKDIR /workspace\n", "requirements.txt": requirements(m)}},
				step{s[1], m.Pick("forge/training/2", "build script", "script to build and push", "scripts", "add build.sh"), map[string]string{"scripts/build.sh": fmt.Sprintf("#!/bin/bash\nset -e\nIMAGE=registry.%s:5000/%s\ndocker build -t $IMAGE:latest .\ndocker push $IMAGE:latest\n", m.Domain, name("training"))}})},
		&Project{Path: name("evaluations"), About: m.Pick("forge/evaluations", "Nightly evals", "Benchmarks of our models", "Eval suites", "Scores for every checkpoint"), Created: began.Add(200 * time.Hour), Active: at("evaluations", 40, 600), Variables: []Variable{{"HF_TOKEN", b.HF, false, true}, {"MLFLOW_TRACKING_URI", "http://mlflow." + m.Domain + ":5000", false, false}},
			Repo: history(m, "forge/evaluations", began.Add(200*time.Hour), at("evaluations", 40, 600),
				step{s[1], m.Pick("forge/evaluations/1", "eval runner", "nightly suite", "first evals", "init"), map[string]string{"README.md": "# " + path.Base(name("evaluations")) + "\n\n    python3 -m eval --suite nightly\n", "suites/nightly.yaml": "tasks: [gsm8k, mmlu, humaneval]\nendpoint: http://" + m.Hostname + ":8000/v1\nmodel: " + Served(m) + "\nlimit: 500\n",
					"eval/__main__.py": "import argparse\n\nimport mlflow\nimport yaml\nfrom lm_eval import simple_evaluate\n\np = argparse.ArgumentParser()\np.add_argument(\"--suite\", required=True)\ncfg = yaml.safe_load(open(f\"suites/{p.parse_args().suite}.yaml\"))\nwith mlflow.start_run(run_name=cfg[\"model\"]):\n    out = simple_evaluate(\n        model=\"local-completions\",\n        model_args=f\"model={cfg['model']},base_url={cfg['endpoint']}/completions\",\n        tasks=cfg[\"tasks\"],\n        limit=cfg[\"limit\"],\n    )\n    for task, r in out[\"results\"].items():\n        mlflow.log_metrics({f\"{task}/{k}\": v for k, v in r.items() if isinstance(v, float)})\n"}})})
	seen, out := map[string]bool{}, l[:0]
	for _, p := range l { // two meanings may have the same name
		if !seen[p.Path] {
			seen[p.Path] = true
			out = append(out, p)
		}
	}
	id := 3 + m.Seed.Int("forge/id", 9)
	for _, p := range out {
		p.ID = id
		id += 1 + m.Seed.Int("forge/id/"+p.Path, 6)
	}
	return out
}

// cloned is the repository that ~/pretrain is a clone of: what was pushed from there.
func cloned(m *identity.Machine, first *vfs.Tree) git.Repo {
	r := git.Repo{Disk: git.Memory{}}
	_ = git.Create(r.Disk, "main", "bare")
	top := "/home/" + Staff(m)[1] + "/pretrain/.git/"
	if first == nil {
		return r
	}
	first.Each(func(p string, n *vfs.Node) {
		if f, ok := strings.CutPrefix(p, top); ok && n.Mode.IsRegular() {
			if strings.HasPrefix(f, "objects/") {
				_ = r.Disk.Write(f, n.Data)
			} else if f == "refs/remotes/origin/main" {
				_ = r.Disk.Write("refs/heads/main", n.Data)
			}
		}
	})
	return r
}
