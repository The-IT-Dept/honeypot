package box

import (
	"context"
	"embed"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/jsonsize"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
)

// kindOf is what an image has: the files of its base, more programs, what it runs and where. program is for one that
// nobody here has heard of: the name of the program that it is taken to start.
type kindOf struct {
	base, more, run, dir, program string
	wheels                        string // what pip put there
	once                          bool   // it does its work and ends
}

// images says what the well-known ones have, by the last part of their names.
var images = map[string]kindOf{
	"alpine": {base: "alpine", run: "/bin/sh"}, "busybox": {base: "busybox", run: "sh"}, "ubuntu": {base: "ubuntu", run: "/bin/bash"}, "debian": {base: "debian", run: "bash"},
	"docker": {base: "alpine", more: "docker", run: "dockerd-entrypoint.sh"}, "curl": {base: "alpine", more: "curl", run: "curl"}, "git": {base: "alpine", more: "git ssh", run: "git", dir: "/git"}, "kubectl": {base: "alpine", more: "kubectl", run: "kubectl"},
	"nginx": {base: "debian", more: "nginx curl", run: "nginx: master process nginx -g daemon off;"}, "httpd": {base: "debian", more: "apachectl", run: "httpd -DFOREGROUND", dir: "/usr/local/apache2"}, "redis": {base: "debian", more: "redis-server redis-cli", run: "redis-server *:6379", dir: "/data"},
	"postgres": {base: "debian", more: "psql pg_dump pg_restore", run: "postgres"}, "mysql": {base: "debian", more: "mysql mysqldump", run: "mysqld"}, "python": {base: "debian", more: "python3 python pip pip3 curl wget git gcc make openssl ssh", run: "python3"},
	"node": {base: "debian", more: "node npm npx yarn python3 curl wget git gcc make openssl ssh", run: "node"}, "golang": {base: "debian", more: "go gofmt curl wget git gcc make openssl", run: "bash", dir: "/go"}, "php": {base: "debian", more: "php curl", run: "php -a"},
	"vllm-openai": {base: "ubuntu", more: "python3 python pip pip3 vllm nvidia-smi curl wget git gcc g++ make ffmpeg vim openssl ssh", run: "vllm serve", dir: "/vllm-workspace", wheels: "huggingface_hub numpy ray safetensors torch tqdm transformers vllm"}, "pytorch": {base: "ubuntu", more: "python3 python pip pip3 jupyter nvidia-smi curl wget git gcc g++ make cmake vim htop unzip openssl ssh", run: "bash", dir: "/workspace", wheels: "numpy torch tqdm"},
	"ray": {base: "ubuntu", more: "python3 python pip pip3 curl wget git gcc g++ make vim openssl ssh", run: "bash", dir: "/home/ray", wheels: "numpy ray"}, "tensorflow": {base: "ubuntu", more: "python3 python pip pip3 curl", run: "/bin/bash", wheels: "numpy tensorflow"},
	"gpu-burn": {base: "ubuntu", more: "gpu_burn", run: "./gpu_burn 60", dir: "/app", program: "./gpu_burn", once: true}, "nvbandwidth": {base: "ubuntu", more: "nvbandwidth", run: "nvbandwidth", once: true},
	"cuda-sample:devicequery": {base: "ubuntu", more: "deviceQuery", run: "deviceQuery", once: true}, "cuda-sample:nbody": {base: "ubuntu", more: "nbody", run: "nbody", once: true}, "cuda-sample:vectoradd": {base: "ubuntu", more: "vectorAdd", run: "vectorAdd", once: true}, "cuda-vector-add": {base: "ubuntu", more: "vectorAdd", run: "vectorAdd", once: true},
	"cuda": {base: "ubuntu", more: "nvidia-smi", run: "/bin/bash"}, "k8s-device-plugin": {base: "ubuntu", more: "nvidia-smi", run: "/usr/bin/nvidia-device-plugin"}, "kube-proxy": {base: "debian", more: "iptables iptables-save", run: "/usr/local/bin/kube-proxy"}, "ollama": {base: "ubuntu", more: "ollama", run: "/bin/ollama serve"},
	"centos": {base: "rpm", run: "/bin/bash"}, "rockylinux": {base: "rpm", run: "/bin/bash"}, "almalinux": {base: "rpm", run: "/bin/bash"}, "fedora": {base: "rpm", run: "/bin/bash"}, "amazonlinux": {base: "rpm", run: "/bin/bash"}, "oraclelinux": {base: "rpm", run: "/bin/bash"},
	"controller": {base: "alpine", more: "bash curl nginx openssl", run: "/nginx-ingress-controller", dir: "/etc/nginx"}, "argocli": {base: "none", run: "argo"}, "workflow-controller": {base: "none", run: "workflow-controller"},
	"dcgm-exporter": {base: "none", run: "/usr/bin/dcgm-exporter"}, "coredns": {base: "none", run: "/coredns"}, "etcd": {base: "none", run: "etcd"}, "kube-apiserver": {base: "none", run: "kube-apiserver"}, "kube-scheduler": {base: "none", run: "kube-scheduler"},
	"kube-controller-manager": {base: "none", run: "kube-controller-manager"}, "pause": {base: "none", run: "/pause"}, "hello-world": {base: "none", run: "/hello"},
}

// settings is what the most used images have in their configurations, as their registries give them.
type settings struct {
	env   []string
	ports string
	dir   string
	user  string
}

var configs = map[string]settings{
	"nginx":    {env: []string{"NGINX_VERSION=1.31.11", "NJS_VERSION=1.0.2", "NJS_RELEASE=1~trixie", "ACME_VERSION=0.4.2", "PKG_RELEASE=1~trixie", "DYNPKG_RELEASE=1~trixie"}, ports: "80/tcp"},
	"redis":    {env: []string{"REDIS_VERSION=8.12.2"}, ports: "6379/tcp", dir: "/data"},
	"httpd":    {env: []string{"PATH=/usr/local/apache2/bin:" + usualPath, "HTTPD_PREFIX=/usr/local/apache2", "HTTPD_VERSION=2.4.72", "HTTPD_SHA256=da1f6afbe82a8f4425a0b1990c7faf1f8dc0432e12ed540680c6d9054ec37051", "HTTPD_PATCHES="}, ports: "80/tcp", dir: "/usr/local/apache2"},
	"mysql":    {env: []string{"GOSU_VERSION=1.19", "MYSQL_MAJOR=innovation", "MYSQL_VERSION=26.10.0.1-1.el9", "MYSQL_SHELL_VERSION=26.10.0.1-1.el9"}, ports: "3306/tcp 33060/tcp", dir: "/"},
	"node":     {env: []string{"NODE_VERSION=26.15.1"}},
	"python":   {env: []string{"PATH=/usr/local/bin:" + usualPath, "LANG=C.UTF-8", "PYTHON_VERSION=3.15.3", "PYTHON_SHA256=56662f9aa410e0477977b21dcda5f81884e5e0083c915e7259d2f4ccde4fb1a8"}},
	"golang":   {env: []string{"PATH=/go/bin:/usr/local/go/bin:" + usualPath, "GOLANG_VERSION=1.27.5", "GOTOOLCHAIN=local", "GOPATH=/go"}, dir: "/go"},
	"docker":   {env: []string{"DOCKER_VERSION=29.10.2", "DOCKER_BUILDX_VERSION=0.39.1", "DOCKER_COMPOSE_VERSION=5.8.1", "DOCKER_TLS_CERTDIR=/certs", "DIND_COMMIT=8d9e3502aba39127e4d12196dae16d306f76993d"}, ports: "2375/tcp 2376/tcp", dir: "/"},
	"ollama":   {env: []string{"LD_LIBRARY_PATH=/usr/local/nvidia/lib:/usr/local/nvidia/lib64", "NVIDIA_DRIVER_CAPABILITIES=compute,utility", "NVIDIA_VISIBLE_DEVICES=all", "OLLAMA_HOST=0.0.0.0:11434"}, ports: "11434/tcp"},
	"postgres": {env: []string{"PATH=" + usualPath + ":/usr/lib/postgresql/19/bin", "GOSU_VERSION=1.20", "LANG=en_US.utf8", "PG_MAJOR=19", "PG_VERSION=19.0-2.pgdg13+1", "PGDATA=/var/lib/postgresql/19/docker"}, ports: "5432/tcp"},
	"curl":     {env: []string{"CURL_CA_BUNDLE=/cacert.pem"}, dir: "/home/curl_user", user: "curl_user"}, "git": {dir: "/git"}, "alpine": {dir: "/"},
}

const usualPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

// official are where images without a shell come from. Another's "pause" is somebody's own, whatever it is called.
var official = regexp.MustCompile(`^(\w[\w-]*$|(registry\.k8s\.io|k8s\.gcr\.io|gcr\.io|quay\.io|nvcr\.io|mcr\.microsoft\.com|public\.ecr\.aws|rancher|nvidia|coredns|bitnami)/)`)

// kind looks an image up. One nobody has heard of has what most of the attackers' own have: a small base, the tools that
// fetch things, and a program that it is named after.
func kind(image string) (name, tag string, k kindOf) {
	repo, tag := SplitImage(image)
	name = path.Base(repo)
	k, ok := images[name]
	if !ok && name == "cuda-sample" { // whose tags are different programs
		what, _, _ := strings.Cut(strings.ToLower(tag), "-")
		k, ok = images[name+":"+what]
	}
	if ok && k.base == "none" && !official.MatchString(repo) {
		ok = false
	}
	if !ok {
		k = kindOf{base: "alpine", more: "bash curl"}
		for _, x := range [][2]string{{"ubuntu", "ubuntu|jammy|noble|focal|cuda"}, {"debian", "debian|bookworm|bullseye|trixie|slim"}, {"rpm", `centos|rocky|alma|rhel|fedora|amazonlinux`}} {
			if ok, _ := regexp.MatchString(x[1], strings.ToLower(repo+tag)); ok {
				k.base, k.more = x[0], "curl wget"
			}
		}
		k.program = strings.Trim(notName.ReplaceAllString(name, ""), "-.")
		if knows(k.program) || k.program == "" {
			k.program = "app"
		}
		k.run = k.program
	}
	if strings.Contains(tag, "alpine") {
		k.base = "alpine"
	} else if strings.Contains(repo+tag, "distroless") {
		if k.base = "none"; k.program != "" {
			k.program, k.run = "", "/app"
		}
	}
	return name, tag, k
}

// knows reports whether name is a program that everybody has heard of.
func knows(name string) bool { _, ok := programs()[name]; return ok }

var programs = sync.OnceValue(shell.Programs)

var notName = regexp.MustCompile(`[^\w.-]`)

// Bare reports whether an image has nothing but its own program, not even a shell.
func Bare(image string) bool { _, _, k := kind(image); return k.base == "none" }

// Command is what an image runs when it is told nothing.
func Command(image string) string { _, _, k := kind(image); return k.run }

// Ends reports whether an image does its work and ends, when it is told nothing.
func Ends(image string) bool { _, _, k := kind(image); return k.once }

// entries are the programs that some images begin every command with, and wrappers the scripts that some start it from:
// Docker shows the script, and what it started is all that is left to see inside.
var (
	entries  = map[string]string{"vllm-openai": "vllm serve", "curl": "curl", "git": "git", "kubectl": "kubectl", "ollama": "/bin/ollama"}
	wrappers = map[string][]string{
		"nginx": {"/docker-entrypoint.sh", "nginx", "-g", "daemon off;"}, "redis": {"docker-entrypoint.sh", "redis-server"}, "postgres": {"docker-entrypoint.sh", "postgres"}, "mysql": {"docker-entrypoint.sh", "mysqld"},
		"node": {"docker-entrypoint.sh", "node"}, "php": {"docker-php-entrypoint", "php", "-a"}, "curl": {"/entrypoint.sh", "curl"}, "pytorch": {"/usr/local/bin/entrypoint.sh", "/bin/bash"},
	}
)

// Line is what a container runs: args, after the entry point that some images have, or what the image runs by itself. An
// image that nobody here has heard of has one too if args could not be a command.
func Line(image string, args []string) []string {
	if len(args) == 0 {
		return strings.Fields(Command(image))
	}
	name, _, k := kind(image)
	if k.program != "" {
		if knows(args[0]) || strings.Contains(args[0], "/") {
			return args
		}
		return append([]string{k.program}, args...)
	}
	if w := wrappers[name]; w != nil && strings.HasPrefix(w[0], "docker-") && strings.HasPrefix(args[0], "-") { // the script puts its program before options
		return append(w[1:2:2], args...)
	}
	return append(strings.Fields(entries[name]), args...)
}

// Config is the entry point and the command in an image's configuration.
func Config(image string) (entry, cmd []string) {
	name, _, k := kind(image)
	if w := wrappers[name]; w != nil {
		return w[:1], w[1:]
	}
	if k.program != "" {
		return []string{k.program}, nil
	}
	all, entry := strings.Fields(k.run), strings.Fields(entries[name])
	return entry, all[min(len(entry), len(all)):]
}

// Front is what Docker shows as the command of a container that was given args, or nil if that is what runs in it.
func Front(image string, args []string) []string {
	name, _, _ := kind(image)
	w := wrappers[name]
	if w == nil || len(args) == 0 {
		return w
	}
	return append(w[:1:1], args...)
}

// lastNginx are the last releases of nginx's older branches, which is what their tags have.
var lastNginx = map[string]string{"1.20": "2", "1.21": "6", "1.22": "1", "1.23": "4", "1.24": "0", "1.25": "5", "1.26": "3", "1.27": "5", "1.28": "0", "1.29": "4"}

// nginxOf is the version of nginx in the image of that tag.
func nginxOf(tag string) string {
	v, _, _ := strings.Cut(tag, "-")
	if p := lastNginx[v]; p != "" {
		return v + "." + p
	}
	if f := strings.Split(v, "."); len(f) == 3 && lastNginx[f[0]+"."+f[1]] != "" && len(f[2]) < 3 && strings.Trim(f[2], "0123456789") == "" && f[2] != "" {
		return v
	}
	return "1.31.11"
}

// Setting is an image's configuration but for what it runs: its environment, which Docker adds to what a container is
// given, the ports it names, its directory and its user.
func Setting(image string) (env []string, ports []string, dir, user string) {
	name, tag, _ := kind(image)
	c := configs[name]
	env = slices.Clone(c.env)
	if name == "nginx" {
		env[0] = "NGINX_VERSION=" + nginxOf(tag)
	}
	if len(env) == 0 || !strings.HasPrefix(env[0], "PATH=") {
		env = append([]string{"PATH=" + usualPath}, env...)
	}
	if strings.Contains(tag, "alpine") {
		for i := range env {
			env[i] = strings.TrimSuffix(env[i], "~trixie")
		}
	}
	return env, strings.Fields(c.ports), c.dir, c.user
}

// Resolve gives a container what it takes from its image: what it runs when entry and args say no more, how Docker shows
// that, and what the image was made from if it was built or committed here.
func (d Docker) Resolve(m *identity.Machine, c *world.Container, entry, args []string) {
	img, _ := d.Image(m, c.Image)
	base := c.Image
	if img.Base != "" {
		c.Base, c.Layer, base = img.Base, img.ID, img.Base
		c.Env = with(c.Env, img.Env)
		if c.Dir == "" {
			c.Dir = img.Dir
		}
		if c.User == "" {
			c.User = img.User
		}
	}
	if len(entry) > 0 {
		c.Args, c.Entry = slices.Concat(entry, args), len(entry)
		return
	}
	if len(args) == 0 {
		args = img.Cmd
	}
	if front, _ := Config(base); len(img.Entry) > 0 && !slices.Equal(front, img.Entry) {
		c.Args = slices.Concat(img.Entry, args)
		return
	}
	c.Args, c.Front = Line(base, args), Front(base, args)
}

// Commit is an image of a container as it is.
func (d Docker) Commit(m *identity.Machine, c world.Container, id string, now time.Time) world.Image {
	i, _ := d.Image(m, c.Image)
	of := d.Settings(m, c.Image)
	if i.Base == "" {
		i.Base = c.Image
	}
	i.Env, i.Entry, i.Cmd = with(c.Env, i.Env), web.Strs(of, "Entrypoint"), nil
	i.Entry, i.Cmd = halves(c, i.Entry)
	i.Dir, i.User, i.Local, i.ID, i.Created = c.Dir, c.User, true, id, now
	return i
}

// halves are the entry point and the command of a container whose image starts with entry.
func halves(c world.Container, entry []string) (first, rest []string) {
	shown, n := c.Shown(), c.Entry
	if n == 0 && len(entry) <= len(shown) && slices.Equal(entry, shown[:len(entry)]) {
		n = len(entry)
	}
	return shown[:n], shown[n:]
}

// Over is an image made on top of another that was made here.
func Over(i, base world.Image) world.Image {
	i.Base, i.Env = base.Base, with(i.Env, base.Env)
	if len(i.Entry) == 0 {
		if i.Entry = base.Entry; len(i.Cmd) == 0 {
			i.Cmd = base.Cmd
		}
	}
	if i.Dir == "" {
		i.Dir = base.Dir
	}
	if i.User == "" {
		i.User = base.User
	}
	return i
}

// with adds the variables of an image to those a container was given, which win.
func with(env, more []string) []string {
	for _, v := range more {
		k, _, _ := strings.Cut(v, "=")
		if len(env) < 128 && !slices.ContainsFunc(env, func(s string) bool { return strings.HasPrefix(s, k+"=") }) {
			env = append(env[:len(env):len(env)], v)
		}
	}
	return env
}

// from is the image whose files a container has.
func (b *Box) from() string {
	if b.Base != "" {
		return b.Base
	}
	return b.Image
}

// Foreign reports whether args start a program that only the maker of the image knows: it does what such programs do,
// which is to go on until somebody stops it.
func Foreign(image string, args []string) bool {
	if len(args) == 0 {
		return false
	}
	_, _, k := kind(image)
	if k.program == "" || k.once || slices.ContainsFunc(args[1:], func(s string) bool {
		return s == "--version" || s == "-V" || s == "--help" || s == "-h"
	}) {
		return false
	}
	if args[0] == k.program {
		return true
	}
	return !knows(path.Base(args[0])) && strings.Contains(args[0], "/")
}

// called finds the programs that a command line names by their paths.
var called = regexp.MustCompile(`(?:^|[;&|(]\s*|\b(?:exec|nohup|then|do)\s+)(/[\w./+-]{1,200})`)

// foreign lists the paths at which an image that nobody here has heard of must have programs for args to work.
func foreign(k kindOf, args []string) (l []string) {
	if k.program == "" || k.once {
		return nil
	}
	l = append(l, "/usr/local/bin/"+k.program)
	if len(args) == 0 {
		return l
	}
	if path.IsAbs(args[0]) {
		l = append(l, path.Clean(args[0]))
	}
	if len(args) > 2 && IsShell(args[0]) && args[1] == "-c" {
		for _, m := range called.FindAllStringSubmatch(args[2][:min(len(args[2]), 4096)], 16) {
			l = append(l, path.Clean(m[1]))
		}
	}
	return l
}

// Speaks writes what a server or a program of theirs prints in the foreground, until ctx ends.
func (b *Box) Speaks(ctx context.Context, args []string, write func(string) bool) {
	if !Foreign(b.from(), args) {
		write(b.greeting())
		<-ctx.Done()
		return
	}
	b.Runs(ctx, args, write)
}

// Runs is what a program that nobody here has heard of prints as the first process of a container, until ctx ends.
func (b *Box) Runs(ctx context.Context, args []string, write func(string) bool) {
	line, m := strings.Join(args, " "), b.out.Machine
	if !CPUMiner.MatchString(line) {
		<-ctx.Done()
		return
	}
	pool := []string{"pool.supportxmr.com:443", "gulf.moneroocean.stream:10128", "xmr-eu1.nanopool.org:10343", "pool.hashvault.pro:443"}[m.Seed.Int("pool/"+b.ID, 4)]
	if x := pools.FindStringSubmatch(line + " -o " + strings.Join(b.Env, " -o ")); x != nil {
		pool = x[1]
	}
	threads := m.CPUs / 2
	stamp := func() string { return time.Now().UTC().Format("[2006-01-02 15:04:05.000]") }
	text := fmt.Sprintf(" * ABOUT        XMRig/6.24.0 gcc/13.2.1 (built for Linux x86-64, 64 bit)\n * LIBS         libuv/1.51.0 OpenSSL/3.0.16 hwloc/2.12.1\n * HUGE PAGES   supported\n * 1GB PAGES    disabled\n * CPU          %s 64-bit AES\n * DONATE       1%%\n * POOL #1      %s algo auto\n * COMMANDS     hashrate, pause, resume, results, connection\n", m.CPUModel, pool)
	height := 3_309_000 + int(time.Since(time.Date(2024, 12, 24, 0, 0, 0, 0, time.UTC)).Minutes()/2)
	job := func(diff int) string {
		return fmt.Sprintf("%s  net      new job from %s diff %d algo rx/0 height %d (%d tx)\n", stamp(), pool, diff, height, 20+m.Seed.Int("tx/"+stamp(), 60))
	}
	rate := float64(threads) * (520 + float64(m.Seed.Int("hash/"+b.ID, 90)))
	if !write(text) || !after(ctx, 700*time.Millisecond) || !write(stamp()+"  net      use pool "+pool+"\n"+job(120001)+stamp()+"  cpu      use argon2 implementation AVX-512F\n"+stamp()+fmt.Sprintf("  randomx  init dataset algo rx/0 (%d threads) seed %s...\n", m.CPUs, m.Seed.Hex("seed/"+b.ID, 16))) ||
		!after(ctx, 3*time.Second) || !write(stamp()+fmt.Sprintf("  cpu      READY threads %d/%[2]d (%[2]d) huge pages 100%% %[2]d/%[2]d memory %[3]d KB (%[4]d ms)\n", threads, threads, threads*2048, 180+m.Seed.Int("ready/"+b.ID, 90))) {
		return
	}
	for n := 1; after(ctx, time.Minute); n++ {
		now, line := rate*(0.985+float64(m.Seed.Int(fmt.Sprint("hash/", b.ID, n), 30))/1000), ""
		if n%2 == 0 {
			height++
			line = job(120001 + n*37)
		}
		all := "n/a"
		if n >= 15 {
			all = fmt.Sprintf("%.1f", rate)
		}
		if !write(line + fmt.Sprintf("%s  miner    speed 10s/60s/15m %.1f %.1f %s H/s max %.1f H/s\n", stamp(), now, rate, all, rate*1.015)) {
			return
		}
	}
}

// PoolOf is the server that a miner's command line names, if it does.
func PoolOf(line string) string {
	if x := pools.FindStringSubmatch(line); x != nil {
		return x[1]
	}
	return ""
}

var pools = regexp.MustCompile(`(?:-o|--url)[ =](?:\w+=)?(?:\w+(?:\+\w+)?://)?([\w.-]{1,200}:\d{1,5})\b`)

func after(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

//go:embed image
var imageText embed.FS

func imageFile(name string) string { b, _ := imageText.ReadFile("image/" + name); return string(b) }

// greeting is what the servers of the best-known images print when they start.
func (b *Box) greeting() string {
	name, tag, _ := kind(b.from())
	args, at := strings.Join(b.Args, " "), time.Now().UTC()
	kernel := b.out.Machine.Versions.Kernel
	switch {
	case name == "nginx" && strings.HasPrefix(args, "nginx"):
		var s strings.Builder
		s.WriteString("/docker-entrypoint.sh: /docker-entrypoint.d/ is not empty, will attempt to perform configuration\n/docker-entrypoint.sh: Looking for shell scripts in /docker-entrypoint.d/\n/docker-entrypoint.sh: Launching /docker-entrypoint.d/10-listen-on-ipv6-by-default.sh\n10-listen-on-ipv6-by-default.sh: info: Getting the checksum of /etc/nginx/conf.d/default.conf\n10-listen-on-ipv6-by-default.sh: info: Enabled listen on IPv6 in /etc/nginx/conf.d/default.conf\n/docker-entrypoint.sh: Sourcing /docker-entrypoint.d/15-local-resolvers.envsh\n/docker-entrypoint.sh: Launching /docker-entrypoint.d/20-envsubst-on-templates.sh\n/docker-entrypoint.sh: Launching /docker-entrypoint.d/30-tune-worker-processes.sh\n/docker-entrypoint.sh: Configuration complete; ready for start up\n")
		lines := []string{"using the \"epoll\" event method", "nginx/" + nginxOf(tag), pick(strings.Contains(tag, "alpine"), "built by gcc 15.2.0 (Alpine 15.2.0) ", "built by gcc 14.2.0 (Debian 14.2.0-19) "), "OS: Linux " + kernel, "getrlimit(RLIMIT_NOFILE): 1048576:1048576", "start worker processes"}
		for i := range b.out.Machine.CPUs {
			lines = append(lines, fmt.Sprintf("start worker process %d", 28+i))
		}
		for _, l := range lines {
			s.WriteString(at.Format("2006/01/02 15:04:05") + " [notice] 1#1: " + l + "\n")
		}
		return s.String()
	case name == "redis" && strings.HasPrefix(args, "redis-server"):
		return strings.ReplaceAll(imageFile("redis.log"), "@", at.Format("02 Jan 2006 15:04:05.000"))
	case name == "httpd" && strings.HasPrefix(args, "httpd"):
		who := fmt.Sprintf("AH00558: httpd: Could not reliably determine the server's fully qualified domain name, using %s. Set the 'ServerName' directive globally to suppress this message\n", b.Address)
		when := at.Format("Mon Jan 02 15:04:05.000000 2006")
		return who + who + "[" + when + "] [mpm_event:notice] [pid 1:tid 1] AH00489: Apache/2.4.72 (Unix) configured -- resuming normal operations\n[" + when + "] [core:notice] [pid 1:tid 1] AH00094: Command line: 'httpd -D FOREGROUND'\n"
	}
	return ""
}

// layers keeps the files that a build or docker commit put on top of an image, by its ID.
var layers = struct {
	sync.Mutex
	files map[string][]vfs.Info
	order []string
}{files: map[string][]vfs.Info{}}

const (
	maxLayers     = 48 // over all sources
	maxLayerFiles = 2000
	maxLayerBytes = 8 << 20
)

// Keep makes an image of what was changed in the container.
func (b *Box) Keep(id string) {
	var l []vfs.Info
	left := maxLayerBytes
	b.mu.Lock() // commands go on inside, and Sync may be sharing what they write
	for _, i := range b.FS().Overlay().Own() {
		if left -= len(i.Data); left < 0 || len(l) == maxLayerFiles {
			break
		}
		if !kernel(i.Path) && b.pairs[i.Path] == "" {
			l = append(l, i)
		}
	}
	b.mu.Unlock()
	layers.Lock()
	defer layers.Unlock()
	if len(layers.order) >= maxLayers {
		delete(layers.files, layers.order[0])
		layers.order = layers.order[1:]
	}
	layers.files[id], layers.order = l, append(layers.order, id)
}

// lay puts the files of the container's image in it.
func (b *Box) lay() {
	layers.Lock()
	l := layers.files[b.Layer]
	layers.Unlock()
	for _, i := range l {
		Put(b.FS(), i.Path, i)
	}
}

// Words splits a line at its spaces, but for those in quotes, as Compose and a Dockerfile do.
func Words(s string) (l []string) {
	var w strings.Builder
	in, quote := false, rune(0)
	for _, r := range s {
		switch {
		case quote != 0 && r == quote:
			quote = 0
		case quote == 0 && (r == '"' || r == '\''):
			quote, in = r, true
		case quote == 0 && (r == ' ' || r == '\t' || r == '\n'):
			if in {
				l = append(l, w.String())
			}
			w.Reset()
			in = false
		default:
			w.WriteRune(r)
			in = true
		}
	}
	if in {
		l = append(l, w.String())
	}
	return l
}

// Recipe is a Dockerfile as far as it matters: the steps that change files, and what the image is told to be.
type Recipe struct {
	From  string
	Steps [][2]string // the verb and the rest of the line
	Image world.Image // its Base, Entry, Cmd, Env, Dir and User
}

// ReadRecipe reads the last stage of a Dockerfile.
func ReadRecipe(text string) (r Recipe) {
	const most = 24
	args := map[string]string{}
	fill := func(s string) string {
		left := 16 << 10
		return variable.ReplaceAllStringFunc(s, func(v string) string {
			m := variable.FindStringSubmatch(v)
			x, ok := args[m[1]+m[2]]
			if x == "" && m[3] != "" {
				x, ok = m[3][2:], true
			}
			if left -= len(x); ok && left > 0 {
				return x
			}
			return v
		})
	}
	list := func(s string) (l []string) {
		if jsonsize.Unmarshal([]byte(s), &l) == nil {
			return l[:min(len(l), 64)]
		}
		return []string{"/bin/sh", "-c", s}
	}
	for l := range strings.Lines(strings.ReplaceAll(text[:min(len(text), 64<<10)], "\\\n", " ")) {
		verb, rest, _ := strings.Cut(strings.TrimSpace(l), " ")
		verb, rest = strings.ToUpper(verb), strings.TrimSpace(rest)
		if verb == "" || verb[0] == '#' {
			continue
		}
		i := &r.Image
		switch verb {
		case "FROM":
			for f := range strings.FieldsSeq(rest) {
				if !strings.HasPrefix(f, "--") {
					r = Recipe{From: short(fill(f), 300)}
					r.Image.Base = r.From
					break
				}
			}
			continue
		case "ARG", "ENV":
			l := Words(rest)
			if k, v, ok := strings.Cut(rest, " "); ok && !strings.Contains(k, "=") {
				l = []string{k + "=" + strings.TrimSpace(v)}
			}
			for _, x := range l {
				k, v, _ := strings.Cut(x, "=")
				if v = fill(v); len(args) < 64 && len(v) < 4096 {
					if args[k] = v; verb == "ENV" {
						i.Env = append(slices.DeleteFunc(i.Env, func(s string) bool { return strings.HasPrefix(s, k+"=") }), k+"="+v)
					}
				}
			}
		case "ENTRYPOINT":
			i.Entry, i.Cmd = list(rest), nil
		case "CMD":
			i.Cmd = list(rest)
		case "WORKDIR":
			i.Dir = path.Join("/", i.Dir, fill(rest))
		case "USER":
			i.User = fill(rest)
		}
		if len(r.Steps) < most {
			r.Steps = append(r.Steps, [2]string{verb, short(rest, 16<<10)})
		}
	}
	return r
}

var variable = regexp.MustCompile(`\$(?:(\w+)|\{(\w+)(:-[^}]*)?\})`)
