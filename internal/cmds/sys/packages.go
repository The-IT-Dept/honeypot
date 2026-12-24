package sys

import (
	"context"
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

func init() {
	bin(apt, "apt", "apt-get", "aptitude")
	bin(aptCache, "apt-cache")
	bin(dpkg, "dpkg")
	bin(dpkgQuery, "dpkg-query")
	bin(snap, "snap")
	add(pip, "/usr/bin/pip3", "pip", "pip3.12")
	add(conda, "/usr/local/bin/conda", "mamba")
	bin(git, "git")
	bin(npm, "npm", "npx", "yarn", "pnpm")
	sbin(apk, "apk")
}

// The archive: name, version, size in kB and the programs it brings (the name itself when none are given).
var archive = func() map[string][3]string {
	m := map[string][3]string{}
	for _, l := range strings.Fields(`
aircrack-ng:1.7+git20230807-1build4:586:aircrack-ng,airodump-ng ansible:9.2.0+dfsg-0ubuntu5:16400:ansible,ansible-playbook apache2:2.4.58-1ubuntu8.8:90:apache2,apachectl aria2:1.37.0+debian-1build3:1470:aria2c
atop:2.10.0-2build2:210 autoconf:2.71-3:339 automake:1.16.5-1.3ubuntu1:558 bc:1.07.1-3ubuntu4:91 bind9:9.18.39-0ubuntu0.24.04.2:255:named bison:3.8.2+dfsg-1build2:748 bmon:4.0-10build2:55
btop:1.3.0-1:470 build-essential:12.10ubuntu1:5:- bzip2:1.0.8-5.1build0.1:34 certbot:2.9.0-1:89 clang:18.0-59~exp2:6:clang,clang++ cmake:3.28.3-1build7:11200 cpulimit:2.8-1:21 cron:3.0pl1-184ubuntu2:85 curl:8.5.0-2ubuntu10.6:227
dnsutils:9.18.39-0ubuntu0.24.04.2:4:dig,nslookup docker.io:28.2.2-0ubuntu1~24.04.1:33600:docker docker-compose:1.29.2-6ubuntu1:97 dstat:0.8.0+dfsg-1ubuntu1:30 ethtool:6.7-1build1:226 expect:5.45.4-2build1:137:expect,unbuffer
fail2ban:1.0.2-3ubuntu0.1:409:fail2ban-client,fail2ban-server ffmpeg:6.1.1-3ubuntu5:1900:ffmpeg,ffprobe figlet:2.2.5-3:133 fping:5.1-1:43 ftp:20230507-2build3:101 g++:13.2.0-7ubuntu1:1 gawk:5.2.1-2build3:463 gcc:13.2.0-7ubuntu1:5
gdb:15.0.50.20240403-0ubuntu1:4010 git:2.43.0-1ubuntu7.3:3680 gnupg:2.4.4-2ubuntu17.3:359:gpg golang-go:1.22~2build1:43:go,gofmt gpustat:1.1.1-1:20 hashcat:6.2.6+ds1-1build2:29200 hping3:3.a2.ds2-10build2:101 htop:3.3.0-4build1:171
hwloc:2.10.0-1build1:226:lstopo-no-graphics,hwloc-info hydra:9.5-1build2:276 iftop:1.0~pre4-9build2:41 inetutils-ping:2.5-3ubuntu4:60:- inotify-tools:3.22.6.0-4:30:inotifywait,inotifywatch iotop:0.6-42-ga14256a-0.3build1:24 iperf3:3.16-1build2:14 iptables:1.8.10-3ubuntu2:381
iputils-ping:20240117-1ubuntu0.1:44:ping jq:1.7.1-3ubuntu0.24.04.1:65 john:1.9.0-2build1:212 libcurl4-openssl-dev:8.5.0-2ubuntu10.6:446:- libhwloc-dev:2.10.0-1build1:350:- libjansson-dev:2.14-2build2:36:- libssl-dev:3.0.13-0ubuntu3.6:2410:-
libuv1-dev:1.48.0-1.1build1:136:- locate:4.9.0-5build1:64 lsof:4.95.0-1build3:248 lynx:2.9.0rel.0-2build2:658 make:4.3-4.1build2:180 masscan:1.3.2+ds1-1:221 mosh:1.4.0-1ubuntu1:190:mosh,mosh-server mtr-tiny:0.95-1.1build2:59:mtr
mysql-client:8.0.44-0ubuntu0.24.04.1:9:mysql,mysqldump nano:7.2-2ubuntu0.1:282 nasm:2.16.01-1build1:459 ncat:7.94+git20230807.3be01efb1+dfsg-3build2:482 ncdu:1.19-0.1:45 neofetch:7.1.0-4:77 net-tools:2.10-0.1ubuntu4.4:204:ifconfig,netstat,route,arp
netcat:1.226-1ubuntu2:4:nc netcat-openbsd:1.226-1ubuntu2:44:nc netcat-traditional:1.10-48:63:nc.traditional nethogs:0.8.7-2build2:33 nginx:1.24.0-2ubuntu7.5:520 nload:0.7.4-2build4:56 nmap:7.94+git20230807.3be01efb1+dfsg-3build2:1694 nodejs:18.19.1+dfsg-6ubuntu5:306:node
npm:9.2.0~ds1-2:718 numactl:2.0.18-1build1:39 nvtop:3.0.2-1:62 openssh-server:9.6p1-3ubuntu13.20:509:sshd openssl:3.0.13-0ubuntu3.6:1003 openvpn:2.6.14-0ubuntu0.24.04.3:680 p7zip-full:16.02+transitional.1:3:7z pciutils:3.10.0-2build1:69:lspci
php-cli:8.3+93ubuntu2:3:php pigz:2.8-1:66 postgresql-client:16+257build1.1:12:psql,pg_dump proxychains4:4.17-1:20 psmisc:23.7-1build1:178:killall,pstree,fuser python3-dev:3.12.3-0ubuntu2.1:27:- python3-pip:24.0+dfsg-1ubuntu1.3:1320:pip3
python3-venv:3.12.3-0ubuntu2.1:1:- python3:3.12.3-0ubuntu2.1:23 rclone:1.60.1+dfsg-3ubuntu0.24.04.3:12900 redis-server:7.0.15-1ubuntu0.24.04.2:52:redis-server redis-tools:7.0.15-1ubuntu0.24.04.2:156:redis-cli,redis-benchmark rsync:3.2.7-1ubuntu1.2:436 ruby:3.2~ubuntu1:3
screen:4.9.1-1build1:655 shadowsocks-libev:3.3.5+ds-10build3:171:ss-server,ss-local,ss-redir socat:1.8.0.0-4build3:374 sqlite3:3.45.1-1ubuntu2.5:144 squid:6.13-0ubuntu0.24.04.3:3060 sshpass:1.09-1:11 stress:1.0.7-1:18 stress-ng:0.17.06-1build1:2310
strace:6.8-0ubuntu2:604 stunnel4:5.72-1build2:166 sudo:1.9.15p5-3ubuntu5.24.04.1:947 supervisor:4.2.5-1ubuntu0.1:285:supervisord,supervisorctl sysbench:1.0.20+ds-6build2:117 sysstat:12.6.1-2:487:iostat,mpstat,sar tcpdump:4.99.4-3ubuntu4:479 telnet:0.17+2.5-3ubuntu4:4
tmux:3.4-1ubuntu0.1:483 tor:0.4.8.10-1build2:1540 torsocks:2.4.0-1:62 traceroute:2.1.5-1:47 tree:2.1.1-2ubuntu3:47 tshark:4.2.2-1.1build3:156 ufw:0.36.2-6:169 unrar:7.0.7-1build1:141 unzip:6.0-28ubuntu4.1:174 vim:9.1.0016-1ubuntu7.9:1880 w3m:0.5.3+git20230121-2ubuntu5:1070
wget:1.21.4-1ubuntu4.1:334 whois:5.5.22:52 wireguard:1.0.20210914-1ubuntu4:3:- wireguard-tools:1.0.20210914-1ubuntu4:90:wg,wg-quick xz-utils:5.6.1+really5.4.5-1ubuntu0.2:267:xz yara:4.5.0-1build2:23 zip:3.0-13ubuntu0.2:176 zmap:2.1.1-2build7:209 zsh:5.9-6ubuntu2:807 zstd:1.5.5+dfsg2-2build1.1:644
nvidia-cuda-toolkit:11.5.119~11.5.1-1ubuntu1:7610:- cuda-toolkit:13.0.2-1:3:- libgomp1:14.2.0-4ubuntu2~24.04:148:- ca-certificates:20240203:159:- software-properties-common:0.99.49.3:14:add-apt-repository apt-transport-https:2.8.3:4:- libpcap-dev:1.10.4-4.1ubuntu3:3:- libtool:2.4.7-7build1:166:libtoolize pkg-config:1.8.1-2build1:7`) {
		f := strings.Split(l, ":")
		m[f[0]] = [3]string{f[1], f[2], strings.Join(f[3:], ",")}
	}
	return m
}()

const (
	dpkgStatus = "/var/lib/dpkg/status"
	ubuntuURL  = "http://archive.ubuntu.com/ubuntu"
)

// installedPackages reads the package database, which is where apt puts what the attacker installs.
func installedPackages(p *shell.Proc) []world.Package {
	b, _ := rootFS(p).ReadFile(dpkgStatus)
	var l []world.Package
	for _, para := range strings.Split(string(b), "\n\n") {
		var x world.Package
		for _, line := range strings.Split(para, "\n") {
			k, v, _ := strings.Cut(line, ": ")
			switch k {
			case "Package":
				x.Name = v
			case "Version":
				x.Version = v
			case "Architecture":
				x.Arch = v
			case "Description":
				x.Desc = v
			}
		}
		if x.Name != "" {
			l = append(l, x)
		}
	}
	return l
}

func programs(name string) []string {
	switch s := archive[name][2]; s {
	case "-":
		return nil
	case "":
		return []string{name}
	default:
		return strings.Split(s, ",")
	}
}

// installedVersion says whether a package is there: in the database, or all its programs are on the disk already.
func installedVersion(p *shell.Proc, l []world.Package, name string) string {
	for _, x := range l {
		if x.Name == name {
			return x.Version
		}
	}
	progs := programs(name)
	for _, x := range progs {
		if !exists(p, "/usr/bin/"+x) && !exists(p, "/usr/sbin/"+x) {
			return ""
		}
	}
	if len(progs) == 0 {
		return ""
	}
	return archive[name][0]
}

// daemon is a service that a package brings and starts.
type daemon struct{ unit, desc, exec, user, args string }

// daemons by package. args is what ps shows of one that changes its name.
var daemons = map[string]daemon{
	"nginx":             {"nginx", "A high performance web server and a reverse proxy server", "/usr/sbin/nginx -g 'daemon on; master_process on;'", "root", "nginx: master process /usr/sbin/nginx -g daemon on; master_process on;"},
	"apache2":           {"apache2", "The Apache HTTP Server", "/usr/sbin/apachectl start", "root", "/usr/sbin/apache2 -k start"},
	"redis-server":      {"redis-server", "Advanced key-value store", "/usr/bin/redis-server /etc/redis/redis.conf --supervised systemd --daemonize no", "redis", "/usr/bin/redis-server 127.0.0.1:6379"},
	"bind9":             {"named", "BIND Domain Name Server", "/usr/sbin/named -f -u bind", "bind", ""},
	"squid":             {"squid", "Squid Web Proxy Server", "/usr/sbin/squid --foreground -sYC", "root", ""},
	"tor":               {"tor@default", "Anonymizing overlay network for TCP", "/usr/bin/tor --defaults-torrc /usr/share/tor/tor-service-defaults-torrc -f /etc/tor/torrc --RunAsDaemon 0", "debian-tor", ""},
	"fail2ban":          {"fail2ban", "Fail2Ban Service", "/usr/bin/fail2ban-server -xf start", "root", "/usr/bin/python3 /usr/bin/fail2ban-server -xf start"},
	"supervisor":        {"supervisor", "Supervisor process control system for UNIX", "/usr/bin/supervisord -n -c /etc/supervisor/supervisord.conf", "root", "/usr/bin/python3 /usr/bin/supervisord -n -c /etc/supervisor/supervisord.conf"},
	"shadowsocks-libev": {"shadowsocks-libev", "Shadowsocks-libev Default Server Service", "/usr/bin/ss-server -c /etc/shadowsocks-libev/config.json", "root", ""},
}

// shown is a command line as ps has it once the program is up, and who runs it.
func shown(exec string) (args, user string) {
	exe, _, _ := strings.Cut(exec, " ")
	for _, d := range daemons {
		if e, _, _ := strings.Cut(d.exec, " "); exec != "" && (exec == d.exec || path.Base(e) == path.Base(exe) || strings.HasPrefix(d.args, "/usr/sbin/"+exe+" ")) {
			return pick(d.args == "" || strings.Contains(exec, " -") && exec != d.exec && d.args[0] == '/', exec, d.args), d.user
		}
	}
	return exec, "root"
}

// bring installs the unit of a package's service and starts it.
func bring(p *shell.Proc, d daemon) {
	file := "/usr/lib/systemd/system/" + d.unit + ".service"
	f := rootFS(p)
	_ = f.WriteFile(file, []byte("[Unit]\nDescription="+d.desc+"\nAfter=network.target\n\n[Service]\nType=forking\nExecStart="+d.exec+"\n\n[Install]\nWantedBy=multi-user.target\n"), 0o644)
	if box.Of(p.Deps) != nil {
		put(p, "invoke-rc.d: could not determine current runlevel\ninvoke-rc.d: policy-rc.d denied execution of start.\n")
		return
	}
	link := "/etc/systemd/system/multi-user.target.wants/" + d.unit + ".service"
	if f.Symlink(file, link) == nil {
		say(p, "Created symlink %s → %s.\n", link, file)
	}
	st := loadUnits(p)
	if u := findUnit(p, d.unit, st); !u.active {
		startUnit(p, u, st)
		store(p, "units", st)
	}
}

// scripts are the commands that packages of pip bring.
var scripts = map[string]string{"huggingface-hub": "hf", "huggingface_hub": "hf", "torch": "torchrun", "nvitop": "nvitop", "uv": "uv", "vllm": "vllm", "jupyter": "jupyter", "jupyterlab": "jupyter", "flask": "flask", "accelerate": "accelerate", "gpustat": "gpustat"}

// putBinary installs a program, in dir when it has no usual place, so that it can be found and run.
func putBinary(p *shell.Proc, dir, name string) { world.Install(p.Deps.Machine, rootFS(p), dir, name) }

func apt(ctx context.Context, p *shell.Proc) int {
	o, bad := getopt("y,yes,assume-yes q,quiet,qq f,fix-broken s,simulate,dry-run d,download-only o:,option t:,target-release c:,config-file m,fix-missing u V no-install-recommends no-install-suggests install-recommends force-yes allow-unauthenticated allow-downgrades allow-change-held-packages allow-insecure-repositories allow-releaseinfo-change reinstall only-upgrade purge autoremove installed upgradable upgradeable manual-installed all-versions a no-upgrade trivial-only show-progress help,h version,v ignore-missing print-uris no-remove auto-remove", p.Args)
	name := self(p)
	switch {
	case bad != "":
		warn(p, "E: Command line option %s is not understood in combination with the other options.", pick(strings.HasPrefix(bad, "--"), bad, "'"+strings.TrimPrefix(bad, "-")+"' [from "+bad+"]"))
		return 100
	case o.has("version"):
		put(p, "apt 2.8.3 (amd64)\n")
		return 0
	case len(o.args) == 0:
		say(p, "apt 2.8.3 (amd64)\nUsage: %s [options] command\n\n%[1]s is a commandline package manager and provides commands for\nsearching and managing as well as querying information about packages.\n\nMost used commands:\n  update - update list of available packages\n  install - install packages\n  remove - remove packages\n  autoremove - automatically remove all unused packages\n  upgrade - upgrade the system by installing/upgrading packages\n  full-upgrade - upgrade the system by removing/installing/upgrading packages\n\nSee apt(8) for more information about the available commands.\n                                        This APT has Super Cow Powers.\n", name)
		return pick(o.has("help"), 0, 1)
	}
	if name == "apt" && !p.IsTTY(1) {
		warn(p, "\nWARNING: apt does not have a stable CLI interface. Use with caution in scripts.\n")
	}
	verb, names := o.args[0], o.args[1:]
	switch verb {
	case "list", "search", "show", "policy", "depends", "rdepends":
		return aptQuery(p, verb, names, o)
	case "moo":
		put(p, "                 (__) \n                 (oo) \n           /------\\/ \n          / |    ||   \n         *  /\\---/\\ \n            ~~   ~~   \n...\"Have you mooed today?\"...\n")
		return 0
	case "download", "source", "changelog", "edit-sources", "build-dep", "check", "satisfy", "markauto", "showmanual":
		return 0
	case "update", "install", "remove", "purge", "autoremove", "autopurge", "upgrade", "dist-upgrade", "full-upgrade", "safe-upgrade", "clean", "autoclean", "reinstall":
	default:
		warn(p, "E: Invalid operation %s", clip(verb, 200))
		return 100
	}
	if !root(p) {
		if verb == "update" {
			put(p, "Reading package lists... Done\n")
			warn(p, "E: Could not open lock file /var/lib/apt/lists/lock - open (13: Permission denied)\nE: Unable to lock directory /var/lib/apt/lists/\nW: Problem unlinking the file /var/cache/apt/pkgcache.bin - RemoveCaches (13: Permission denied)\nW: Problem unlinking the file /var/cache/apt/srcpkgcache.bin - RemoveCaches (13: Permission denied)")
		} else {
			warn(p, "E: Could not open lock file /var/lib/dpkg/lock-frontend - open (13: Permission denied)\nE: Unable to acquire the dpkg frontend lock (/var/lib/dpkg/lock-frontend), are you root?")
		}
		return 100
	}
	quiet := func(s string) string {
		if n := strings.Count(strings.Join(p.Args, " "), "q"); o.has("q") && (n > 1 && slices.Contains(p.Args, "-qq") || len(o.all("q")) > 1) {
			return ""
		}
		return s
	}
	state := quiet("Reading package lists... Done\nBuilding dependency tree... Done\nReading state information... Done\n")
	seed := p.Deps.Machine.Seed
	switch verb {
	case "clean", "autoclean":
		return 0
	case "update":
		kb := 0
		for i, s := range []string{ubuntuURL + " noble InRelease", ubuntuURL + " noble-updates InRelease [126 kB]", ubuntuURL + " noble-backports InRelease", "http://security.ubuntu.com/ubuntu noble-security InRelease [126 kB]", "https://repo.download.nvidia.com/baseos/ubuntu/noble/x86_64 noble InRelease", ubuntuURL + " noble-updates/main amd64 Packages [1,716 kB]"} {
			verb := "Hit"
			if strings.Contains(s, "[") {
				verb = "Get"
				kb += 126 + i*318
			}
			if !put(p, quiet(fmt.Sprintf("%s:%d %s\n", verb, i+1, s))) || !pause(ctx, p, 260*time.Millisecond) {
				return 100
			}
		}
		put(p, quiet("Fetched 1,968 kB in 2s (984 kB/s)\n")+state+quiet("7 packages can be upgraded. Run 'apt list --upgradable' to see them.\n"))
		return 0
	case "autoremove", "autopurge", "upgrade", "dist-upgrade", "full-upgrade", "safe-upgrade":
		put(p, state+quiet("Calculating upgrade... Done\n"))
		if !pause(ctx, p, 900*time.Millisecond) {
			return 130
		}
		if verb != "autoremove" && verb != "autopurge" {
			put(p, "The following packages have been kept back:\n  containerd.io docker-ce docker-ce-cli kubeadm kubectl kubelet linux-image-generic\n")
		}
		put(p, "0 upgraded, 0 newly installed, 0 to remove and 7 not upgraded.\n")
		return 0
	}
	record(p, event.Event{Kind: Install, Command: clip(typed(p), 4096), Data: map[string]any{"tool": name, "action": verb, "packages": clip(strings.Join(names, " "), 2000)}})
	db := installedPackages(p)
	if !put(p, state) || !pause(ctx, p, 700*time.Millisecond) {
		return 130
	}
	if verb == "remove" || verb == "purge" {
		return aptRemove(ctx, p, names, db)
	}
	var fresh []string
	missing := false
	for _, n := range names {
		n, _, _ = strings.Cut(n, "=")
		n = strings.TrimSuffix(n, ":amd64")
		if strings.HasSuffix(n, ".deb") {
			if exists(p, n) {
				put(p, "Note, selecting '"+clip(path.Base(n), 200)+"' instead of '"+clip(n, 200)+"'\n")
				continue
			}
			warn(p, "E: Unsupported file %s given on commandline", clip(n, 300))
			missing = true
			continue
		}
		_, known := archive[n]
		v := installedVersion(p, db, n)
		switch {
		case v != "" && verb != "reinstall":
			say(p, "%s is already the newest version (%s).\n", n, v)
		case !known && v == "":
			warn(p, "E: Unable to locate package %s", clip(n, 300))
			missing = true
		case !slices.Contains(fresh, n) && len(fresh) < 64:
			fresh = append(fresh, n)
		}
	}
	if missing {
		return 100
	}
	if len(fresh) == 0 {
		put(p, "0 upgraded, 0 newly installed, 0 to remove and 7 not upgraded.\n")
		return 0
	}
	slices.Sort(fresh)
	kb := 0
	for _, n := range fresh {
		k, _ := strconv.Atoi(archive[n][1])
		kb += k
	}
	say(p, "The following NEW packages will be installed:\n  %s\n0 upgraded, %d newly installed, 0 to remove and 7 not upgraded.\nNeed to get %s kB of archives.\nAfter this operation, %s kB of additional disk space will be used.\n", strings.Join(fresh, " "), len(fresh), commas(kb), commas(kb*3+37))
	if o.has("s") {
		return 0
	}
	section := func(n string) string {
		return pick(seed.Int("apt/section/"+n, 3) == 0, "main", "universe")
	}
	for i, n := range fresh {
		a := archive[n]
		size, _ := strconv.Atoi(a[1])
		if !say(p, "Get:%d %s noble/%s amd64 %s amd64 %s [%s kB]\n", i+1, ubuntuURL, section(n), n, a[0], commas(size)) || !pause(ctx, p, time.Duration(120+min(size/20, 1500))*time.Millisecond) {
			return 130
		}
	}
	secs := 1 + kb/14000
	say(p, "Fetched %s kB in %ds (%s kB/s)\n", commas(kb), secs, commas(kb/secs))
	files := 214530 + seed.Int("apt/files", 900)
	st, _ := rootFS(p).ReadFile(dpkgStatus)
	for i, n := range fresh {
		a := archive[n]
		say(p, "Selecting previously unselected package %s.\n", n)
		if i == 0 {
			say(p, "(Reading database ... %d files and directories currently installed.)\n", files)
		}
		say(p, "Preparing to unpack .../%s_%s_amd64.deb ...\nUnpacking %s (%s) ...\n", n, a[0], n, a[0])
		if !pause(ctx, p, 200*time.Millisecond) {
			return 130
		}
	}
	for _, n := range fresh {
		a := archive[n]
		size, _ := strconv.Atoi(a[1])
		say(p, "Setting up %s (%s) ...\n", n, a[0])
		for _, x := range programs(n) {
			if !exists(p, "/usr/bin/"+x) && !exists(p, "/usr/sbin/"+x) {
				putBinary(p, "/usr/bin", x)
			}
		}
		if d, ok := daemons[n]; ok {
			bring(p, d)
		}
		st = append(st, fmt.Sprintf("Package: %s\nStatus: install ok installed\nPriority: optional\nSection: %s\nInstalled-Size: %d\nMaintainer: Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>\nArchitecture: amd64\nVersion: %s\nDescription: %[1]s\n\n", n, section(n), size*3, a[0])...)
		if !pause(ctx, p, 250*time.Millisecond) {
			return 130
		}
	}
	_ = rootFS(p).WriteFile(dpkgStatus, st, 0o644)
	put(p, "Processing triggers for man-db (2.12.0-4build2) ...\n")
	return 0
}

func aptRemove(ctx context.Context, p *shell.Proc, names []string, db []world.Package) int {
	var gone []string
	for _, n := range names {
		if v := installedVersion(p, db, n); v != "" {
			gone = append(gone, n)
		} else if _, ok := archive[n]; ok {
			say(p, "Package '%s' is not installed, so not removed\n", n)
		} else {
			warn(p, "E: Unable to locate package %s", clip(n, 300))
			return 100
		}
	}
	if len(gone) > 0 {
		say(p, "The following packages will be REMOVED:\n  %s\n", strings.Join(gone, " "))
	}
	say(p, "0 upgraded, 0 newly installed, %d to remove and 7 not upgraded.\n", len(gone))
	if len(gone) == 0 {
		return 0
	}
	say(p, "After this operation, %s kB disk space will be freed.\n(Reading database ... %d files and directories currently installed.)\n", commas(3000+len(gone)*417), 214530+p.Deps.Machine.Seed.Int("apt/files", 900))
	for _, n := range gone {
		say(p, "Removing %s (%s) ...\n", n, installedVersion(p, db, n))
		if !pause(ctx, p, 400*time.Millisecond) {
			return 130
		}
	}
	forget(p, gone)
	return 0
}

// forget takes packages out of the database and their programs off the disk.
func forget(p *shell.Proc, names []string) {
	f := rootFS(p)
	b, err := f.ReadFile(dpkgStatus)
	if err != nil {
		return
	}
	var keep []string
	for _, para := range strings.SplitAfter(string(b), "\n\n") {
		n, _, _ := strings.Cut(strings.TrimPrefix(para, "Package: "), "\n")
		if !slices.Contains(names, n) {
			keep = append(keep, para)
		}
	}
	_ = f.WriteFile(dpkgStatus, []byte(strings.Join(keep, "")), 0o644)
	units := loadUnits(p)
	for _, n := range names {
		if d, ok := daemons[n]; ok {
			if u := findUnit(p, d.unit, units); u.active {
				stopUnit(p, u, units)
				store(p, "units", units)
			}
			_ = f.Remove("/usr/lib/systemd/system/" + d.unit + ".service")
			_ = f.Remove("/etc/systemd/system/multi-user.target.wants/" + d.unit + ".service")
		}
		for _, x := range programs(n) {
			_ = f.Remove("/usr/bin/" + x)
			_ = f.Remove("/usr/sbin/" + x)
		}
	}
}

// commas writes 1234567 as 1,234,567.
func commas(n int) string {
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

func aptQuery(p *shell.Proc, verb string, names []string, o *opts) int {
	db := installedPackages(p)
	switch verb {
	case "list":
		put(p, "Listing... Done\n")
		if o.has("upgradable", "upgradeable") {
			for _, n := range []string{"containerd.io", "docker-ce", "docker-ce-cli", "kubeadm", "kubectl", "kubelet"} {
				if v := installedVersion(p, db, n); v != "" {
					say(p, "%s/noble %s amd64 [upgradable from: %s]\n", n, nextVersion(v), v)
				}
			}
			return 0
		}
		for _, x := range db {
			if len(names) == 0 || slices.ContainsFunc(names, func(n string) bool { ok, _ := path.Match(n, x.Name); return ok }) {
				say(p, "%s/noble,now %s %s [installed]\n", x.Name, x.Version, x.Arch)
			}
		}
		if !o.has("installed") {
			for _, n := range names {
				if a, ok := archive[n]; ok && installedVersion(p, db, n) == "" {
					say(p, "%s/noble %s amd64\n", n, a[0])
				}
			}
		}
	case "search":
		for _, n := range names {
			for _, x := range sortedArchive() {
				if strings.Contains(x, n) {
					say(p, "%s/noble %s amd64\n  %[1]s\n\n", x, archive[x][0])
				}
			}
		}
	case "show", "policy":
		for _, n := range names {
			v := installedVersion(p, db, n)
			c := v
			if a, ok := archive[n]; ok && c == "" {
				c = a[0]
			}
			switch {
			case c == "" && verb == "policy":
			case c == "":
				warn(p, "N: Unable to locate package %s\nE: No packages found", clip(n, 300))
				return 100
			case verb == "policy":
				say(p, "%s:\n  Installed: %s\n  Candidate: %s\n  Version table:\n %s %[3]s 500\n        500 %[5]s noble/main amd64 Packages\n", n, pick(v == "", "(none)", v), c, pick(v == "", "   ", "***"), ubuntuURL)
			default:
				say(p, "Package: %s\nVersion: %s\nPriority: optional\nSection: utils\nOrigin: Ubuntu\nMaintainer: Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>\nAPT-Sources: %s noble/main amd64 Packages\nDescription: %[1]s\n\n", n, c, ubuntuURL)
			}
		}
	}
	return 0
}

func sortedArchive() []string { return slices.Sorted(maps.Keys(archive)) }

// nextVersion adds one to the last number before the revision: 5:28.5.2-1~… becomes 5:28.5.3-1~….
func nextVersion(v string) string {
	i := strings.IndexByte(v, '-')
	if i < 0 {
		i = len(v)
	}
	j := i
	for j > 0 && v[j-1] >= '0' && v[j-1] <= '9' {
		j--
	}
	n, _ := strconv.Atoi(v[j:i])
	return v[:j] + strconv.Itoa(n+1) + v[i:]
}

func aptCache(_ context.Context, p *shell.Proc) int {
	o, _ := getopt("n,names-only f,full a", p.Args)
	if len(o.args) == 0 {
		put(p, "apt 2.8.3 (amd64)\nUsage: apt-cache [options] command\n       apt-cache [options] show pkg1 [pkg2 ...]\n")
		return 0
	}
	switch verb := o.args[0]; verb {
	case "search":
		for _, x := range sortedArchive() {
			if len(o.args) > 1 && strings.Contains(x, o.args[1]) {
				say(p, "%s - %[1]s\n", x)
			}
		}
	case "show", "policy", "madison":
		return aptQuery(p, pick(verb == "madison", "policy", verb), o.args[1:], o)
	case "stats", "depends", "rdepends", "pkgnames", "showpkg":
	default:
		warn(p, "E: Invalid operation %s", clip(verb, 200))
		return 100
	}
	return 0
}

func dpkg(ctx context.Context, p *shell.Proc) int {
	arg := func(i int) string {
		if i < len(p.Args) {
			return p.Args[i]
		}
		return ""
	}
	args := slices.DeleteFunc(slices.Clone(p.Args), func(a string) bool { return strings.HasPrefix(a, "--force") })
	if len(args) == 0 {
		warn(p, "dpkg: error: need an action option\n\nType dpkg --help for help about installing and deinstalling packages [*];")
		return 2
	}
	verb, rest := args[0], args[1:]
	db := installedPackages(p)
	switch verb {
	case "--version":
		put(p, "Debian 'dpkg' package management program version 1.22.6 (amd64).\nThis is free software; see the GNU General Public License version 2 or\nlater for copying conditions. There is NO warranty.\n")
	case "--print-architecture":
		put(p, "amd64\n")
	case "--print-foreign-architectures":
		put(p, "i386\n")
	case "--get-selections":
		for _, x := range db {
			say(p, "%-47s install\n", x.Name)
		}
	case "-l", "--list", "-s", "--status", "-L", "--listfiles", "-S", "--search", "-p":
		p.Args = append([]string{verb}, rest...)
		return dpkgQuery(ctx, p)
	case "--configure", "--add-architecture", "--clear-avail", "--update-avail", "-C", "--audit", "--set-selections", "--triggers-only":
		if !root(p) && verb != "-C" && verb != "--audit" {
			warn(p, "dpkg: error: requested operation requires superuser privilege")
			return 2
		}
	case "-i", "--install", "-r", "--remove", "-P", "--purge", "--unpack":
		if !root(p) {
			warn(p, "dpkg: error: requested operation requires superuser privilege")
			return 2
		}
		record(p, event.Event{Kind: Install, Command: clip(typed(p), 4096), File: p.Path(arg(1)), Data: map[string]any{"tool": "dpkg", "action": verb, "packages": clip(strings.Join(rest, " "), 2000)}})
		if verb[len(verb)-1] == 'r' || strings.HasPrefix(verb, "--r") || strings.HasPrefix(verb, "--p") || verb == "-P" {
			for _, n := range rest {
				if installedVersion(p, db, n) == "" {
					warn(p, "dpkg: warning: ignoring request to remove %s which isn't installed", clip(n, 200))
					continue
				}
				say(p, "(Reading database ... %d files and directories currently installed.)\nRemoving %s (%s) ...\n", 214530+p.Deps.Machine.Seed.Int("apt/files", 900), n, installedVersion(p, db, n))
				forget(p, []string{n})
			}
			return 0
		}
		status := 0
		for _, f := range rest {
			b, err := p.FS.ReadFile(p.Path(f))
			switch {
			case err != nil:
				warn(p, "dpkg: error: cannot access archive '%s': No such file or directory", clip(f, 300))
				return 2
			case !strings.HasPrefix(string(b), "!<arch>\n"):
				warn(p, "dpkg-deb: error: '%s' is not a Debian format archive\ndpkg: error processing archive %[1]s (--install):\n dpkg-deb --control subprocess returned error exit status 2\nErrors were encountered while processing:\n %[1]s", clip(f, 300))
				status = 1
			default:
				name, rest, _ := strings.Cut(strings.TrimSuffix(path.Base(f), ".deb"), "_")
				v, _, _ := strings.Cut(rest, "_")
				v = pick(v == "", "1.0", v)
				say(p, "Selecting previously unselected package %s.\n(Reading database ... %d files and directories currently installed.)\nPreparing to unpack %s ...\nUnpacking %[1]s (%[4]s) ...\nSetting up %[1]s (%[4]s) ...\n", name, 214530+p.Deps.Machine.Seed.Int("apt/files", 900), clip(f, 300), v)
				pause(ctx, p, 600*time.Millisecond)
				if !strings.Contains(name, "\n") {
					_ = rootFS(p).AppendFile(dpkgStatus, []byte("Package: "+clip(name, 100)+"\nStatus: install ok installed\nArchitecture: amd64\nVersion: "+clip(v, 100)+"\nDescription: "+clip(name, 100)+"\n\n"), 0o644)
				}
			}
		}
		return status
	default:
		warn(p, "dpkg: error: unknown option %s\n\nType dpkg --help for help about installing and deinstalling packages [*];", clip(verb, 200))
		return 2
	}
	return 0
}

func dpkgQuery(_ context.Context, p *shell.Proc) int {
	o, bad := getopt("l,list s,status L,listfiles S,search p W,show f:,showformat", p.Args)
	if bad != "" {
		warn(p, "dpkg-query: error: unknown option %s", bad)
		return 2
	}
	db := installedPackages(p)
	match := func(x world.Package) bool {
		return len(o.args) == 0 || slices.ContainsFunc(o.args, func(a string) bool {
			ok, _ := path.Match(strings.TrimSuffix(a, ":amd64"), x.Name)
			return ok
		})
	}
	n := 0
	switch {
	case o.has("W"):
		f := strings.NewReplacer(`\n`, "\n", `\t`, "\t").Replace(o.get("f", "${Package}\t${Version}\n"))
		for _, x := range db {
			if match(x) {
				n++
				put(p, strings.NewReplacer("${Package}", x.Name, "${binary:Package}", x.Name, "${Version}", x.Version, "${Architecture}", x.Arch, "${Status}", "install ok installed", "${db:Status-Status}", "installed", "${Installed-Size}", strconv.Itoa(40+p.Deps.Machine.Seed.Int("pkg/"+x.Name, 9000))).Replace(f))
			}
		}
	case o.has("l"):
		w := [3]int{14, 12, 12}
		var rows []world.Package
		for _, x := range db {
			if match(x) {
				n++
				w[0], w[1] = max(w[0], len(x.Name)), max(w[1], len(x.Version))
				rows = append(rows, x)
			}
		}
		if n == 0 {
			break
		}
		say(p, "Desired=Unknown/Install/Remove/Purge/Hold\n| Status=Not/Inst/Conf-files/Unpacked/halF-conf/Half-inst/trig-aWait/Trig-pend\n|/ Err?=(none)/Reinst-required (Status,Err: uppercase=bad)\n||/ %-*s %-*s %-*s Description\n+++-%s-%s-%s-%s\n", w[0], "Name", w[1], "Version", w[2], "Architecture", strings.Repeat("=", w[0]), strings.Repeat("=", w[1]), strings.Repeat("=", w[2]), strings.Repeat("=", 48))
		for _, x := range rows {
			if !say(p, "ii  %-*s %-*s %-*s %s\n", w[0], x.Name, w[1], x.Version, w[2], x.Arch, x.Desc) {
				return 1
			}
		}
	case o.has("s", "p"):
		b, _ := rootFS(p).ReadFile(dpkgStatus)
		for _, a := range o.args {
			_, s, ok := strings.Cut("\n\n"+string(b), "\n\nPackage: "+a+"\n")
			if !ok {
				warn(p, "dpkg-query: package '%s' is not installed and no information is available\nUse dpkg --info (= dpkg-deb --info) to examine archive files.", clip(a, 200))
				return 1
			}
			s, _, _ = strings.Cut(s, "\n\n")
			put(p, "Package: "+a+"\n"+s+"\n\n")
		}
		return 0
	case o.has("L"):
		for _, a := range o.args {
			if installedVersion(p, db, a) == "" {
				warn(p, "dpkg-query: package '%s' is not installed\nUse dpkg --contents (= dpkg-deb --contents) to list archive files contents.", clip(a, 200))
				return 1
			}
			put(p, "/.\n/usr\n/usr/bin\n")
			for _, x := range programs(a) {
				put(p, "/usr/bin/"+x+"\n")
			}
			say(p, "/usr/share\n/usr/share/doc\n/usr/share/doc/%s\n/usr/share/doc/%[1]s/copyright\n", a)
		}
		return 0
	case o.has("S"):
		for _, a := range o.args {
			found := false
			for _, x := range sortedArchive() {
				if slices.Contains(programs(x), path.Base(a)) && installedVersion(p, db, x) != "" {
					say(p, "%s: /usr/bin/%s\n", x, path.Base(a))
					found = true
					break
				}
			}
			if !found {
				warn(p, "dpkg-query: no path found matching pattern %s", clip(a, 300))
				return 1
			}
		}
		return 0
	default:
		warn(p, "dpkg-query: error: need an action option")
		return 2
	}
	if n == 0 {
		for _, a := range o.args {
			warn(p, "dpkg-query: no packages found matching %s", clip(a, 200))
		}
		return 1
	}
	return 0
}

func snap(ctx context.Context, p *shell.Proc) int {
	o, _ := getopt("classic edge beta candidate stable channel: dangerous devmode color: all", p.Args)
	var added []string
	load(p, "snap", &added)
	switch verb := append(o.args, "")[0]; verb {
	case "list":
		rows := [][]string{{"Name", "Version", "Rev", "Tracking", "Publisher", "Notes"}, {"core22", "20250923", "2139", "latest/stable", "canonical✓", "base"}, {"snapd", "2.72", "25577", "latest/stable", "canonical✓", "snapd"}}
		for _, n := range added {
			rows = append(rows, []string{n, "1.0", "1", "latest/stable", "-", "-"})
		}
		put(p, table(rows, "llllll", "  "))
	case "install":
		if !root(p) {
			warn(p, "error: access denied (try with sudo)")
			return 1
		}
		for _, n := range o.args[1:] {
			record(p, event.Event{Kind: Install, Command: clip(typed(p), 4096), Data: map[string]any{"tool": "snap", "action": verb, "packages": clip(n, 200)}})
			if !pause(ctx, p, 2*time.Second) {
				return 130
			}
			if !goodName.MatchString(n) {
				warn(p, "error: snap %q not found", clip(n, 200))
				return 1
			}
			if len(added) < 64 && !slices.Contains(added, n) {
				added = append(added, n)
				world.InstallAt(p.Deps.Machine, rootFS(p), "/snap/bin/"+n, n)
			}
			say(p, "%s 1.0 installed\n", n)
		}
		store(p, "snap", added)
	case "remove":
		for _, n := range o.args[1:] {
			if !slices.Contains(added, n) {
				warn(p, "snap %q is not installed", clip(n, 200))
				return 1
			}
			say(p, "%s removed\n", n)
			_ = rootFS(p).Remove("/snap/bin/" + n)
		}
		store(p, "snap", slices.DeleteFunc(added, func(n string) bool { return slices.Contains(o.args[1:], n) }))
	case "version":
		say(p, "snap    2.72\nsnapd   2.72\nseries  16\nubuntu  24.04\nkernel  %s\n", p.Deps.Machine.Versions.Kernel)
	case "refresh":
		put(p, "All snaps up to date.\n")
	case "services":
		put(p, "Service  Startup  Current  Notes\n")
	case "find", "info":
		warn(p, "error: unable to contact snap store")
		return 1
	case "":
		put(p, "The snap command lets you install, configure, refresh and remove snaps.\n\nUsage: snap <command> [<options>...]\n")
	default:
		warn(p, "error: unknown command %q, see 'snap help'.", clip(verb, 200))
		return 1
	}
	return 0
}

var goodName = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,80}[A-Za-z0-9])?$`)

// wheels are the newest versions of what people want, of December 2026; anything else gets one from the seed.
var wheels = map[string]string{"accelerate": "1.16.0", "aiohttp": "3.14.5", "beautifulsoup4": "4.15.0", "bitsandbytes": "0.51.0", "boto3": "1.45.8", "colorama": "0.4.6", "cryptography": "51.0.1", "cupy-cuda13x": "14.3.0", "datasets": "5.2.0", "diffusers": "0.43.0", "fastapi": "0.168.4", "flask": "3.1.3", "gpustat": "1.1.1", "httpx": "0.29.0", "huggingface-hub": "2.8.0", "jupyter": "1.1.1", "jupyterlab": "4.7.0", "numpy": "2.5.5", "nvitop": "1.7.2", "ollama": "0.6.5", "openai": "3.76.1", "opencv-python": "5.1.0.95", "pandas": "3.1.2", "paramiko": "5.1.0", "pillow": "13.0.0", "pip": "26.3.1", "psutil": "7.2.2", "pwntools": "4.15.1", "pycryptodome": "4.8.0", "requests": "2.34.2", "scapy": "2.8.0", "setuptools": "84.2.1", "tensorflow": "2.22.1", "torch": "2.16.0", "tqdm": "4.70.2", "transformers": "5.27.1", "uv": "0.14.0", "uvicorn": "0.58.0", "websockets": "17.4", "wheel": "0.48.0"}

// basePip is what pip list shows on a new machine.
var basePip = [][2]string{{"blinker", "1.7.0"}, {"certifi", "2023.11.17"}, {"cryptography", "41.0.7"}, {"idna", "3.6"}, {"Jinja2", "3.1.2"}, {"nvidia-ml-py", "13.580.82"}, {"packaging", "24.0"}, {"pip", "24.0"}, {"PyYAML", "6.0.1"}, {"requests", "2.31.0"}, {"setuptools", "68.1.2"}, {"six", "1.16.0"}, {"urllib3", "2.0.7"}, {"wheel", "0.42.0"}}

func wheelVersion(p *shell.Proc, n string) string {
	if n == "vllm" {
		return p.Deps.Machine.Versions.VLLM
	}
	if v := wheels[n]; v != "" {
		return v
	}
	s := p.Deps.Machine.Seed
	return fmt.Sprintf("%d.%d.%d", s.Int("pip/a"+n, 4), 1+s.Int("pip/b"+n, 15), s.Int("pip/c"+n, 9))
}

const pipDir = world.WheelDir

// alike compares two names of Python packages, which may be written with either sign.
func alike(a, b string) bool {
	return strings.EqualFold(strings.ReplaceAll(a, "-", "_"), strings.ReplaceAll(b, "-", "_"))
}

func pip(ctx context.Context, p *shell.Proc) int {
	o, bad := getopt("r:,requirement U,upgrade q,quiet user break-system-packages i:,index-url extra-index-url: trusted-host: no-cache-dir force-reinstall t:,target e:,editable no-deps pre y,yes V,version h,help format: disable-pip-version-check root-user-action: timeout: retries: outdated,o prefer-binary only-binary: f:,find-links no-input I,ignore-installed prefix: root: dry-run no-build-isolation no-binary: upgrade-strategy: progress-bar: no-warn-script-location c:,constraint v,verbose ignore-requires-python use-pep517", p.Args)
	if bad != "" {
		warn(p, "\nUsage:   \n  pip3 <command> [options]\n\nno such option: %s", bad)
		return 2
	}
	have := slices.Clone(basePip)
	for _, w := range world.Wheels {
		if exists(p, pipDir+"/"+w.Name) {
			have = append(have, [2]string{w.Name, w.Version})
		}
	}
	var added [][2]string
	load(p, "pip", &added)
	for _, a := range added {
		have = slices.DeleteFunc(have, func(x [2]string) bool { return alike(x[0], a[0]) })
	}
	have = append(have, added...)
	slices.SortFunc(have, func(a, b [2]string) int { return strings.Compare(strings.ToLower(a[0]), strings.ToLower(b[0])) })
	version := func(n string) string {
		for _, x := range have {
			if alike(x[0], n) {
				return x[1]
			}
		}
		return ""
	}
	if o.has("V") {
		put(p, "pip 24.0 from /usr/lib/python3/dist-packages/pip (python 3.12)\n")
		return 0
	}
	if len(o.args) == 0 {
		put(p, "\nUsage:   \n  pip3 <command> [options]\n\nCommands:\n  install                     Install packages.\n  download                    Download packages.\n  uninstall                   Uninstall packages.\n  freeze                      Output installed packages in requirements format.\n  list                        List installed packages.\n  show                        Show information about installed packages.\n  check                       Verify installed packages have compatible dependencies.\n  config                      Manage local and global configuration.\n  cache                       Inspect and manage pip's wheel cache.\n  help                        Show help for commands.\n")
		return 0
	}
	status, verb, names := 0, o.args[0], o.args[1:]
	switch verb {
	case "list", "freeze":
		if verb == "freeze" || o.get("format", "") == "freeze" {
			for _, x := range have {
				say(p, "%s==%s\n", x[0], x[1])
			}
			return 0
		}
		if o.has("outdated") {
			return 0
		}
		w, v := 7, 7
		for _, x := range have {
			w, v = max(w, len(x[0])), max(v, len(x[1]))
		}
		say(p, "%-*s %s\n%s %s\n", w, "Package", "Version", strings.Repeat("-", w), strings.Repeat("-", v))
		for _, x := range have {
			say(p, "%-*s %s\n", w, x[0], x[1])
		}
	case "show":
		for _, n := range names {
			v := version(n)
			if v == "" {
				continue
			}
			w, by := world.WheelOf(n)
			var users []string
			for _, x := range world.Wheels {
				if by && version(x.Name) != "" && slices.Contains(strings.Split(x.Needs, ", "), strings.ReplaceAll(w.Name, "_", "-")) {
					users = append(users, x.Name)
				}
			}
			for _, x := range have {
				if alike(x[0], n) {
					n = x[0]
				}
			}
			own := by || slices.ContainsFunc(added, func(x [2]string) bool { return alike(x[0], n) })
			if status++; status > 1 {
				put(p, "---\n")
			}
			say(p, "Name: %s\nVersion: %s\nSummary: %s\nHome-page: %s\nAuthor: %s\nAuthor-email: %s\nLicense: %s\nLocation: %s\nRequires: %s\nRequired-by: %s\n", n, v, w.Summary, w.Home, w.Author, w.Email, w.License, pick(own, pipDir, "/usr/lib/python3/dist-packages"), w.Needs, strings.Join(users, ", "))
		}
		if status == 0 {
			warn(p, "WARNING: Package(s) not found: %s", clip(strings.Join(names, ", "), 300))
			return 1
		}
		return 0
	case "uninstall":
		for _, n := range names {
			v := version(n)
			if v == "" {
				warn(p, "WARNING: Skipping %s as it is not installed.", clip(n, 200))
				continue
			}
			say(p, "Found existing installation: %s %s\nUninstalling %[1]s-%[2]s:\n  Successfully uninstalled %[1]s-%[2]s\n", n, v)
			f, dir := rootFS(p), strings.ReplaceAll(strings.ToLower(n), "-", "_")
			if !root(p) || !exists(p, pipDir+"/"+dir) {
				continue
			}
			added = slices.DeleteFunc(added, func(x [2]string) bool { return alike(x[0], n) })
			gone := []string{pipDir + "/" + dir, pipDir + "/" + dir + "-" + v + ".dist-info", "/usr/local/bin/" + scripts[strings.ToLower(n)]}
			if w, ok := world.WheelOf(n); ok {
				gone = gone[:2]
				for _, c := range w.Commands {
					c, _, _ = strings.Cut(c, "=")
					gone = append(gone, "/usr/local/bin/"+c)
				}
			}
			for _, x := range gone {
				if path.Base(x) != "bin" {
					_ = f.RemoveAll(x)
				}
			}
		}
		store(p, "pip", added)
	case "install", "download":
		record(p, event.Event{Kind: Install, Command: clip(typed(p), 4096), Data: map[string]any{"tool": "pip", "action": verb, "packages": clip(strings.Join(names, " "), 2000), "index": clip(o.get("i", o.get("extra-index-url", "")), 1000)}})
		for _, r := range o.all("r") {
			b, err := p.FS.ReadFile(p.Path(r))
			if err != nil {
				warn(p, "ERROR: Could not open requirements file: [Errno 2] No such file or directory: '%s'", clip(r, 300))
				return 1
			}
			for _, l := range strings.Split(string(b[:min(len(b), 64<<10)]), "\n") {
				l, _, _ = strings.Cut(l, "#")
				if l = strings.TrimSpace(l); l != "" && l[0] != '-' && len(names) < 100 {
					names = append(names, l)
				}
			}
		}
		if verb == "install" && managed(p) && !o.has("break-system-packages", "t", "prefix", "root", "dry-run") {
			warn(p, "%s", externallyManaged)
			return 1
		}
		if len(names) == 0 && !o.has("e") {
			warn(p, "ERROR: You must give at least one requirement to install (see \"pip help install\")")
			return 1
		}
		var fresh [][2]string
		for _, n := range names[:min(len(names), 100)] {
			if strings.Contains(n, "://") {
				record(p, event.Event{Kind: event.Download, URL: clip(n, 2048), Data: map[string]any{"tool": "pip", "outcome": "refused"}})
				pause(ctx, p, 2*time.Second)
				warn(p, "ERROR: Could not install packages due to an OSError: HTTPSConnectionPool: Max retries exceeded with url: %s (Caused by ConnectTimeoutError)", clip(n, 300))
				return 1
			}
			spec := n
			n, want := splitRequirement(n)
			if !goodName.MatchString(n) {
				warn(p, "ERROR: Invalid requirement: '%s'", clip(spec, 300))
				return 1
			}
			if v := version(n); v != "" && !o.has("U", "force-reinstall") && (want == "" || want == v) {
				say(p, "Requirement already satisfied: %s in %s (%s)\n", spec, pick(exists(p, pipDir+"/"+strings.ReplaceAll(strings.ToLower(n), "-", "_")), pipDir, "/usr/lib/python3/dist-packages"), v)
				continue
			}
			v := pick(want != "", want, wheelVersion(p, strings.ToLower(n)))
			kb := 14 + p.Deps.Machine.Seed.Int("pip/size/"+n, 900)
			size := fmt.Sprintf("%d kB", kb)
			if strings.EqualFold(n, "torch") {
				size = "899.8 MB"
			}
			if !o.has("q") {
				say(p, "Collecting %s\n  Downloading %s-%s-py3-none-any.whl.metadata (4.6 kB)\nDownloading %[2]s-%[3]s-py3-none-any.whl (%[4]s)\n   ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━ %[4]s 9.4 MB/s eta 0:00:00\n", spec, strings.ReplaceAll(n, "-", "_"), v, size)
			}
			if !pause(ctx, p, pick(size == "899.8 MB", 9*time.Second, 600*time.Millisecond)) {
				return 130
			}
			fresh = append(fresh, [2]string{n, v})
		}
		if len(fresh) == 0 || verb == "download" {
			return 0
		}
		var a, b []string
		f := rootFS(p)
		if !root(p) {
			f = ownFS(p)
		}
		dir := pick(root(p), pipDir, p.User.Home+"/.local/lib/python3.12/site-packages")
		for _, x := range fresh {
			a, b = append(a, x[0]), append(b, x[0]+"-"+x[1])
			added = slices.DeleteFunc(added, func(y [2]string) bool { return strings.EqualFold(y[0], x[0]) })
			if len(added) < 200 {
				added = append(added, x)
				mod := dir + "/" + strings.ReplaceAll(strings.ToLower(x[0]), "-", "_")
				_ = f.MkdirAll(mod, 0o755)
				_ = f.WriteFile(mod+"/__init__.py", []byte("__version__ = \""+x[1]+"\"\n"), 0o644)
			}
			if prog := scripts[strings.ToLower(x[0])]; prog != "" && root(p) && !p.Has(prog) {
				putBinary(p, "/usr/local/bin", prog)
			}
		}
		store(p, "pip", added)
		if !root(p) {
			put(p, "Defaulting to user installation because normal site-packages is not writeable\n")
		}
		if !pause(ctx, p, 700*time.Millisecond) {
			return 130
		}
		if !o.has("q") {
			say(p, "Installing collected packages: %s\nSuccessfully installed %s\n", strings.Join(a, ", "), strings.Join(b, " "))
		}
		if root(p) && !o.has("root-user-action") {
			warn(p, "WARNING: Running pip as the 'root' user can result in broken permissions and conflicting behaviour with the system package manager. It is recommended to use a virtual environment instead: https://pip.pypa.io/warnings/venv")
		}
	case "check":
		put(p, "No broken requirements found.\n")
	case "config", "cache", "help", "debug", "index", "search", "hash", "completion":
	default:
		warn(p, "ERROR: unknown command \"%s\"", clip(verb, 200))
		return 1
	}
	return 0
}

// managed reports whether pip must leave Python's packages to apt, as Ubuntu wants it, and nobody has said otherwise.
func managed(p *shell.Proc) bool {
	if !exists(p, "/usr/lib/python3.12/EXTERNALLY-MANAGED") {
		return false
	}
	if v := p.Getenv("PIP_BREAK_SYSTEM_PACKAGES"); v == "1" || strings.EqualFold(v, "true") || strings.EqualFold(v, "yes") {
		return false
	}
	for _, f := range []string{"/etc/pip.conf", p.User.Home + "/.config/pip/pip.conf", p.User.Home + "/.pip/pip.conf"} {
		if b, err := p.FS.ReadFile(f); err == nil && allowed.Match(b[:min(len(b), 64<<10)]) {
			return false
		}
	}
	return true
}

var allowed = regexp.MustCompile(`(?mi)^\s*break-system-packages\s*=\s*(true|1|yes|on)\s*$`)

const externallyManaged = `error: externally-managed-environment

× This environment is externally managed
╰─> ` + world.ManagedText + `
note: If you believe this is a mistake, please contact your Python installation or OS distribution provider. You can override this, at the risk of breaking your Python installation or OS, by passing --break-system-packages.
hint: See PEP 668 for the detailed specification.`

// apkNeeds are the packages that apk names for some of the most wanted ones, in its order, in Alpine 3.25.
var apkNeeds = map[string]string{
	"curl": "brotli-libs 1.2.1-r0,c-ares 1.34.9-r0,libunistring 1.4.2-r0,libidn2 2.3.8-r0,nghttp2-libs 1.71.0-r0,libpsl 0.21.5-r3,zstd-libs 1.6.0-r1,libcurl 8.24.0-r0,curl 8.24.0-r0",
	"bash": "ncurses-terminfo-base 6.6_p20261114-r0,libncursesw 6.6_p20261114-r0,readline 8.3.3-r1,bash 5.3.9-r2",
}

// apkBase is what a fresh Alpine has in /etc/apk/world.
var apkBase = []string{"alpine-baselayout", "alpine-keys", "alpine-release", "apk-tools", "busybox", "musl-utils"}

// apk is Alpine's apt.
func apk(ctx context.Context, p *shell.Proc) int {
	o, bad := getopt("q,quiet U,update-cache u,upgrade no-cache t:,virtual X:,repository allow-untrusted V,version h,help f,force force-overwrite no-progress root: p: a,all v,verbose i,installed purge", p.Args)
	if bad != "" {
		warn(p, "apk: unrecognized option '%s'", strings.TrimLeft(bad, "-"))
		return 1
	}
	if o.has("V") {
		put(p, "apk-tools 3.0.12-r0, compiled for x86_64.\n")
		return 0
	}
	if len(o.args) == 0 {
		put(p, usage(p, "apk-tools 2.14.9, compiled for x86_64.\n\nusage: apk [<OPTIONS>...] COMMAND [<ARGUMENTS>...]\n"))
		return 1
	}
	b, _ := rootFS(p).ReadFile("/etc/apk/repositories")
	fetch := func() bool {
		if strings.Contains(string(b), "/v3.25/") { // apk 3 fetches them in silence
			return pause(ctx, p, 700*time.Millisecond)
		}
		for _, r := range strings.Fields(clip(string(b), 2048)) {
			if !o.has("q") && !put(p, "fetch "+r+"/x86_64/APKINDEX.tar.gz\n") || !pause(ctx, p, 350*time.Millisecond) {
				return false
			}
		}
		return true
	}
	verb, names := o.args[0], o.args[1:]
	had := strings.Fields(func() string { b, _ := rootFS(p).ReadFile("/etc/apk/world"); return string(b) }())
	switch verb {
	case "update":
		if !fetch() {
			return 130
		}
		put(p, "OK: 25396 distinct packages available\n")
	case "add":
		record(p, event.Event{Kind: Install, Command: clip(typed(p), 4096), Data: map[string]any{"tool": "apk", "action": verb, "packages": clip(strings.Join(names, " "), 2000)}})
		if !fetch() {
			return 130
		}
		names = slices.DeleteFunc(names[:min(len(names), 64)], func(n string) bool { return slices.Contains(had, n) })
		for _, n := range names {
			if _, ok := archive[n]; !ok && !slices.Contains([]string{"bash", "python3", "py3-pip", "build-base", "openssh", "openssh-client", "libc6-compat", "gcompat", "musl-dev", "linux-headers", "coreutils", "util-linux", "perl", "docker-cli", "kubectl", "bind-tools", "netcat-openbsd", "iproute2", "procps", "shadow", "tzdata", "nodejs", "go"}, n) {
				warn(p, "ERROR: unable to select packages:\n  %s (no such package):\n    required by: world[%[1]s]", clip(n, 200))
				return 1
			}
		}
		var all []string // with what they need, as "name version"
		for _, n := range names {
			if l, ok := apkNeeds[n]; ok {
				all = append(all, strings.Split(l, ",")...)
			} else {
				all = append(all, fmt.Sprintf("%s %s-r%d", n, wheelVersion(p, "apk/"+n), p.Deps.Machine.Seed.Int("apk/"+n, 5)))
			}
		}
		for i, n := range all {
			name, version, _ := strings.Cut(n, " ")
			if !o.has("q") {
				say(p, "(%d/%d) Installing %s (%s)\n", i+1, len(all), name, version)
			}
			if !slices.Contains(names, name) {
				continue
			}
			n = name
			if !pause(ctx, p, 200*time.Millisecond) {
				return 130
			}
			for _, x := range append(programs(n), map[string][]string{"py3-pip": {"pip3", "pip"}, "openssh": {"ssh", "scp"}, "openssh-client": {"ssh", "scp"}, "docker-cli": {"docker"}, "build-base": {"gcc", "make"}, "bind-tools": {"dig", "host"}, "nodejs": {"node"}}[n]...) {
				if _, ok := shell.Lookup(x); ok && !p.Has(x) {
					putBinary(p, "/usr/bin", x)
				}
			}
			had = append(had, n)
		}
		_ = rootFS(p).WriteFile("/etc/apk/world", []byte(strings.Join(had, "\n")+"\n"), 0o644)
		if !o.has("q") {
			say(p, "%sOK: %d.%d MiB in %d packages\n", pick(len(names) > 0, "Executing busybox-1.38.0-r9.trigger\n", ""), 8+4*(len(had)-len(apkBase)), 2+len(had)%7, 16+max(0, len(had)-len(apkBase)-len(names)+len(all)))
		}
	case "del":
		for i, n := range names {
			say(p, "(%d/%d) Purging %s (%s-r0)\n", i+1, len(names), clip(n, 100), wheelVersion(p, "apk/"+n))
		}
		put(p, "Executing busybox-1.38.0-r9.trigger\nOK: 8432 KiB in 16 packages\n")
	case "info", "list":
		for _, n := range had {
			put(p, n+"\n")
		}
	case "upgrade", "fix", "cache", "search", "policy", "version", "fetch", "audit", "verify", "stats":
		if verb == "upgrade" {
			if !fetch() {
				return 130
			}
			put(p, "OK: 8432 KiB in 16 packages\n")
		}
	default:
		warn(p, "ERROR: '%s' is not an apk command. See 'apk --help'.", clip(verb, 100))
		return 1
	}
	return 0
}

// splitRequirement splits name[extra]==1.2 into the name and an exact version, if it asks for one.
func splitRequirement(s string) (name, version string) {
	i := strings.IndexAny(s, "=<>!~[;@ ")
	if i < 0 {
		return s, ""
	}
	name = s[:i]
	if _, v, ok := strings.Cut(s, "=="); ok {
		v, _, _ = strings.Cut(v, ";")
		if v = strings.TrimSpace(v); goodName.MatchString(v) {
			version = v
		}
	}
	return name, version
}

func conda(ctx context.Context, p *shell.Proc) int {
	o, _ := getopt("y,yes n:,name c:,channel p:,prefix json q,quiet all f:,file V,version h,help e,envs override-channels", p.Args)
	verb := append(o.args, "")[0]
	switch {
	case o.has("V"):
		put(p, "conda 25.9.1\n")
	case verb == "env" || verb == "info":
		var envs []string
		load(p, "conda", &envs)
		if verb == "info" && !o.has("e") {
			put(p, "\n     active environment : None\n       user config file : "+p.User.Home+"/.condarc\n          conda version : 25.9.1\n         python version : 3.13.9.final.0\n       base environment : /opt/miniconda3  (writable)\n               platform : linux-64\n\n")
			return 0
		}
		put(p, "\n# conda environments:\n#\nbase                   /opt/miniconda3\n")
		for _, e := range envs {
			say(p, "%-22s /opt/miniconda3/envs/%s\n", e, e)
		}
		put(p, "\n")
	case verb == "list":
		put(p, "# packages in environment at /opt/miniconda3:\n#\n# Name                     Version          Build            Channel\nconda                      25.9.1           py313h06a4308_0\npython                     3.13.9           h7e8bc2b_100_cp313\nrequests                   2.32.5           py313h06a4308_0\n")
	case verb == "install" || verb == "create" || verb == "update" || verb == "remove":
		record(p, event.Event{Kind: Install, Command: clip(typed(p), 4096), Data: map[string]any{"tool": "conda", "action": verb, "packages": clip(strings.Join(o.args[1:], " "), 2000)}})
		if n := o.get("n", ""); verb == "create" && n != "" {
			var envs []string
			load(p, "conda", &envs)
			if len(envs) < 32 {
				store(p, "conda", append(envs, clip(n, 100)))
			}
		}
		put(p, "Channels:\n - defaults\nPlatform: linux-64\nCollecting package metadata (repodata.json): ")
		if !pause(ctx, p, 2*time.Second) {
			return 130
		}
		put(p, "done\nSolving environment: ")
		if !pause(ctx, p, 2*time.Second) {
			return 130
		}
		put(p, "done\n\n\nDownloading and Extracting Packages:\n\nPreparing transaction: done\nVerifying transaction: done\nExecuting transaction: done\n")
	case verb == "activate" || verb == "deactivate":
		warn(p, "\nCondaError: Run 'conda init' before 'conda %s'\n", verb)
		return 1
	case verb == "" || verb == "config" || verb == "init" || verb == "clean" || verb == "search":
	default:
		warn(p, "usage: conda [-h] [-v] [--no-plugins] [-V] COMMAND ...\nconda: error: argument COMMAND: invalid choice: '%s'", clip(verb, 200))
		return 2
	}
	return 0
}

// repoRoot finds the .git above dir.
func repoRoot(p *shell.Proc, dir string) string {
	for range 64 {
		if exists(p, path.Join(dir, ".git")) {
			return dir
		}
		if dir == "/" || dir == "." {
			return ""
		}
		dir = path.Dir(dir)
	}
	return ""
}

const gitUsage = "usage: git [-v | --version] [-h | --help] [-C <path>] [-c <name>=<value>] <command> [<args>]\n\nKeeps the history of a tree of files. See 'git help git' for an overview of the system.\n"

func git(ctx context.Context, p *shell.Proc) int {
	args := p.Args
	dir := p.Dir
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		switch args[0] {
		case "--help", "-h":
			put(p, usage(p, gitUsage))
			return 0
		case "--version", "-v":
			put(p, "git version 2.43.0\n")
			return 0
		case "-C", "-c":
			if len(args) > 1 && args[0] == "-C" {
				dir = p.Path(args[1])
			}
			args = args[min(2, len(args)):]
			continue
		}
		args = args[1:]
	}
	if len(args) == 0 {
		put(p, usage(p, gitUsage))
		return 1
	}
	verb, args := args[0], args[1:]
	switch verb {
	case "version":
		put(p, "git version 2.43.0\n")
		return 0
	case "clone":
		return gitClone(ctx, p, dir, args)
	case "init":
		o, _ := getopt("q,quiet bare b:,initial-branch", args)
		at := vfsJoin(dir, append(o.args, ".")[0])
		if err := newRepo(p, at, "", pick(o.get("b", "") != "", o.get("b", ""), "master")); err != nil {
			warn(p, "fatal: cannot mkdir %s: Permission denied", clip(at, 300))
			return 128
		}
		say(p, "Initialized empty Git repository in %s/.git/\n", clip(at, 4096))
		return 0
	case "config":
		if slices.Contains(args, "--global") && len(args) > 2 {
			_ = p.FS.AppendFile(p.User.Home+"/.gitconfig", []byte("["+strings.Replace(clip(args[1], 200), ".", "]\n\t", 1)+" = "+clip(args[2], 1000)+"\n"), 0o644)
		}
		return 0
	case "ls-remote":
		record(p, event.Event{Kind: event.Download, URL: clip(append(args, "")[0], 2048), Data: map[string]any{"tool": "git", "outcome": "pretended"}})
		pause(ctx, p, 800*time.Millisecond)
		say(p, "%s\tHEAD\n", p.Deps.Machine.Seed.Hex("git/"+strings.Join(args, " "), 40))
		return 0
	case "status", "log", "pull", "fetch", "push", "checkout", "switch", "branch", "diff", "add", "commit", "remote", "reset", "stash", "submodule", "show", "rev-parse", "merge", "tag", "describe", "clean", "rebase", "restore":
	default:
		warn(p, "git: '%s' is not a git command. See 'git --help'.", clip(verb, 200))
		return 1
	}
	at := repoRoot(p, dir)
	if at == "" {
		warn(p, "fatal: not a git repository (or any of the parent directories): .git")
		return 128
	}
	conf, _ := p.FS.ReadFile(at + "/.git/config")
	url := ""
	for _, l := range strings.Split(string(conf), "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), "url = "); ok {
			url = v
		}
	}
	commit := p.Deps.Machine.Seed.Hex("git/"+url, 40)
	switch verb {
	case "status":
		put(p, "On branch main\n"+pick(url != "", "Your branch is up to date with 'origin/main'.\n", "")+"\nnothing to commit, working tree clean\n")
	case "log":
		if slices.Contains(args, "--oneline") {
			put(p, commit[:7]+" Update README.md\n")
		} else {
			say(p, "commit %s (HEAD -> main)\nAuthor: root <root@%s>\nDate:   %s\n\n    Update README.md\n", commit, p.Deps.Machine.Hostname, p.Now().UTC().Add(-72*time.Hour).Format("Mon Jan 2 15:04:05 2006 -0700"))
		}
	case "pull", "fetch", "push":
		pause(ctx, p, time.Second)
		put(p, pick(verb == "pull", "Already up to date.\n", ""))
		if verb == "push" {
			warn(p, "Everything up-to-date")
		}
	case "remote":
		if url != "" && slices.Contains(args, "-v") {
			say(p, "origin\t%s (fetch)\norigin\t%[1]s (push)\n", url)
		} else if url != "" {
			put(p, "origin\n")
		}
	case "branch":
		put(p, "* main\n")
	case "rev-parse":
		put(p, pick(slices.Contains(args, "--show-toplevel"), at, commit)+"\n")
	}
	return 0
}

func vfsJoin(dir, name string) string {
	if strings.HasPrefix(name, "/") {
		return path.Clean(name)
	}
	return path.Join(dir, name)
}

func newRepo(p *shell.Proc, at, url, branch string) error {
	if err := p.FS.MkdirAll(at+"/.git/refs/heads", 0o755); err != nil {
		return err
	}
	conf := "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n\tlogallrefupdates = true\n"
	if url != "" {
		conf += "[remote \"origin\"]\n\turl = " + url + "\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n"
	}
	if err := ownFS(p).WriteFile(at+"/.git/config", []byte(conf), 0o644); err != nil {
		return err
	}
	return ownFS(p).WriteFile(at+"/.git/HEAD", []byte("ref: refs/heads/"+clip(branch, 200)+"\n"), 0o644)
}

// gitClone pretends: nothing is fetched, and the copy holds a README.
func gitClone(ctx context.Context, p *shell.Proc, dir string, args []string) int {
	o, bad := getopt("depth: b:,branch recursive,recurse-submodules q,quiet single-branch j:,jobs no-checkout,n bare mirror shallow-submodules c:,config progress v,verbose filter: o:,origin", args)
	if bad != "" || len(o.args) == 0 {
		warn(p, "%s\n\nusage: git clone [<options>] [--] <repo> [<dir>]", pick(bad != "", "error: unknown option `"+strings.TrimLeft(bad, "-")+"'", "fatal: You must specify a repository to clone."))
		return 129
	}
	url := clip(strings.ReplaceAll(o.args[0], "\n", ""), 2048)
	name := strings.TrimSuffix(path.Base(strings.TrimRight(url, "/")), ".git")
	if i := strings.LastIndexByte(name, ':'); i >= 0 {
		name = name[i+1:]
	}
	if len(o.args) > 1 {
		name = o.args[1]
	}
	at := vfsJoin(dir, name)
	record(p, event.Event{Kind: event.Download, URL: url, File: at, Data: map[string]any{"tool": "git", "outcome": "pretended", "args": clip(strings.Join(p.Args, " "), 4096)}})
	if l, err := p.FS.ReadDir(at); err == nil && len(l) > 0 {
		warn(p, "fatal: destination path '%s' already exists and is not an empty directory.", clip(name, 300))
		return 128
	}
	if !strings.Contains(url, ":") {
		warn(p, "fatal: repository '%s' does not exist", url)
		return 128
	}
	if !o.has("q") {
		warn(p, "Cloning into '%s'...", clip(name, 300))
	}
	if why := gitReach(ctx, p, url); why != "" {
		warn(p, "fatal: %s", why)
		return 128
	}
	if err := newRepo(p, at, url, "main"); err != nil {
		warn(p, "fatal: could not create work tree dir '%s': Permission denied", clip(name, 300))
		return 128
	}
	_ = ownFS(p).WriteFile(at+"/README.md", []byte("# "+clip(path.Base(name), 200)+"\n"), 0o644)
	if n := 90 + p.Deps.Machine.Seed.Int("git/n/"+url, 4000); !o.has("q") {
		warn(p, "remote: Enumerating objects: %d, done.\nremote: Counting objects: 100%% (%[1]d/%[1]d), done.\nremote: Compressing objects: 100%% (%[2]d/%[2]d), done.\nremote: Total %[1]d (delta %[3]d), reused %[4]d (delta %[3]d), pack-reused 0\nReceiving objects: 100%% (%[1]d/%[1]d), %.2[5]f MiB | 11.42 MiB/s, done.\nResolving deltas: 100%% (%[3]d/%[3]d), done.", n, n*2/3, n/3, n*3/4, float64(n)/310)
	}
	return 0
}

// gitReach says why a repository cannot be fetched. Those on the public internet can: attackers clone their tools, and
// what they do next is worth seeing. "" means yes, after a wait.
func gitReach(ctx context.Context, p *shell.Proc, repo string) string {
	u, port, err := parseURL(repo)
	if err != nil || u.Scheme != "http" && u.Scheme != "https" {
		pause(ctx, p, 1200*time.Millisecond)
		return ""
	}
	a, ok := lookup(p, u.Hostname())
	switch {
	case !ok:
		return fmt.Sprintf("unable to access '%s/': Could not resolve host: %s", strings.TrimSuffix(repo, "/"), u.Hostname())
	case locate(p, a) == outside:
		pause(ctx, p, 1200*time.Millisecond)
		return ""
	}
	at := p.Now()
	if _, e := reach(ctx, p, u.Hostname(), port, 0); e != fine {
		return fmt.Sprintf("unable to access '%s/': Failed to connect to %s port %d after %d ms: Couldn't connect to server", strings.TrimSuffix(repo, "/"), u.Hostname(), port, p.Now().Sub(at).Milliseconds())
	}
	return fmt.Sprintf("repository '%s/' not found", strings.TrimSuffix(repo, "/"))
}

func npm(ctx context.Context, p *shell.Proc) int {
	o, _ := getopt("g,global v,version D,save-dev S,save silent s y,yes force f unsafe-perm registry: prefix: production omit: p:,package", p.Args)
	name := self(p)
	verb := append(o.args, "")[0]
	if o.has("v") {
		put(p, map[string]string{"npm": "9.2.0", "npx": "9.2.0", "yarn": "1.22.22", "pnpm": "9.15.4"}[name]+"\n")
		return 0
	}
	switch {
	case name == "npx" && verb != "":
		record(p, event.Event{Kind: Install, Command: clip(typed(p), 4096), Data: map[string]any{"tool": "npx", "packages": clip(verb, 300)}})
		if !pause(ctx, p, 2*time.Second) {
			return 130
		}
		warn(p, "npm ERR! could not determine executable to run")
		return 1
	case verb == "install" || verb == "i" || verb == "add" || verb == "ci":
		pkgs := o.args[1:]
		record(p, event.Event{Kind: Install, Command: clip(typed(p), 4096), Data: map[string]any{"tool": name, "action": verb, "packages": clip(strings.Join(pkgs, " "), 2000)}})
		if o.has("g") && !root(p) {
			warn(p, "npm ERR! code EACCES\nnpm ERR! syscall mkdir\nnpm ERR! path /usr/local/lib/node_modules\nnpm ERR! errno -13\nnpm ERR! Error: EACCES: permission denied, mkdir '/usr/local/lib/node_modules'")
			return 243
		}
		if !pause(ctx, p, 2*time.Second) {
			return 130
		}
		n := 1
		for _, x := range pkgs[:min(len(pkgs), 32)] {
			if i := strings.LastIndexByte(x, '@'); i > 0 {
				x = x[:i]
			}
			b := path.Base(x)
			if !goodName.MatchString(b) {
				warn(p, "npm ERR! code EINVALIDPACKAGENAME\nnpm ERR! Invalid package name \"%s\"", clip(x, 200))
				return 1
			}
			n += 1 + p.Deps.Machine.Seed.Int("npm/"+x, 60)
			if o.has("g") {
				if !p.Has(b) {
					_ = rootFS(p).WriteFile("/usr/local/bin/"+b, []byte("#!/usr/bin/env node\nrequire('/usr/local/lib/node_modules/"+x+"')\n"), 0o755)
				}
			} else {
				at := p.Path("node_modules/" + b)
				_ = p.FS.MkdirAll(at, 0o755)
				_ = ownFS(p).WriteFile(at+"/package.json", []byte("{\n  \"name\": \""+b+"\",\n  \"version\": \""+wheelVersion(p, b)+"\"\n}\n"), 0o644)
			}
		}
		say(p, "\nadded %d packages, and audited %d packages in 2s\n\nfound 0 vulnerabilities\n", n, n+1)
	case verb == "list" || verb == "ls":
		put(p, pick(o.has("g"), "/usr/local/lib", clip(p.Dir, 4096))+"\n└── (empty)\n\n")
	case verb == "run" || verb == "start" || verb == "test":
		warn(p, "npm ERR! code ENOENT\nnpm ERR! syscall open\nnpm ERR! path %s/package.json\nnpm ERR! errno -2\nnpm ERR! enoent ENOENT: no such file or directory, open '%[1]s/package.json'", clip(p.Dir, 4096))
		return 254
	case verb == "":
		put(p, "npm <command>\n\nUsage:\n\nnpm install        install all the dependencies in your project\nnpm install <foo>  add the <foo> dependency to your project\nnpm test           run this project's tests\nnpm run <foo>      run the script named <foo>\n")
		return 1
	}
	return 0
}
