package sys

import (
	"context"
	"fmt"
	"io"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
)

// tool is a program that nobody finds on the machine until apt or pip has brought it, and that only pretends then.
type tool struct {
	version string // what it says of itself; "!" in front when that goes to standard error
	usage   string // its forms, after the name
	kind    string // how it behaves otherwise: a case of play
}

// tools by path. Several names of one program are joined by commas.
var tools = map[string]tool{
	"/usr/bin/aircrack-ng,airodump-ng":  {"Aircrack-ng 1.7", "[options] <input file(s)>", ""},
	"/usr/bin/ansible,ansible-playbook": {"ansible [core 2.16.3]\n  config file = None\n  python version = 3.12.3 (main, Nov  6 2025, 13:44:16) [GCC 13.3.0] (/usr/bin/python3)\n  jinja version = 3.1.2\n  libyaml = True", "[-h] [--version] [-v] [-i INVENTORY] [-m MODULE_NAME] [-a MODULE_ARGS] pattern", ""},
	"/usr/sbin/apache2,apachectl":       {"Server version: Apache/2.4.58 (Ubuntu)\nServer built:   2025-08-11T11:10:09", "[-D name] [-d directory] [-f file] [-k start|restart|graceful|stop] [-v] [-t]", "daemon"},
	"/usr/bin/aria2c":                   {"aria2 version 1.37.0", "[OPTIONS] [URI | MAGNET | TORRENT_FILE | METALINK_FILE]...", "fetch"},
	"/usr/bin/atop":                     {"Version: 2.10.0 - 2024/01/01 10:10:10", "[-flags] [interval [samples]]", "top"},
	"/usr/bin/autoconf":                 {"autoconf (GNU Autoconf) 2.71", "[OPTION]... [TEMPLATE-FILE]", "autoconf"},
	"/usr/bin/automake":                 {"automake (GNU automake) 1.16.5", "[OPTION]... [Makefile]...", "automake"},
	"/usr/bin/bison":                    {"bison (GNU Bison) 3.8.2", "[OPTION]... FILE", ""},
	"/usr/bin/bmon":                     {"bmon 4.0", "[OPTION]...", "net"},
	"/usr/bin/btop":                     {"btop version: 1.3.0", "[-h] [-v] [-/+t] [-p <id>] [--utf-force] [--debug]", "top"},
	"/usr/bin/certbot":                  {"certbot 2.9.0", "[SUBCOMMAND] [options] [-d DOMAIN] [-d DOMAIN] ...", ""},
	"/usr/bin/clang,clang++":            {"Ubuntu clang version 18.1.3 (1ubuntu1)\nTarget: x86_64-pc-linux-gnu\nThread model: posix\nInstalledDir: /usr/bin", "[options] file...", "as gcc"},
	"/usr/bin/clinfo":                   {"clinfo version 3.0.23.01.25", "[options ...]", "cuda"},
	"/usr/local/bin/deviceQuery,bandwidthTest,nvbandwidth,gpu_burn,vectorAdd,nbody": {"", "[options]", "cuda"},
	"/usr/bin/cmake":                       {"cmake version 3.28.3\n\nCMake suite maintained and supported by Kitware (kitware.com/cmake).", "[options] <path-to-source>", "cmake"},
	"/usr/bin/cpulimit":                    {"CPUlimit version 2.8", "[OPTIONS...] TARGET", "wrap"},
	"/usr/bin/docker-compose":              {"docker-compose version 1.29.2, build unknown", "[-f <arg>...] [options] [--] [COMMAND] [ARGS...]", "as docker compose"},
	"/usr/bin/dstat":                       {"pcp-dstat 6.2.0", "[-afv] [options..] [delay [count]]", "as vmstat"},
	"/usr/bin/expect":                      {"expect version 5.45.4", "[-div] [-c cmds] [[-f] cmdfile] [args]", ""},
	"/usr/bin/unbuffer":                    {"", "[-p] program [args]", "wrap"},
	"/usr/bin/fail2ban-client":             {"Fail2Ban v1.0.2", "[OPTIONS] <COMMAND>", ""},
	"/usr/bin/fail2ban-server":             {"Fail2Ban v1.0.2", "[OPTIONS]", "daemon"},
	"/usr/bin/ffmpeg":                      {"ffmpeg version 6.1.1-3ubuntu5 Copyright (c) 2000-2023 the FFmpeg developers\n  built with gcc 13 (Ubuntu 13.2.0-23ubuntu3)", "[options] [[infile options] -i infile]... {[outfile options] outfile}...", ""},
	"/usr/bin/ffprobe":                     {"ffprobe version 6.1.1-3ubuntu5 Copyright (c) 2007-2023 the FFmpeg developers\n  built with gcc 13 (Ubuntu 13.2.0-23ubuntu3)", "[OPTIONS] INPUT_FILE", ""},
	"/usr/bin/fping":                       {"fping: Version 5.1", "[options] [targets...]", "scan"},
	"/usr/bin/gawk":                        {"GNU Awk 5.2.1, API 3.2, PMA Avon 8-g1, (GNU MPFR 4.2.1, GNU MP 6.3.0)", "[POSIX or GNU style options] [--] 'program' file ...", "as awk"},
	"/usr/bin/gdb":                         {"GNU gdb (Ubuntu 15.0.50.20240403-0ubuntu1) 15.0.50.20240403-git", "[options] [executable-file [core-file or process-id]]", "gdb"},
	"/usr/bin/gpg":                         {"gpg (GnuPG) 2.4.4\nlibgcrypt 1.10.3", "[options] [files]", ""},
	"/usr/bin/go":                          {"go version go1.22.2 linux/amd64", "<command> [arguments]", "go"},
	"/usr/bin/gofmt":                       {"", "[flags] [path ...]", ""},
	"/usr/bin/hashcat":                     {"v6.2.6", "[options]... hash|hashfile|hccapxfile [dictionary|mask|directory]...", "hashcat"},
	"/usr/sbin/hping3":                     {"hping3 version 3.0.0-alpha-2", "host [options]", "scan"},
	"/usr/bin/lstopo-no-graphics":          {"lstopo-no-graphics 2.10.0", "[ options ] ... [ filename.format ]", "lstopo"},
	"/usr/bin/hwloc-info":                  {"hwloc-info 2.10.0", "[ options ] ... [ object ] ...", "lstopo"},
	"/usr/bin/hydra":                       {"Hydra v9.5 (c) 2023 by van Hauser/THC & David Maciejak", "[[[-l LOGIN|-L FILE] [-p PASS|-P FILE]] | [-C FILE]] [-e nsr] [-o FILE] [-t TASKS] [-M FILE [-T TASKS]] [-w TIME] [-s PORT] [service://server[:PORT][/OPT]]", "scan"},
	"/usr/sbin/iftop":                      {"iftop, version 1.0pre4", "-h | [-npblNBP] [-i interface] [-f filter code] [-F net/mask]", "net"},
	"/usr/bin/inotifywait,inotifywatch":    {"inotifywait 3.22.6.0", "[ options ] file1 [ file2 ] [ file3 ] [ ... ]", "wait"},
	"/usr/sbin/iotop":                      {"iotop 0.6", "[OPTIONS]", "top"},
	"/usr/bin/iperf3":                      {"iperf 3.16 (cJSON 1.7.15)", "[-s|-c host] [options]", "iperf"},
	"/usr/sbin/john":                       {"John the Ripper password cracker, version 1.9.0", "[OPTIONS] [PASSWORD-FILES]", "john"},
	"/usr/bin/libtoolize":                  {"libtoolize (GNU libtool) 2.4.7", "[OPTION]...", ""},
	"/usr/bin/locate":                      {"locate (GNU findutils) 4.9.0", "[OPTION]... PATTERN...", "locate"},
	"/usr/bin/lynx":                        {"Lynx Version 2.9.0rel.0 (25 Jan 2023)", "[options] [file]", "fetch"},
	"/usr/bin/masscan":                     {"\nMasscan version 1.3.2 ( https://github.com/robertdavidgraham/masscan )", "-p80,8000-8100 10.0.0.0/8 --rate=10000", "scan"},
	"/usr/bin/mosh":                        {"mosh 1.4.0 [build mosh 1.4.0]", "[options] [--] [user@]host [command...]", "far"},
	"/usr/bin/mosh-server":                 {"mosh-server (mosh 1.4.0) [build mosh 1.4.0]", "new [-s] [-v] [-i LOCALADDR] [-p PORT[:PORT2]] [-c COLORS] [-l NAME=VALUE] [-- COMMAND...]", ""},
	"/usr/bin/mysql,mysqldump":             {"mysql  Ver 8.0.46-0ubuntu0.24.04.6 for Linux on x86_64 ((Ubuntu))", "[OPTIONS] [database]", "mysql"},
	"/usr/bin/nasm":                        {"NASM version 2.16.01", "[-@ response_file] [options...] [--] filename", ""},
	"/usr/bin/nc.traditional":              {"", "[-options] hostname port[s] [ports] ...", "as nc"},
	"/usr/bin/ncdu":                        {"ncdu 1.19", "[options] <directory>", "top"},
	"/usr/bin/neofetch":                    {"Neofetch 7.1.0", "func_name --option \"value\" --option \"value\"", "neofetch"},
	"/usr/sbin/nethogs":                    {"version 0.8.7", "[-V] [-h] [-x] [-b] [-d seconds] [-v mode] [-c count] [-t] [-p] [-s] [-a] [-l] [-f filter] [-C] [-P pid] [device [device [device ...]]]", "net"},
	"/usr/bin/caddy":                       {"v" + world.CaddyVersion + " h1:bhZtcRKQOq0fuLvEgCdPYvUxXyGn9kzjG4lh2332DTE=", "[command]", "daemon"},
	"/usr/sbin/nginx":                      {"!nginx version: nginx/1.24.0 (Ubuntu)", "[-?hvVtTq] [-s signal] [-p prefix] [-e filename] [-c filename] [-g directives]", "daemon"},
	"/usr/bin/nload":                       {"nload version 0.7.4", "[options] [devices]", "net"},
	"/usr/sbin/sshd":                       {"!OpenSSH_9.6p1 Ubuntu-3ubuntu13.20, OpenSSL 3.0.13 30 Jan 2024", "[-46DdeGiqTtV] [-C connection_spec] [-c host_cert_file] [-E log_file] [-f config_file] [-g login_grace_time] [-h host_key_file] [-o option] [-p port] [-u len]", "sshd"},
	"/usr/sbin/openvpn":                    {"OpenVPN 2.6.14 x86_64-pc-linux-gnu [SSL (OpenSSL)] [LZO] [LZ4] [EPOLL] [PKCS11] [MH/PKTINFO] [AEAD] [DCO]", "[options ...]", ""},
	"/usr/bin/7z":                          {"\n7-Zip [64] 16.02 : Copyright (c) 1999-2016 Igor Pavlov : 2016-05-21", "<command> [<switches>...] <archive_name> [<file_names>...]", ""},
	"/usr/bin/pigz":                        {"pigz 2.8", "[options] [files ...]", "as gzip"},
	"/usr/bin/pkg-config":                  {"1.8.1", "[OPTIONS] [LIBRARIES]", "pkgconf"},
	"/usr/bin/psql,pg_dump":                {"psql (PostgreSQL) 16.16 (Ubuntu 16.16-0ubuntu0.24.04.1)", "[OPTION]... [DBNAME [USERNAME]]", "psql"},
	"/usr/bin/proxychains4":                {"", "-q -f config_file program_name [arguments]", "wrap"},
	"/usr/bin/rclone":                      {"rclone v1.60.1-DEV\n- os/version: ubuntu 24.04 (64 bit)\n- os/type: linux\n- os/arch: amd64\n- go/version: go1.22.2\n- go/linking: dynamic\n- go/tags: none", "[flags]\n[command]", "rclone"},
	"/usr/bin/redis-server":                {"Redis server v=" + world.Redis.Version + " sha=00000000:0 malloc=jemalloc-5.3.0 bits=64 build=" + world.Redis.Build, "[/path/to/redis.conf] [options] [-]", "daemon"},
	"/usr/bin/redis-cli,redis-benchmark":   {"redis-cli " + world.Redis.Version, "[OPTIONS] [cmd [arg [arg ...]]]", "redis"},
	"/usr/bin/ss-server,ss-local,ss-redir": {"shadowsocks-libev 3.3.5", "-s <server_host> -p <server_port> -k <password> -m <encrypt_method>", "daemon"},
	"/usr/bin/add-apt-repository":          {"", "[-h] [-d] [-r] [-s] [-c COMPONENT] [-p POCKET] [-y] [-n] [-l] [--dry-run] [-L] [-P PPA] [-C CLOUD] [-U URI] [-S SOURCESLINE] [line ...]", ""},
	"/usr/bin/sqlite3":                     {"3.45.1 2024-01-30 16:01:20 e876e51a0ed5c5b3126f52e532044363a014bc594cfefa87ffb5b82257ccalt1 (64-bit)", "[OPTIONS] [FILENAME [SQL...]]", "sqlite"},
	"/usr/sbin/squid":                      {"Squid Cache: Version 6.14", "[-cdzCFNRVYX] [-n name] [-s | -l facility] [-f config-file] [-[au] port] [-k signal]", "daemon"},
	"/usr/sbin/named":                      {"BIND 9.18.39-0ubuntu0.24.04.9-Ubuntu (Extended Support Version) <id:>", "[-4|-6] [-c conffile] [-d debuglevel] [-f|-g] [-p port] [-t chrootdir] [-u username]", "daemon"},
	"/usr/bin/strace":                      {"strace -- version 6.8", "[-ACdffhiqqrtttTvVwxxyyzZ] [-e EXPR]... [-o FILE] PROG [ARGS]", "strace"},
	"/usr/bin/stress":                      {"stress 1.0.7", "[OPTION [ARG]] ...", "stress"},
	"/usr/bin/stress-ng":                   {"stress-ng, version 0.17.06 (gcc 13.2.0, x86_64 Linux 6.8.0)", "[OPTION [ARG]]", "stress"},
	"/usr/bin/stunnel4":                    {"!stunnel 5.72 on x86_64-pc-linux-gnu platform", "[<filename>] | -fd <n> | -help | -version | -sockets | -options", "daemon"},
	"/usr/bin/supervisord":                 {"4.2.5", "[options]", "daemon"},
	"/usr/bin/supervisorctl":               {"4.2.5", "[options] [action [arguments]]", ""},
	"/usr/bin/sysbench":                    {"sysbench 1.0.20", "[options]... [testname] [command]", "stress"},
	"/usr/bin/tcpdump":                     {"tcpdump version 4.99.4\nlibpcap version 1.10.4 (with TPACKET_V3)\nOpenSSL 3.0.13 30 Jan 2024", "[-AbdDefhHIJKlLnNOpqStuUvxX#] [ -B size ] [ -c count ] [ -i interface ] [ -w file ] [ expression ]", "tcpdump"},
	"/usr/bin/tshark":                      {"TShark (Wireshark) 4.2.2 (Git v4.2.2 packaged as 4.2.2-1.1build3).", "[options] ...", "tcpdump"},
	"/usr/bin/tor":                         {"Tor version 0.4.8.10.", "-f <torrc> [args]", "tor"},
	"/usr/bin/torsocks":                    {"Torsocks 2.4.0", "[OPTIONS] [COMMAND [arg ...]]", "wrap"},
	"/usr/bin/tree":                        {"tree v2.1.1 © 1996 - 2023 by Steve Baker, Thomas Moore, Francesc Rocher, Florian Sesser, Kyosuke Tokoro", "[-acdfghilnpqrstuvxACDFJQNSUX] [-L level] [-I pattern] [--] [directory ...]", "tree"},
	"/usr/bin/unrar":                       {"\nUNRAR 7.00 freeware      Copyright (c) 1993-2024 Alexander Roshal", "<command> -<switch 1> -<switch N> <archive> <files...>", ""},
	"/usr/bin/w3m":                         {"w3m version w3m/0.5.3+git20230121", "[options] [URL or filename]", "fetch"},
	"/usr/bin/whois":                       {"Version 5.5.22.", "[OPTION]... OBJECT...", "whois"},
	"/usr/bin/wg":                          {"wireguard-tools v1.0.20210914 - https://git.zx2c4.com/wireguard-tools/", "<cmd> [<args>]", "wg"},
	"/usr/bin/wg-quick":                    {"", "[ up | down | save | strip ] [ CONFIG_FILE | INTERFACE ]", ""},
	"/usr/bin/yara":                        {"4.5.0", "[OPTION]... [NAMESPACE:]RULES_FILE... FILE | DIR | PID", ""},
	"/usr/sbin/zmap":                       {"zmap 2.1.1", "[OPTION]... [SUBNETS]...", "scan"},
	"/usr/bin/zstd":                        {"*** Zstandard CLI (64-bit) v1.5.5, by Yann Collet ***", "[OPTIONS...] [INPUT... | -] [-o OUTPUT]", ""},
	"/usr/bin/figlet":                      {"", "[ -cklnoprstvxDELNRSWX ] [ -d fontdirectory ] [ -f fontfile ] [ -w outputwidth ] [ message ]", ""},

	"/usr/local/bin/vllm":       {"", "[-h] [-v] {chat,complete,serve,bench,collect-env,run-batch} ...", "vllm"},
	"/usr/local/bin/ollama":     {"", "[flags]\n[command]", "ollama"},
	"/usr/local/bin/uv":         {"uv 0.9.18", "[OPTIONS] <COMMAND>", "uv"},
	"/usr/local/bin/torchrun":   {"", "[-h] [--nnodes NNODES] [--nproc-per-node NPROC_PER_NODE] training_script ...", "torchrun"},
	"/usr/local/bin/nvitop":     {"nvitop 1.6.1", "[--help] [--version] [--once | --monitor [{auto,full,compact}]] [--interval SEC]", "as nvtop"},
	"/usr/local/bin/jupyter":    {"Selected Jupyter core packages...\nIPython          : 9.8.0\njupyter_client   : 8.7.0\njupyter_core     : 5.9.1\njupyter_server   : 2.21.3\njupyterlab       : 4.7.0", "[-h] [--version] [--config-dir] [--data-dir] [--runtime-dir] [--paths] [subcommand]", "jupyter"},
	"/usr/local/bin/flask":      {"Python 3.12.3\nFlask 3.1.2\nWerkzeug 3.1.4", "[OPTIONS] COMMAND [ARGS]...", ""},
	"/usr/local/bin/accelerate": {"", "<command> [<args>]", ""},
}

// standard are the tools of a plain Ubuntu server.
var standard = []string{"/usr/bin/gpg", "/usr/bin/strace", "/usr/bin/tcpdump", "/usr/sbin/sshd"}

func init() {
	for names, t := range tools {
		l := strings.Split(names, ",")
		dir := path.Dir(l[0])
		for _, n := range l {
			p := path.Join(dir, path.Base(n))
			add(t.run, p)
			if !slices.Contains(standard, p) {
				world.Spare(p)
			}
		}
	}
	// Commands that have a file of their own, but no package on the machine.
	for _, n := range []string{"php", "ruby", "zsh", "tftp", "ftpget", "sshpass", "gpustat", "aptitude", "node", "nodejs", "npm", "npx", "yarn", "pnpm", "ncat"} {
		world.Spare("/usr/bin/" + n)
	}
	world.Spare("/usr/local/bin/conda", "/usr/local/bin/mamba", "/usr/sbin/apk")
}

// versions are the ways to ask a program for its version, and helps for how it is used.
var (
	versions = []string{"--version", "-version", "-V", "-v", "version"}
	helps    = []string{"--help", "-h", "-help", "help"}
)

func (t tool) run(ctx context.Context, p *shell.Proc) int {
	n := self(p)
	first := append(slices.Clone(p.Args), "")[0]
	alone := len(p.Args) == 1 // -v, -V and -h mean something else to many a program when more follows
	if slices.Contains(versions, first) && t.version != "" && (alone && first != "-v" || strings.HasPrefix(first, "--") || first == "-v" && alone && !slices.Contains([]string{"tree", "tcpdump", "strace", "gawk"}, n)) {
		v, w := t.version, p.Stdout
		if x := p.Getenv("NGINX_VERSION"); n == "nginx" && x != "" { // in the image, which has a newer one
			v = "!nginx version: nginx/" + x
		}
		if strings.HasPrefix(v, "!") {
			v, w = v[1:], p.Stderr
		}
		if i := strings.IndexAny(v, " "); i > 0 && strings.Contains(v[:i], "mysql") && n != v[:i] {
			v = n + v[i:]
		}
		if t.kind == "redis" { // the one that came with the server
			for _, k := range world.Packages(p.Deps.Machine) {
				if _, up, _ := strings.Cut(k.Version, ":"); k.Name == "redis-tools" {
					v = "redis-cli " + strings.Split(up, "-")[0]
				}
			}
		}
		_, _ = io.WriteString(w, v+"\n")
		return 0
	}
	if slices.Contains(helps, first) && (t.kind != "cuda" || first == "--help") && (alone || first == "--help") {
		put(p, usage(p, t.how(n)))
		return 0
	}
	return t.play(ctx, p, n)
}

// how is a text of our own in the place of the program's.
func (t tool) how(n string) string {
	return "Usage: " + n + " " + strings.ReplaceAll(t.usage, "\n", "\n       "+n+" ") + "\n"
}

// play does the little that each kind of program does.
func (t tool) play(ctx context.Context, p *shell.Proc, n string) int {
	kind, as, _ := strings.Cut(t.kind, " ")
	lost := func(status int) int { // called with nothing to do
		_, _ = io.WriteString(p.Stderr, usage(p, t.how(n)))
		return status
	}
	switch kind {
	case "as":
		f := strings.Fields(as)
		return p.Exec(ctx, f[0], append(f[1:], p.Args...)...)
	case "wrap":
		return wrap(ctx, p, n, lost)
	case "scan":
		return scan(ctx, p, n, lost)
	case "fetch":
		u := ""
		for _, a := range p.Args {
			if !strings.HasPrefix(a, "-") {
				u = a
			}
		}
		if u == "" {
			return lost(1)
		}
		if n == "aria2c" {
			return p.Exec(ctx, "wget", u)
		}
		return p.Exec(ctx, "curl", "-sL", u)
	case "top", "net":
		if n == "iotop" && !root(p) {
			warn(p, "Netlink error: Operation not permitted (try running as root)")
			return 1
		}
		if !p.IsTTY(1) {
			warn(p, "Error opening terminal: unknown.")
			return 1
		}
		if kind == "net" {
			return screen(ctx, p, time.Second, func(cols, _ int) string { return rates(p, cols) })
		}
		return screen(ctx, p, 2*time.Second, func(cols, rows int) string { return topText(p, &opts{}, cols, rows) })
	case "daemon":
		return launch(p, n)
	case "stress":
		return stress(ctx, p, n, lost)
	case "tcpdump":
		return tcpdump(ctx, p, n)
	case "tree":
		return tree(p)
	case "neofetch":
		return neofetch(p)
	case "mysql":
		return mysqlCmd(ctx, p, n)
	case "psql":
		return psqlCmd(ctx, p, n)
	case "redis":
		return redisCmd(ctx, p, n)
	case "cuda":
		return cudaTool(ctx, p, n)
	case "vllm", "ollama", "torchrun", "hashcat":
		return gpuTool(ctx, p, n, lost)
	case "wait":
		if len(p.Args) == 0 {
			return lost(1)
		}
		warn(p, "Setting up watches.\nWatches established.")
		<-ctx.Done()
		return 130
	case "tor":
		return tor(ctx, p)
	case "go":
		switch v := append(slices.Clone(p.Args), "")[0]; v {
		case "":
			return lost(2)
		case "env":
			say(p, "GOARCH='amd64'\nGOOS='linux'\nGOPATH='%s/go'\nGOROOT='/usr/lib/go-1.22'\nGOVERSION='go1.22.2'\n", p.User.Home)
			return 0
		case "install", "get":
			record(p, event.Event{Kind: Install, Command: clip(typed(p), 4096), Data: map[string]any{"tool": "go", "packages": clip(strings.Join(p.Args[1:], " "), 2000)}})
			pause(ctx, p, 3*time.Second)
			return 0
		}
		warn(p, "go: go.mod file not found in current directory or any parent directory; see 'go help modules'")
		return 1
	case "cmake":
		dir := p.Dir
		for i, a := range p.Args {
			if a == "-S" && i+1 < len(p.Args) || !strings.HasPrefix(a, "-") && (i == 0 || !strings.HasPrefix(p.Args[i-1], "-")) {
				dir = p.Path(strings.TrimPrefix(p.Args[min(i+pick(a == "-S", 1, 0), len(p.Args)-1)], "-"))
			}
		}
		if len(p.Args) == 0 {
			return lost(1)
		}
		if i := slices.Index(p.Args, "--build"); i >= 0 {
			if at := p.Path(append(slices.Clone(p.Args), ".")[i+1]); exists(p, at+"/CMakeCache.txt") {
				return p.Exec(ctx, "make", "-C", at)
			}
			warn(p, "Error: could not load cache")
			return 1
		}
		if !exists(p, dir+"/CMakeLists.txt") {
			warn(p, "CMake Error: The source directory \"%s\" does not appear to contain CMakeLists.txt.\nSpecify --help for usage, or press the help button on the CMake GUI.", clip(dir, 4096))
			return 1
		}
		if st, ok := cmakeSample(ctx, p, dir); ok {
			return st
		}
		put(p, "-- The C compiler identification is GNU 13.3.0\n-- The CXX compiler identification is GNU 13.3.0\n-- Detecting C compiler ABI info\n")
		if !pause(ctx, p, 900*time.Millisecond) {
			return 130
		}
		warn(p, "CMake Error at CMakeLists.txt:1 (project):\n  No CMAKE_CXX_COMPILER could be found.\n")
		put(p, "-- Configuring incomplete, errors occurred!\n")
		return 1
	case "autoconf":
		warn(p, "autoconf: error: no input file")
		return 1
	case "automake":
		warn(p, "automake: error: 'configure.ac' is required")
		return 1
	case "locate":
		if len(p.Args) == 0 {
			warn(p, "locate: no pattern to search for specified")
		} else {
			warn(p, "locate: /var/cache/locate/locatedb: No such file or directory")
		}
		return 1
	case "gdb":
		put(p, t.version+"\nFor help, type \"help\".\nType \"apropos word\" to search for commands related to \"word\".\n")
		return prompt(p, "(gdb) ", "No symbol table is loaded.  Use the \"file\" command.\n", "quit", "q")
	case "sqlite":
		if len(p.Args) > 1 {
			return 0
		}
		if p.IsTTY(0) {
			put(p, "SQLite version 3.45.1 2024-01-30 16:01:20\nEnter \".help\" for usage hints.\n"+pick(len(p.Args) == 0, "Connected to a transient in-memory database.\nUse \".open FILENAME\" to reopen on a persistent database.\n", ""))
		}
		return prompt(p, pick(p.IsTTY(0), "sqlite> ", ""), "", ".quit", ".exit")
	case "iperf":
		o, bad := getopt("s,server c:,client p:,port t: P: R u D", p.Args)
		switch {
		case bad != "" || !o.has("s", "c"):
			warn(p, "iperf3: parameter error - must either be a client (-c) or server (-s)\n")
			return lost(1)
		case o.has("c"):
			host, port := o.get("c", ""), o.num("p", 5201, 1, 65535)
			connectEvent(p, n, host, port)
			if a, e := reach(ctx, p, host, port, 0); e != fine {
				warn(p, "iperf3: error - unable to connect to server: %s", pick(e == noName, unresolved(p, host), e.String()))
				_ = a
			} else {
				warn(p, "iperf3: error - unable to receive control message: Bad file descriptor")
			}
			return 1
		}
		say(p, "-----------------------------------------------------------\nServer listening on %d (test #1)\n-----------------------------------------------------------\n", o.num("p", 5201, 1, 65535))
		<-ctx.Done()
		return 130
	case "john":
		if len(p.Args) == 0 {
			return lost(0)
		}
		put(p, "Created directory: "+p.User.Home+"/.john\nNo password hashes loaded (see FAQ)\n")
		return pick(slices.Contains(p.Args, "--test"), 0, 1)
	case "strace":
		return strace(ctx, p, lost)
	case "sshd":
		if slices.Contains(p.Args, "-t") {
			return 0
		}
		if !strings.HasPrefix(p.Name, "/") {
			warn(p, "sshd re-exec requires execution with an absolute path")
			return 1
		}
		return launch(p, n)
	case "whois":
		if len(p.Args) == 0 {
			return lost(1)
		}
		connectEvent(p, n, p.Args[len(p.Args)-1], 43)
		pause(ctx, p, 3*time.Second)
		warn(p, "Timeout.")
		return 2
	case "far":
		p.Exec(ctx, "ssh", clip(append(slices.Clone(p.Args), "")[0], 255))
		warn(p, "/usr/bin/mosh: Did not find mosh server startup message. (Have you installed mosh on your server?)")
		return 10
	case "lstopo":
		return lstopo(p)
	case "pkgconf":
		if len(p.Args) == 0 {
			warn(p, "Must specify package names on the command line")
		} else if l := p.Args[len(p.Args)-1]; !strings.HasPrefix(l, "-") {
			warn(p, "Package %s was not found in the pkg-config search path.\nPerhaps you should add the directory containing `%[1]s.pc'\nto the PKG_CONFIG_PATH environment variable\nPackage '%[1]s', required by 'virtual:world', not found", clip(l, 200))
		}
		return 1
	case "rclone":
		if v := append(slices.Clone(p.Args), "")[0]; v == "listremotes" {
			return 0
		} else if v == "" {
			return lost(0)
		}
		warn(p, "%s NOTICE: Config file \"%s/.config/rclone/rclone.conf\" not found - using defaults", p.Now().UTC().Format("2006/01/02 15:04:05"), p.User.Home)
		return 1
	case "uv":
		if len(p.Args) > 1 && p.Args[0] == "pip" {
			return p.Exec(ctx, "pip3", append(slices.Clone(p.Args[1:]), "--break-system-packages")...)
		}
		return lost(2)
	case "jupyter":
		if len(p.Args) == 0 {
			return lost(1)
		}
		warn(p, "[C %s ServerApp] Running as root is not recommended. Use --allow-root to bypass.", p.Now().UTC().Format("2006-01-02 15:04:05.000"))
		return 1
	case "wg":
		return 0
	}
	if len(p.Args) == 0 {
		return lost(1)
	}
	return 0
}

// prompt answers every line of a dialogue with the same words, until one of quit.
func prompt(p *shell.Proc, ask, answer string, quit ...string) int {
	for range 1000 {
		if !put(p, ask) {
			return 1
		}
		l, err := p.ReadLine()
		if l = strings.TrimSpace(l); err != nil || slices.Contains(quit, l) {
			return 0
		}
		if l != "" && !put(p, answer) {
			return 1
		}
	}
	return 0
}

// wrap runs another command, which is what proxychains, torsocks, unbuffer and cpulimit are for.
func wrap(ctx context.Context, p *shell.Proc, n string, lost func(int) int) int {
	args := p.Args
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		skip := 1
		if slices.Contains([]string{"-f", "-l", "-e", "-c", "-u", "-P", "-a"}, args[0]) && args[0] != "--" {
			skip = 2
		}
		args = args[min(skip, len(args)):]
	}
	switch {
	case len(args) == 0 && n == "cpulimit" && len(p.Args) > 1: // -p PID
		<-ctx.Done()
		return 130
	case len(args) == 0:
		return lost(1)
	}
	if n == "proxychains4" && !slices.Contains(p.Args, "-q") {
		warn(p, "[proxychains] config file found: /etc/proxychains4.conf\n[proxychains] preloading /usr/lib/x86_64-linux-gnu/libproxychains.so.4\n[proxychains] DLL init: proxychains-ng 4.17")
	}
	return p.Exec(ctx, args[0], args[1:]...)
}

// scan is a program that looks for other machines. It sends nothing: the targets are recorded, and nobody answers.
func scan(ctx context.Context, p *shell.Proc, n string, lost func(int) int) int {
	var targets []string
	port, rate := 0, ""
	for i := 0; i < len(p.Args); i++ {
		a := p.Args[i]
		next := append(slices.Clone(p.Args[i+1:]), "")[0]
		switch {
		case strings.HasPrefix(a, "-p") && n != "hydra":
			v := pick(len(a) > 2 && a[1] != '-', a[2:], next)
			port, _ = strconv.Atoi(strings.FieldsFunc(v+",0", func(r rune) bool { return r == ',' || r == '-' })[0])
			if len(a) == 2 {
				i++
			}
		case strings.HasPrefix(a, "--rate"), a == "-r":
			if _, v, ok := strings.Cut(a, "="); ok {
				rate = v
			} else {
				rate = next
				i++
			}
		case a == "-l" || a == "-L" || a == "-P" || a == "-C" || a == "-o" || a == "-t" || a == "-M" || a == "-s" || a == "-w" || a == "-iL" || a == "-oX" || a == "-oL" || a == "-oJ" || a == "-e" || a == "-B" || a == "-c" || a == "-d" || a == "-i" || a == "-p" || a == "--exclude":
			i++
		case !strings.HasPrefix(a, "-") && len(targets) < 64:
			targets = append(targets, clip(a, 255))
		}
	}
	if len(targets) == 0 && !slices.ContainsFunc(p.Args, func(a string) bool { return a == "-iL" || a == "-M" || a == "-c" || a == "-f" || a == "-g" }) && n != "zmap" {
		return lost(1)
	}
	if !root(p) && n != "hydra" && n != "fping" {
		switch n {
		case "masscan":
			warn(p, "[-] FAIL: permission denied\n [hint] need to sudo or run as root or something")
		case "zmap":
			warn(p, "%s [FATAL] csv: root or capabilities required to open a raw socket", p.Now().UTC().Format("Jan 02 15:04:05.000"))
		default:
			warn(p, "[open_sockraw] socket(): Operation not permitted\n[main] can't open raw socket")
		}
		return 1
	}
	tag(p, "scan")
	record(p, event.Event{Kind: Connect, Host: append(slices.Clone(targets), "")[0], Command: clip(typed(p), 4096), Data: map[string]any{"tool": n, "port": port, "targets": targets}})
	switch now := p.Now().UTC(); n {
	case "masscan":
		warn(p, "Starting masscan 1.3.2 (http://bit.ly/14GZzcT) at %s\nInitiating SYN Stealth Scan\nScanning %d hosts [1 port/host]", now.Format("2006-01-02 15:04:05 MST"), hostsIn(targets))
		return tick(ctx, p, 12, func(i int) {
			_, _ = fmt.Fprintf(p.Stderr, "rate:  %s-kpps, %5.2f%% done, waiting %d-secs, found=0       \r", pick(rate == "", "0.10", clip(rate, 12)), min(100, float64(i+1)*25), max(-1, 10-i))
		}, "")
	case "zmap":
		return tick(ctx, p, 12, func(i int) {
			warn(p, " 0:%02d %d%%; send: %d done (%s Kp/s avg); recv: 0 0 p/s (0 p/s avg); drops: 0 p/s (0 p/s avg); hitrate: 0.00%%", i, min(100, i*12), i*9800, "9.80")
		}, "")
	case "hydra":
		say(p, "Hydra v9.5 (c) 2023 by van Hauser/THC & David Maciejak\n\nHydra (https://github.com/vanhauser-thc/thc-hydra) starting at %s\n[DATA] max 16 tasks per 1 server, overall 16 tasks\n[DATA] attacking %s\n", now.Format("2006-01-02 15:04:05"), clip(strings.Join(targets, " "), 300))
		return tick(ctx, p, 30, func(int) {}, "[ERROR] all children were disabled due too many connection errors\n0 of 1 target completed, 0 valid password found\n")
	case "fping":
		for _, t := range targets {
			a, ok := lookup(p, t)
			switch {
			case !ok:
				warn(p, "%s: %s", t, unresolved(p, t))
			case locate(p, a) == outside:
				pause(ctx, p, 1500*time.Millisecond)
				say(p, "%s is unreachable\n", t)
			default:
				say(p, "%s is alive\n", t)
			}
		}
		return 0
	}
	say(p, "HPING %s (%s %[1]s): S set, 40 headers + 0 data bytes\n", targets[0], uplink(p))
	st := tick(ctx, p, 3600, func(int) {}, "")
	say(p, "\n--- %s hping statistic ---\n%d packets transmitted, 0 packets received, 100%% packet loss\nround-trip min/avg/max = 0.0/0.0/0.0 ms\n", targets[0], int(p.Now().Sub(now0(p)).Seconds())+1)
	return max(st, 1)
}

func now0(p *shell.Proc) time.Time {
	for _, x := range p.Procs.List() {
		if x.PID == p.PID {
			return x.Start
		}
	}
	return p.Now()
}

func hostsIn(targets []string) int {
	n := 0
	for _, t := range targets {
		_, bits, ok := strings.Cut(t, "/")
		b, err := strconv.Atoi(bits)
		if !ok || err != nil || b < 0 || b > 32 {
			b = 32
		}
		n += 1 << (32 - b)
	}
	return max(1, n)
}

// tick calls f once a second, n times, and then says end.
func tick(ctx context.Context, p *shell.Proc, n int, f func(i int), end string) int {
	for i := range n {
		f(i)
		if !pause(ctx, p, time.Second) {
			return 130
		}
	}
	put(p, end)
	return 0
}

// rates is the picture of nload, iftop and the like: what goes through the interfaces now.
func rates(p *shell.Proc, cols int) string {
	var b strings.Builder
	b.WriteString(clip(fmt.Sprintf("%-18s %14s %14s", "Interface", "RX", "TX"), cols) + "\n" + strings.Repeat("─", min(cols, 50)) + "\n")
	m, now := p.Deps.Machine, p.Now()
	for _, n := range nics(p) {
		rate := func(k string, v float64) float64 {
			return float64(telemetry.Counter(m, "net/"+k+n.Name, v, now)-telemetry.Counter(m, "net/"+k+n.Name, v, now.Add(-time.Second))) * 8 / 1e6
		}
		b.WriteString(clip(fmt.Sprintf("%-18s %9.2f Mb/s %9.2f Mb/s", n.Name, rate("rx/", n.Rx), rate("tx/", n.Tx)), cols) + "\n")
	}
	return b.String()
}

// caddy is what Caddy's program does besides being a server.
func caddy(p *shell.Proc, command string) int {
	const file = "/etc/caddy/Caddyfile"
	say := func(level, more string) string {
		return fmt.Sprintf(`{"level":"%s","ts":%d.%07d,%s}`, level, p.Now().Unix(), p.Now().Nanosecond()/100, more)
	}
	line := func(more string) string { return say("info", more) }
	using := line(`"msg":"using config from file","file":"` + file + `"`)
	switch command {
	case "validate":
		warn(p, "%s\n%s", using, line(`"msg":"adapted config to JSON","adapter":"caddyfile"`))
		put(p, "Valid configuration\n")
		return 0
	case "reload": // through the socket that the configuration turned off
		warn(p, "%s\n%s\n%s", using, line(`"msg":"adapted config to JSON","adapter":"caddyfile"`), say("error", `"msg":"sending configuration to instance: performing request: Post \"http://localhost:2019/load\": dial tcp [::1]:2019: connect: connection refused"`))
		return 1
	case "fmt":
		name := append(slices.Clone(p.Args[1:]), "Caddyfile")[0]
		b, err := p.FS.ReadFile(p.Path(name))
		if err != nil {
			warn(p, "%s", say("error", `"msg":`+strconv.Quote("reading input file: open "+clip(name, 200)+": no such file or directory")))
			return 1
		}
		put(p, string(b))
		return 0
	}
	warn(p, "Error: unknown command %q for \"caddy\"\nRun 'caddy --help' for usage.", clip(command, 200))
	return 1
}

// launch is a daemon started by hand: it goes to the background, if its port is free.
func launch(p *shell.Proc, n string) int {
	if n == "nginx" && slices.Contains(p.Args, "-t") {
		warn(p, "nginx: the configuration file /etc/nginx/nginx.conf syntax is ok\nnginx: configuration file /etc/nginx/nginx.conf test is successful")
		return 0
	}
	if first := append(slices.Clone(p.Args), "")[0]; n == "caddy" && first != "run" && first != "start" {
		return caddy(p, first)
	}
	if !root(p) && n != "redis-server" && n != "supervisord" && !strings.HasPrefix(n, "ss-") {
		warn(p, "%s: Permission denied", n)
		return 1
	}
	args, who := shown(typed(p))
	for _, l := range listens(shell.Process{Args: args}) {
		if _, busy := socketAt(p, l.Addr(), int(l.Port()), false); busy {
			switch n {
			case "nginx":
				warn(p, "nginx: [emerg] bind() to 0.0.0.0:80 failed (98: Address already in use)\nnginx: [emerg] still could not bind()")
			case "apache2", "apachectl":
				warn(p, "(98)Address already in use: AH00072: make_sock: could not bind to address [::]:80\nno listening sockets available, shutting down\nAH00015: Unable to open logs")
			default:
				warn(p, "Could not create server TCP listening socket *:%d: bind: Address already in use", l.Port())
			}
			return 1
		}
	}
	p.Procs.Add(shell.Process{PPID: 1, User: pick(root(p), who, p.User.Name), TTY: "?", Stat: "Ss", Start: p.Now(), VSZ: 55184, RSS: 9836, Args: clip(args, 1024)})
	return 0
}

// stress keeps processors busy for as long as it is told.
func stress(ctx context.Context, p *shell.Proc, n string, lost func(int) int) int {
	if len(p.Args) == 0 {
		return lost(1)
	}
	d, cpus := 24*time.Hour, 1
	for i, a := range p.Args {
		next := append(slices.Clone(p.Args[i+1:]), "")[0]
		if _, v, ok := strings.Cut(a, "="); ok {
			next = v
		}
		switch a, _, _ = strings.Cut(a, "="); a {
		case "-t", "--timeout", "--time":
			if n, err := strconv.Atoi(strings.TrimSuffix(next, "s")); err == nil {
				d = time.Duration(min(max(n, 0), 86400)) * time.Second
			} else if v, err := time.ParseDuration(next); err == nil {
				d = min(v, 24*time.Hour)
			}
		case "-c", "--cpu", "--threads":
			if n, err := strconv.Atoi(next); err == nil {
				cpus = pick(n <= 0, p.Deps.Machine.CPUs, min(n, 4096))
			}
		}
	}
	at := p.Now()
	if n == "sysbench" {
		d = min(d, 10*time.Second)
		put(p, "sysbench 1.0.20 (using system LuaJIT 2.1.1703358377)\n\nRunning the test with following options:\nNumber of threads: "+strconv.Itoa(cpus)+"\nInitializing random number generator from current time\n\n\nPrime numbers limit: 10000\n\nInitializing worker threads...\n\nThreads started!\n\n")
	} else {
		say(p, "%s: info:  [%d] dispatching hogs: %d cpu%s\n", n, p.PID, cpus, pick(n == "stress", ", 0 io, 0 vm, 0 hdd", ""))
	}
	busy := make([]int, 0, 64)
	for range min(cpus, 64) {
		busy = append(busy, p.Procs.Add(shell.Process{PPID: p.PID, User: p.User.Name, TTY: pick(p.TTY == "", "?", p.TTY), Stat: "R+", Start: at, CPU: 99.8 * float64(cpus) / float64(min(cpus, 64)), VSZ: 3712, RSS: 384, Args: typed(p)}))
	}
	ok := pause(ctx, p, d)
	for _, pid := range busy {
		p.Procs.Kill(pid)
	}
	if !ok {
		return 130
	}
	if n == "sysbench" {
		each := 1187 + p.Deps.Machine.Seed.Int("sysbench", 160)
		s := max(1, int(d.Seconds()))
		say(p, "CPU speed:\n    events per second: %8.2f\n\nGeneral statistics:\n    total time:                          %d.0004s\n    total number of events:              %d\n\nLatency (ms):\n         min:                                    0.77\n         avg:                                    0.80\n         max:                                    1.31\n         95th percentile:                        0.83\n\n", float64(each*cpus), s, each*cpus*s)
		return 0
	}
	say(p, "%s: info:  [%d] successful run completed in %ds\n", n, p.PID, int(d.Seconds()))
	return 0
}

// tcpdump shows the attacker's own connection, which is all the traffic it can be sure of.
func tcpdump(ctx context.Context, p *shell.Proc, n string) int {
	o, _ := getopt("i:,interface n c: w: v s: A X x e l q t U Z: r: D p B: f: Y: T: a:", p.Args)
	dev := o.get("i", uplink(p))
	if !root(p) {
		if n == "tshark" {
			warn(p, "Capturing on '%s'\ntshark: You don't have permission to capture on that device", clip(dev, 15))
		} else {
			warn(p, "tcpdump: %s: You don't have permission to perform this capture on that device\n(socket: Operation not permitted)", clip(dev, 15))
		}
		return 1
	}
	if dev != "any" && !slices.ContainsFunc(nics(p), func(x world.NIC) bool { return x.Name == dev }) && dev != "lo" {
		warn(p, "tcpdump: %s: No such device exists\n(No such device exists)", clip(dev, 15))
		return 1
	}
	if n == "tshark" {
		warn(p, "Running as user \"root\" and group \"root\". This could be dangerous.\nCapturing on '%s'", dev)
	} else {
		warn(p, "tcpdump: verbose output suppressed, use -v[v]... for full protocol decode\nlistening on %s, link-type EN10MB (Ethernet), snapshot length 262144 bytes", dev)
	}
	count, left := 0, o.num("c", 1<<30, 0, 1<<30)
	me := p.Deps.Machine.PrivateIP.String()
	if !o.has("n") {
		me = p.Deps.Machine.Hostname
	}
	seq := 1000 + p.Deps.Machine.Seed.Int("tcpdump", 90000)
	for ok := true; ok && left > 0 && p.Sleep(ctx, 400*time.Millisecond); {
		if p.Sess != nil && dev != "lo" && !o.has("w") {
			at := p.Now().UTC().Format("15:04:05.000000")
			if n == "tshark" {
				ok = say(p, "%5d %.9f %s → %s SSH 162 Server: Encrypted packet (len=108)\n", count+1, float64(count)*0.4, me, source(p))
			} else {
				ok = say(p, "%s IP %s.22 > %s.%d: Flags [P.], seq %d:%d, ack 1, win 501, length 108\n", at, me, source(p), p.Sess.Src.Port(), seq, seq+108)
			}
			seq += 108
		}
		count++
		left--
	}
	warn(p, "\n%d packets captured\n%[1]d packets received by filter\n0 packets dropped by kernel", count)
	return 0
}

func tree(p *shell.Proc) int {
	o, bad := getopt("a d f L: I: P: h s u g p D i C n F N Q noreport dirsfirst", p.Args)
	if bad != "" {
		warn(p, "tree: Invalid argument -`%s'.", strings.TrimPrefix(bad, "-"))
		return 1
	}
	deepest, dirs, files, left := o.num("L", 64, 1, 64), 0, 0, 20000
	var walk func(at, lead string, depth int) bool
	walk = func(at, lead string, depth int) bool {
		l, err := p.FS.ReadDir(at)
		if err != nil {
			return true
		}
		l = slices.DeleteFunc(l, func(i vfs.Info) bool {
			ok, _ := path.Match(o.get("I", ""), i.Name)
			return !o.has("a") && strings.HasPrefix(i.Name, ".") || o.has("d") && !i.Mode.IsDir() || ok
		})
		for k, i := range l {
			if left--; left < 0 {
				return false
			}
			end := k == len(l)-1
			name := pick(o.has("f"), at+"/"+i.Name, i.Name)
			if i.Target != "" {
				name += " -> " + i.Target
			}
			if !put(p, lead+pick(end, "└── ", "├── ")+event.Safe(name)+"\n") {
				return false
			}
			if !i.Mode.IsDir() {
				files++
				continue
			}
			dirs++
			if depth < deepest && !walk(at+"/"+i.Name, lead+pick(end, "    ", "│   "), depth+1) {
				return false
			}
		}
		return true
	}
	if len(o.args) == 0 {
		o.args = []string{"."}
	}
	status := 0
	for _, a := range o.args {
		if !exists(p, a) {
			put(p, clip(a, 4096)+"  [error opening dir]\n")
			status = 2
			continue
		}
		put(p, clip(a, 4096)+"\n")
		walk(p.Path(a), "", 1)
	}
	if !o.has("noreport") {
		say(p, "\n%d director%s, %d file%s\n", dirs, plural(dirs, "y", "ies"), files, plural(files, "", "s"))
	}
	return status
}

func neofetch(p *shell.Proc) int {
	m := p.Deps.Machine
	x := telemetry.MemoryAt(m, p.Now())
	who := p.User.Name + "@" + hostName(p)
	c := func(k, v string) string { return pick(p.IsTTY(1), "\x1b[1;31m"+k+"\x1b[0m: ", k+": ") + v }
	put(p, strings.Join([]string{who, strings.Repeat("-", len(who)), c("OS", "Ubuntu 24.04.5 LTS x86_64"), c("Host", world.FirmwareOf(m).Product), c("Kernel", m.Versions.Kernel), c("Uptime", upText(m.Uptime(p.Now()))), c("Packages", fmt.Sprintf("%d (dpkg)", len(installedPackages(p)))),
		c("Shell", "bash 5.2.21"), c("CPU", fmt.Sprintf("%s (%d)", m.CPUModel, m.CPUs)), c("GPU", fmt.Sprintf("%d x %s", len(m.GPUs), m.GPUName)), c("Memory", fmt.Sprintf("%dMiB / %dMiB", x.Used()/1024, x.Total/1024))}, "\n")+"\n\n")
	return 0
}

func tor(ctx context.Context, p *shell.Proc) int {
	line := func(s string) { say(p, "%s [notice] %s\n", p.Now().UTC().Format("Jan 02 15:04:05.000"), s) }
	line("Tor 0.4.8.10 running on Linux with Libevent 2.1.12-stable, OpenSSL 3.0.13, Zlib 1.3, Liblzma 5.4.5, Libzstd 1.5.5 and Glibc 2.39 as libc.")
	line("Read configuration file \"/etc/tor/torrc\".")
	line("Opening Socks listener on 127.0.0.1:9050")
	line("Opened Socks listener connection (ready) on 127.0.0.1:9050")
	line("Bootstrapped 0% (starting): Starting")
	line("Bootstrapped 5% (conn): Connecting to a relay")
	<-ctx.Done()
	return 130
}

func strace(ctx context.Context, p *shell.Proc, lost func(int) int) int {
	o, bad := getopt("+f c p: e: o: s: t T y v q r x k C i P: u: E:", p.Args)
	switch {
	case bad != "":
		return lost(1)
	case o.has("p"):
		pid := o.num("p", 0, 0, 1<<30)
		if !slices.ContainsFunc(p.Procs.List(), func(x shell.Process) bool { return x.PID == pid }) {
			warn(p, "strace: attach: ptrace(PTRACE_SEIZE, %d): No such process", pid)
			return 1
		}
		if !root(p) {
			warn(p, "strace: attach: ptrace(PTRACE_SEIZE, %d): Operation not permitted", pid)
			return 1
		}
		warn(p, "strace: Process %d attached\nrestart_syscall(<... resuming interrupted read ...>", pid)
		<-ctx.Done()
		warn(p, "strace: Process %d detached\n <detached ...>", pid)
		return 130
	case len(o.args) == 0:
		warn(p, "strace: must have PROG [ARGS] or -p PID\nTry 'strace -h' for more information.")
		return 1
	}
	if !o.has("o", "c") {
		name := o.args[0]
		if !strings.Contains(name, "/") {
			name = "/usr/bin/" + name
		}
		warn(p, "execve(%q, [%q%s], 0x7ffd%s /* %d vars */) = 0\nbrk(NULL)                               = 0x55%s000", clip(name, 200), clip(o.args[0], 200), pick(len(o.args) > 1, ", ...", ""), p.Deps.Machine.Seed.Hex("strace/env", 8), len(p.Environ()), p.Deps.Machine.Seed.Hex("strace/brk", 7))
	}
	st := p.Exec(ctx, o.args[0], o.args[1:]...)
	if !o.has("o", "c", "q") {
		warn(p, "exit_group(%d)                           = ?\n+++ exited with %[1]d +++", st)
	}
	return st
}

func lstopo(p *shell.Proc) int {
	m := p.Deps.Machine
	say(p, "Machine (%dGB total)\n", telemetry.MemoryAt(m, p.Now()).Total>>20)
	for i := range 2 {
		say(p, "  Package L#%d\n    NUMANode L#%[1]d (P#%[1]d %dGB)\n", i, telemetry.MemoryAt(m, p.Now()).Total>>21)
		for k, g := range m.GPUs {
			if k/((len(m.GPUs)+1)/2) == i {
				say(p, "    HostBridge\n      PCIBridge\n        PCI %s (3D)\n", strings.ToLower(g.BusID[4:]))
			}
		}
	}
	return 0
}
