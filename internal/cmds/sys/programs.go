package sys

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/story"
	"github.com/the-it-dept/honeypot/internal/world"
)

func init() { shell.Outline = outlined }

// outline is what a program says of itself that is there only as a name: the servers that ps shows, which run already,
// and what came with them. In all the texts {name} is the program, {v} and {commit} the release that this install runs,
// {pid} and {port} those of the one that is running, {opt} the option that was wrong and {o} its first letter.
type outline struct {
	by      string // the words that make it tell its version, or else --version
	version string
	help    string // its usage
	wrong   string // the line about an option that it does not have, before the usage
	code    int    // what it ends with then
	again   string // what it says when it is started a second time, or with a "!" before it, every time; "-" is nothing
	cli     bool   // it is a client too, which prints its usage for no words and for words that it does not know
}

const (
	getoptLong  = "{name}: unrecognized option '{opt}'"
	getoptShort = "{name}: invalid option -- '{o}'"
	goFlag      = "flag provided but not defined: -{long}"
	cobra       = "Error: unknown flag: {opt}"
	taken       = "listen tcp :{port}: bind: address already in use"
	systemdText = "systemd 255 (255.4-1ubuntu8.19)\n+PAM +AUDIT +SELINUX +APPARMOR +IMA +SMACK +SECCOMP +GCRYPT -GNUTLS +OPENSSL +ACL +BLKID +CURL +ELFUTILS +FIDO2 +IDN2 -IDN +IPTC +KMOD +LIBCRYPTSETUP +LIBFDISK +PCRE2 -PWQUALITY +P11KIT +QRENCODE +TPM2 +BZIP2 +LZ4 +XZ +ZLIB +ZSTD -BPF_FRAMEWORK -XKBCOMMON +UTMP +SYSVINIT default-hierarchy=unified"
)

// outlines are the texts of the releases that Ubuntu 24.04 and the makers ship. The version lines were read from the
// programs themselves where Ubuntu or a public image has them, those of NVIDIA's from memory. The usages are shorter than
// the real ones.
var outlines = map[string]outline{
	"containerd":                    {by: "--version -v", version: "containerd containerd.io v{v} {commit}", help: "NAME:\n   containerd - high performance container runtime\n\nUSAGE:\n   containerd [global options] command [command options]\n\nCOMMANDS:\n   config     Information on the containerd config\n   publish    Binary to publish events to containerd\n   help, h    Shows a list of commands or help for one command", wrong: "Incorrect Usage: " + goFlag + "\n", code: 1, again: "-"},
	"containerd-shim-runc-v2":       {by: "-v", version: "containerd-shim-runc-v2:\n  Version:  v{v}\n  Revision: {commit}\n  Go version: go1.25.11\n", help: "Usage of containerd-shim-runc-v2:\n  -address string\n    \tgrpc address back to main containerd\n  -bundle string\n    \tpath to the bundle if not workdir\n  -debug\n    \tenable debug output in logs\n  -id string\n    \tid of the task\n  -namespace string\n    \tnamespace that owns the shim", wrong: goFlag, code: 1, again: "!containerd-shim-runc-v2: shim namespace cannot be empty"},
	"ctr":                           {by: "--version -v", version: "ctr containerd.io v{v}", help: "NAME:\n   ctr - containerd CLI\n\nUSAGE:\n   ctr [global options] command [command options]\n\nCOMMANDS:\n   version, containers, content, events, images, leases, namespaces, pprof, run, snapshots, tasks, install, oci, shim", cli: true},
	"runc":                          {by: "--version -v", version: "runc version {v}\ncommit: v{v}-0-g{commit8}\nspec: 1.2.1\ngo: go1.25.11\nlibseccomp: 2.5.5", help: "NAME:\n   runc - Open Container Initiative runtime\n\nUSAGE:\n   runc [global options] command [command options] [arguments...]\n\nCOMMANDS:\n   checkpoint  checkpoint a running container\n   create      create a container\n   delete      delete any resources held by the container\n   events      display container events\n   exec        execute new process inside the container\n   kill        kill sends the specified signal to the container's init process\n   list        lists containers started by runc with the given root\n   ps          display the processes running inside a container\n   run         create and run a container\n   spec        create a new specification file\n   start       executes the user defined process in a created container\n   state       output the state of a container", wrong: "Incorrect Usage. " + goFlag + "\n", code: 1, cli: true},
	"dockerd":                       {by: "--version -v", version: "Docker version {docker}, build 89c5e8f", help: "Usage:  dockerd [OPTIONS]\n\nA self-sufficient runtime for containers.", wrong: "unknown flag: {opt}\nSee 'dockerd --help'.", code: 125, again: "failed to start daemon, ensure docker is not running or delete /var/run/docker.pid: process with PID {pid} is still running"},
	"docker-proxy":                  {version: "docker-proxy (commit 89c5e8f) version {docker}", help: "Usage of docker-proxy:\n  -container-ip string\n    \tcontainer ip\n  -container-port int\n    \tcontainer port (default -1)\n  -host-ip string\n    \thost ip\n  -host-port int\n    \thost port (default -1)\n  -proto string\n    \tproxy protocol (default \"tcp\")", wrong: goFlag, code: 2, again: "!container-ip and container-port must be set"},
	"docker-init":                   {version: "tini version 0.19.0 - git.de40ad0", by: "--version", help: "docker-init (tini version 0.19.0 - git.de40ad0)\nUsage: docker-init [OPTIONS] PROGRAM -- [ARGS] | --version", cli: true},
	"kubelet":                       {version: "Kubernetes {kube}", help: "The kubelet is the primary \"node agent\" that runs on each node.\n\nUsage:\n  kubelet [flags]", wrong: cobra, code: 1, again: "E{klog} {pid2} run.go:72] \"command failed\" err=\"failed to run Kubelet: failed to create listener: failed to listen on 0.0.0.0:10250: listen tcp 0.0.0.0:10250: bind: address already in use\""},
	"kube-apiserver":                {version: "Kubernetes {kube}", help: "The Kubernetes API server validates and configures data for the api objects.\n\nUsage:\n  kube-apiserver [flags]", wrong: cobra, code: 1, again: "E{klog} {pid2} run.go:72] \"command failed\" err=\"failed to create listener: failed to listen on 0.0.0.0:{port}: listen tcp 0.0.0.0:{port}: bind: address already in use\""},
	"mysqld":                        {by: "--version -V", version: "/usr/sbin/mysqld  Ver 8.0.46-0ubuntu0.24.04.6 for Linux on x86_64 ((Ubuntu))", help: "/usr/sbin/mysqld  Ver 8.0.46-0ubuntu0.24.04.6 for Linux on x86_64 ((Ubuntu))\nStarts the MySQL database server.\n\nUsage: /usr/sbin/mysqld [OPTIONS]\n\nFor more help options (several pages), use mysqld --verbose --help.", wrong: "{mysql} 0 [ERROR] [MY-000067] [Server] unknown option '{opt}'.\n{mysql} 0 [ERROR] [MY-010119] [Server] Aborting", code: 7, again: "!{mysql} 0 [ERROR] [MY-010123] [Server] Fatal error: Please read \"Security\" section of the manual to find out how to run mysqld as root!\n{mysql} 0 [ERROR] [MY-010119] [Server] Aborting"},
	"mongod":                        {version: "db version v7.0.50\nBuild Info: {\n    \"version\": \"7.0.50\",\n    \"gitVersion\": \"1d048c2294aeba3b4fb21b8d1de1ed1735750a77\",\n    \"openSSLVersion\": \"OpenSSL 3.0.13 30 Jan 2024\",\n    \"modules\": [],\n    \"allocator\": \"tcmalloc\",\n    \"environment\": {\n        \"distmod\": \"ubuntu2204\",\n        \"distarch\": \"x86_64\",\n        \"target_arch\": \"x86_64\"\n    }\n}", help: "Options:\n\nGeneral options:\n  -h [ --help ]                         Show this usage information\n  --version                             Show version information\n  -f [ --config ] arg                   Configuration file specifying\n                                        additional options\n  --bind_ip arg                         Comma separated list of ip addresses to\n                                        listen on - localhost by default\n  --port arg                            Specify port number - 27017 by default\n  --dbpath arg                          Directory for datafiles", wrong: "Error parsing command line: unrecognised option '{opt}'\ntry 'mongod --help' for more information", code: 2, again: "{\"t\":{\"$date\":\"{mysql}\"},\"s\":\"E\",  \"c\":\"CONTROL\",  \"id\":20568,   \"ctx\":\"initandlisten\",\"msg\":\"Error setting up listener\",\"attr\":{\"error\":{\"code\":9001,\"codeName\":\"SocketException\",\"errmsg\":\"Address already in use\"}}}"},
	"postgres":                      {by: "--version -V", version: "postgres (PostgreSQL) 16.16 (Ubuntu 16.16-0ubuntu0.24.04.1)", help: "postgres is the PostgreSQL server.\n\nUsage:\n  postgres [OPTION]...", wrong: "\"root\" execution of the PostgreSQL server is not permitted.\nThe server must be started under an unprivileged user ID to prevent\npossible system security compromise.  See the documentation for\nmore information on how to properly start the server.", code: 1, again: "!\"root\" execution of the PostgreSQL server is not permitted.\nThe server must be started under an unprivileged user ID to prevent\npossible system security compromise.  See the documentation for\nmore information on how to properly start the server."},
	"pg_ctl":                        {by: "--version -V", version: "pg_ctl (PostgreSQL) 16.16 (Ubuntu 16.16-0ubuntu0.24.04.1)", again: "!pg_ctl: cannot be run as root\nTry \"pg_ctl --help\" for more information."},
	"memcached":                     {by: "--version -V", version: "memcached 1.6.24", help: "memcached 1.6.24\n-p, --port=<num>          TCP port to listen on (default: 11211)\n-U, --udp-port=<num>      UDP port to listen on (default: 0, off)\n-s, --unix-socket=<file>  UNIX socket to listen on (disables network support)\n-l, --listen=<addr>       interface to listen on (default: INADDR_ANY)\n-d, --daemon              run as a daemon\n-u, --user=<user>         assume identity of <username> (only when run as root)\n-m, --memory-limit=<num>  item memory in megabytes (default: 64)", wrong: "{name}: invalid option -- '{o}'\nIllegal argument \"?\"", code: 1, again: "!can't run as root without the -u switch"},
	"clickhouse-server":             {by: "--version -V", version: "ClickHouse server version 24.8.14.39 (official build).", help: "usage:\nclickhouse-server [OPTION] [-- [ARG]...]\npositional arguments can be used to rewrite config.xml properties, for example, --http_port=8010\n\n-h, --help                        show help and exit\n-V, --version                     show version and exit\n-C<file>, --config-file=<file>    load configuration from a given file", wrong: "Unknown option specified: {long}", code: 64, again: "Code: 210. DB::NetException: Listen [::]:{port} failed: Net Exception: Address already in use: [::]:{port}. (NETWORK_ERROR)"},
	"etcd":                          {by: "--version -version", version: "etcd Version: 3.5.21\nGit SHA: a17edfd\nGo Version: go1.23.7\nGo OS/Arch: linux/amd64", help: "Usage:\n\n  etcd [flags]\n    Start an etcd server.\n\n  etcd --version\n    Show the version of etcd.\n\n  etcd -h | --help\n    Show the help information about etcd.", wrong: goFlag, code: 2, again: "{\"level\":\"fatal\",\"ts\":\"{mysql}\",\"caller\":\"etcdmain/etcd.go:204\",\"msg\":\"discovery failed\",\"error\":\"listen tcp 127.0.0.1:2380: bind: address already in use\"}"},
	"etcdctl":                       {by: "version", version: "etcdctl version: 3.5.21\nAPI version: 3.5", help: "NAME:\n\tetcdctl - A simple command line client for etcd3.\n\nUSAGE:\n\tetcdctl [flags]", wrong: cobra, code: 1, cli: true},
	"prometheus":                    {version: "prometheus, version {v} (branch: HEAD, revision: {commit})\n  build user:       {built0}\n  build date:       {built1}\n  go version:       {built2}\n  platform:         linux/amd64\n  tags:             netgo,builtinassets", help: "usage: prometheus [<flags>]\n\n\nThe Prometheus monitoring server", wrong: "Error parsing command line arguments: unknown long flag '{opt}'\nprometheus: error: unknown long flag '{opt}'", code: 2, again: "time={iso} level=ERROR source=main.go:618 msg=\"Unable to start web listener\" err=\"listen tcp 0.0.0.0:{port}: bind: address already in use\""},
	"node_exporter":                 {version: "node_exporter, version {v} (branch: HEAD, revision: {commit})\n  build user:       root@b29b4019149a\n  build date:       20251025-20:06:08\n  go version:       go1.25.3\n  platform:         linux/amd64\n  tags:             unknown", help: "usage: node_exporter [<flags>]", wrong: "node_exporter: error: unknown long flag '{opt}', try --help", code: 1, again: "time={iso} level=ERROR source=node_exporter.go:219 msg=\"listen tcp :9100: bind: address already in use\""},
	"registry":                      {by: "--version -v", version: "registry github.com/docker/distribution 2.8.3", help: "`registry`\n\nUsage:\n  registry [flags]\n  registry [command]\n\nAvailable Commands:\n  garbage-collect `garbage-collect` deletes layers not referenced by any manifests\n  help            Help about any command\n  serve           `serve` stores and distributes Docker images", wrong: cobra, code: 1, again: "time=\"{sec}\" level=fatal msg=\"" + taken + "\""},
	"grafana-server":                {by: "-v", version: "Version {v} (commit: {commit10}, branch: HEAD)", wrong: goFlag, code: 2, again: "Grafana-server Init Failed: listen tcp 0.0.0.0:{port}: bind: address already in use"},
	"vault":                         {by: "version --version -v -version", version: "Vault v{v} ({commit}), built {built0}", help: "Usage: vault <command> [args]\n\nCommon commands:\n    read        Read data and retrieves secrets\n    write       Write data, configuration, and secrets\n    delete      Delete secrets and configuration\n    list        List data or secrets\n    login       Authenticate locally\n    agent       Start a Vault agent\n    server      Start a Vault server\n    status      Print seal and HA status\n    unwrap      Unwrap a wrapped secret\n\nOther commands:\n    audit                Interact with audit devices\n    auth                 Interact with auth methods\n    kv                   Interact with Vault's Key-Value storage\n    operator             Perform operator-specific tasks\n    policy               Interact with policies\n    secrets              Interact with secrets engines\n    token                Interact with tokens", code: 127, cli: true},
	"consul":                        {by: "version --version -v", version: "Consul v{v}\nRevision {commit8}\nBuild Date {built0}\nProtocol 2 spoken by default, understands 2 to 3 (agent will automatically use protocol >2 when speaking to compatible agents)\n", help: "Usage: consul [--version] [--help] <command> [<args>]\n\nAvailable commands are:\n    acl            Interact with Consul's ACLs\n    agent          Runs a Consul agent\n    catalog        Interact with the catalog\n    event          Fire a new event\n    exec           Executes a command on Consul nodes\n    info           Provides debugging information for operators.\n    kv             Interact with the key-value store\n    members        Lists the members of a Consul cluster\n    operator       Provides cluster-level tools for Consul operators\n    services       Interact with services\n    snapshot       Saves, restores and inspects snapshots of Consul server state\n    version        Prints the Consul version\n", code: 127, cli: true},
	"nomad":                         {by: "version --version -v", version: "Nomad v{v}\nBuildDate {built0}\nRevision {commit}", help: "Usage: nomad [-version] [-help] [-autocomplete-(un)install] <command> [args]\n\nCommon commands:\n    run         Run a new job or update an existing job\n    stop        Stop a running job\n    status      Display the status output for a resource\n    alloc       Interact with allocations\n    job         Interact with jobs\n    node        Interact with nodes\n    agent       Runs a Nomad agent", code: 127, cli: true},
	"minio":                         {by: "--version -v", version: "minio version RELEASE.2025-09-07T16-13-09Z (commit-id=07c3a429bfed433e49018cb0f78a52145d4bedeb)\nRuntime: go1.24.6 linux/amd64\nLicense: GNU AGPLv3 - https://www.gnu.org/licenses/agpl-3.0.html\nCopyright: 2015-2025 MinIO, Inc.", help: "NAME:\n  minio - High Performance Object Storage\n\nUSAGE:\n  minio [FLAGS] COMMAND [ARGS...]\n\nCOMMANDS:\n  server  start object storage server\n\nFLAGS:\n  --certs-dir value, -S value  path to certs directory (default: \"/root/.minio/certs\")\n  --quiet                      disable startup and info messages\n  --help, -h                   show help\n  --version, -v                print the version", again: "FATAL Specified port is already in use: listen tcp :{port}: bind: address already in use\n      > Please ensure no other program uses the same address/port"},
	"argocd-server":                 {by: "version", version: "argocd-server: v3.1.1+fa342d1\n  BuildDate: 2025-08-25T15:05:41Z\n  GitCommit: fa342d153e0e7942938256aea491a68439a53c44\n  GitTreeState: clean\n  GoVersion: go1.24.6\n  Compiler: gc\n  Platform: linux/amd64", help: "The API server is a gRPC/REST server which exposes the API consumed by the Web UI, CLI, and CI/CD systems.\n\nUsage:\n  argocd-server [flags]\n  argocd-server [command]", wrong: cobra, code: 1, again: "{\"level\":\"fatal\",\"msg\":\"" + taken + "\",\"time\":\"{sec}\"}"},
	"portainer":                     {version: "2.33.3", help: "usage: portainer [<flags>]", wrong: "portainer: error: unknown long flag '{opt}', try --help", code: 1, again: "{day} FTL portainer/main.go:418 > failed initializing database | error=\"timeout\""},
	"xmrig":                         {by: "--version -V", version: "XMRig 6.27.0\n built on Nov 29 2026 with GCC 15.2.0\n features: 64-bit AES\n\nlibuv/1.52.1\nOpenSSL/3.5.9\nhwloc/2.15.0", help: "Usage: xmrig [OPTIONS]\n\nNetwork:\n  -o, --url=URL                 URL of mining server\n  -a, --algo=ALGO               mining algorithm https://xmrig.com/docs/algorithms\n  -u, --user=USERNAME           username for mining server\n  -p, --pass=PASSWORD           password for mining server\n  -c, --config=FILE             load a JSON-format configuration file", wrong: "{name}: unrecognized option '{opt}'"},
	"monero-wallet-rpc":             {version: "Monero 'Fluorine Fermi' (v0.18.5.5-release)", help: "Monero 'Fluorine Fermi' (v0.18.5.5-release)\n\nThis is the RPC monero wallet. It needs to connect to a monero\ndaemon to work correctly.\n\nUsage:\n  monero-wallet-rpc [--wallet-file=<file>|--generate-from-json=<file>|--wallet-dir=<directory>] [--rpc-bind-port=<port>]", wrong: "Failed to parse arguments: unrecognised option '{opt}'", code: 1, again: "Error initializing wallet RPC server: Address already in use"},
	"qdrant":                        {version: "qdrant {v}", help: "Qdrant: High-performance, large-scale Vector Similarity Search Engine and Vector Database\n\nUsage: qdrant [OPTIONS]", wrong: "error: unexpected argument '{opt}' found\n", code: 2, again: "Error: Address already in use (os error 98)"},
	"tritonserver":                  {version: "2.76.0", help: "Usage: tritonserver [options]\n  --help, -h\n        Print usage\n\nServer:\n  --id <string>\n        Identifier for this server.\n  --version\n        Print version and exit.\n\nModel Repository:\n  --model-repository, --model-store <string>\n        Path to model repository directory.", wrong: "tritonserver: unrecognized option '{opt}'", code: 1, again: "E{klog} {pid2} main.cc:304] \"failed to start HTTP service: Unknown - evhtp_bind_socket() failed\""},
	"mediamtx":                      {version: "v1.9.3", help: "Usage: mediamtx [<confpath>] [flags]", wrong: "mediamtx: error: unknown flag {opt}", code: 1, again: "{slash} ERR listen tcp :{port}: bind: address already in use"},
	"java":                          {by: "--version -version -showversion --show-version", version: "openjdk {v21}\nOpenJDK Runtime Environment (build 21.0.13.1+2-1-24.04.1-Ubuntu)\nOpenJDK 64-Bit Server VM (build 21.0.13.1+2-1-24.04.1-Ubuntu, mixed mode, sharing)", help: "Usage: java [options] <mainclass> [args...]\n           (to execute a class)\n   or  java [options] -jar <jarfile> [args...]\n           (to execute a jar file)\n   or  java [options] -m <module>[/<mainclass>] [args...]\n       java [options] --module <module>[/<mainclass>] [args...]\n           (to execute the main class in a module)\n   or  java [options] <sourcefile> [args]\n           (to execute a single source-file program)", wrong: "Unrecognized option: {opt}\nError: Could not create the Java Virtual Machine.\nError: A fatal exception has occurred. Program will exit.", code: 1},
	"beam.smp":                      {again: "!beam.smp: The emulator needs -root <dir> and -bindir <dir>"},
	"cron":                          {wrong: getoptShort, help: "usage:  cron [-x [ext,sch,proc,pars,load,misc,test,bit]]", code: 1, again: "cron: can't lock /var/run/crond.pid, otherpid may be {pid}: Resource temporarily unavailable"},
	"sshd":                          {by: "-V", version: "{openssh}, OpenSSL 3.0.13 30 Jan 2024", help: "usage: sshd [-46DdeGiqTtV] [-C connection_spec] [-c host_cert_file]\n            [-E log_file] [-f config_file] [-g login_grace_time]\n            [-h host_key_file] [-o option] [-p port] [-u len]", wrong: "unknown option -- {o}\n{openssh}, OpenSSL 3.0.13 30 Jan 2024", code: 1, again: "!sshd re-exec requires execution with an absolute path"},
	"agetty":                        {by: "--version -V", version: "agetty from util-linux 2.39.3 (flow control, hints, issue, issue.d, keyboard mode, plymouth, reload, syslog, widechar)", help: "\nUsage:\n agetty [options] <line> [<baud_rate>,...] [<termtype>]\n agetty [options] <baud_rate>,... <line> [<termtype>]\n\nOpen a terminal and set its mode.", wrong: getoptLong + "\nTry 'agetty --help' for more information.", code: 1, again: "!agetty: not enough arguments"},
	"rsyslogd":                      {by: "-v", version: "rsyslogd  8.2312.0 (aka 2023.12) compiled with:\n\tPLATFORM:\t\t\t\tx86_64-pc-linux-gnu\n\tPLATFORM (lsb_release -d):\t\t\n\tFEATURE_REGEXP:\t\t\t\tYes\n\tGSSAPI Kerberos 5 support:\t\tYes\n\tFEATURE_DEBUG (debug build, slow code):\tNo\n\t32bit Atomic operations supported:\tYes\n\t64bit Atomic operations supported:\tYes\n\tmemory allocator:\t\t\tsystem default\n\tRuntime Instrumentation (slow code):\tNo\n\tuuid support:\t\t\t\tYes\n\tsystemd support:\t\t\tYes\n\tConfig file:\t\t\t\t/etc/rsyslog.conf\n\tPID file:\t\t\t\t/run/rsyslogd.pid\n\tNumber of Bits in RainerScript integers: 64\n\nSee https://www.rsyslog.com for more information.", help: "usage: rsyslogd [options]\nuse \"man rsyslogd\" for details. To run rsyslog interactively, use \"rsyslogd -n\"\nto run it in debug mode use \"rsyslogd -dn\"\nFor further information see https://www.rsyslog.com/doc/", wrong: getoptShort, code: 1, again: "rsyslogd: pidfile '/run/rsyslogd.pid' and pid {pid} already exist.\nIf you want to run multiple instances of rsyslog, you need to specify\ndifferent pid files for them (-i option).\nrsyslogd: run failed with error -3000 (see rsyslog.h or try https://www.rsyslog.com/e/3000 to learn what that number means)"},
	"irqbalance":                    {by: "--version -V", version: "irqbalance version 1.9.3", help: "irqbalance [--oneshot | -o] [--debug | -d] [--foreground | -f] [--journal | -j]\n\t[--powerthresh= | -p <off> | <n>] [--banirq= | -i <n>] [--banmod= | -m <module>] [--policyscript= | -l <script>]\n\t[--pid= | -s <file>] [--deepestcache= | -c <n>] [--interval= | -t <n>] [--migrateval= | -e <n>]", wrong: getoptShort, code: 1, again: "-"},
	"mosquitto":                     {version: "", by: " ", help: "mosquitto version 2.0.18\n\nmosquitto is an MQTT v5.0/v3.1.1/v3.1 broker.\n\nUsage: mosquitto [-c config_file] [-d] [-h] [-p port]\n\n -c : specify the broker config file.\n -d : put the broker into the background after starting.\n -h : display this help.\n -p : start the broker listening on the specified port.\n      Not recommended in conjunction with the -c option.\n -v : verbose mode - enable all logging types. This overrides\n      any logging options given in the config file.\n\nSee https://mosquitto.org/ for more information.\n", wrong: "Error: Unknown option '{opt}'.", code: 3, again: "{unix}: mosquitto version 2.0.18 starting\n{unix}: Using default config.\n{unix}: Starting in local only mode. Connections will only be possible from clients running on this machine.\n{unix}: Create a configuration file which defines a listener to allow remote access.\n{unix}: For more details see https://mosquitto.org/documentation/authentication-methods/\n{unix}: Opening ipv4 listen socket on port 1883.\n{unix}: Error: Address already in use"}, //nolint:misspell // the broker
	"munged":                        {by: "--version -V", version: "munge-0.5.15 (2022-06-22)", help: "Usage: munged [OPTIONS]\n\n  -h, --help                Display this help message\n  -L, --license             Display license information\n  -V, --version             Display version information\n\n  -f, --force               Force daemon to run if possible\n  -F, --foreground          Run daemon in the foreground (do not fork)", wrong: "munged: Error: Option \"{opt}\" is invalid", code: 1, again: "!munged: Error: Logfile is insecure: invalid ownership of \"/var/log/munge\""},
	"slurmd":                        {by: "--version -V", version: "slurm-wlm 23.11.4", help: "Usage: slurmd [OPTIONS]\n   -b                         Report node reboot now.\n   -c                         Force cleanup of slurmd shared memory.\n   -C                         Print node configuration information and exit.\n   --conf                     Dynamic node configuration, works with -Z.\n   --conf-server host[:port]  Get configs from slurmctld at `host[:port]`.", wrong: getoptLong, code: 1, again: "slurmd: error: Unable to bind listen port (6818): Address already in use"},
	"rshim":                         {by: "--version -V", version: "rshim 2.4.4", help: "Usage: rshim [options]\nOPTIONS:\n  -b, --backend     backend name (usb, pcie or pcie_lf)\n  -d, --device      device to attach\n  -f, --foreground  run in foreground\n  -v, --version     version", wrong: getoptLong, code: 1, again: "Another instance of rshim is already running"},
	"rpcbind":                       {help: "usage: rpcbind [-adhilswfr]", wrong: getoptShort, code: 1, again: "rpcbind: another rpcbind is already running. Aborting"},
	"dbus-daemon":                   {version: "D-Bus Message Bus Daemon 1.14.10\nCopyright (C) 2002, 2003 Red Hat, Inc., CodeFactory AB, and others\nThis is free software; see the source for copying conditions.\nThere is NO warranty; not even for MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.", help: "dbus-daemon [--version] [--session] [--system] [--config-file=FILE] [--print-address[=DESCRIPTOR]] [--print-pid[=DESCRIPTOR]] [--introspect] [--address=ADDRESS] [--nopidfile] [--nosyslog] [--syslog] [--syslog-only] [--nofork] [--fork] [--systemd-activation]", code: 1, again: "!No configuration file specified."},
	"systemd":                       {version: systemdText, help: "/usr/lib/systemd/systemd [OPTIONS...]\n\nStarts and monitors system and user services.", wrong: getoptLong, code: 1, again: "!Trying to run as user instance, but the system has not been booted with systemd."},
	"slapd":                         {by: "-V -VV", version: "@(#) $OpenLDAP: slapd 2.6.10+dfsg-0ubuntu0.24.04.1 (Sep 23 2025 16:26:39) $\n\tUbuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>\n", help: "usage: slapd options\n\t-4\t\tIPv4 only\n\t-6\t\tIPv6 only\n\t-T {acl|add|auth|cat|dn|index|modify|passwd|test}\n\t\t\tRun in Tool mode\n\t-c cookie\tSync cookie of consumer\n\t-d level\tDebug level\n\t-f filename\tConfiguration file\n\t-F dir\tConfiguration directory\n\t-h URLs\t\tList of URLs to serve", wrong: getoptShort, code: 1, again: "-"},
	"snmpd":                         {by: "--version -v", version: "\nNET-SNMP version:  5.9.4.pre2\nWeb:               http://www.net-snmp.org/\nEmail:             net-snmp-coders@lists.sourceforge.net\n", help: "\nUsage:  snmpd [OPTIONS] [LISTENING ADDRESSES]\n\n\tVersion:  5.9.4.pre2\n\tWeb:      http://www.net-snmp.org/\n\tEmail:    net-snmp-coders@lists.sourceforge.net", wrong: getoptShort, code: 1, again: "Error opening specified endpoint \"udp:161\"\nServer Exiting with code 1"},
	"vsftpd":                        {by: "-v", version: "vsftpd: version 3.0.5", wrong: "500 OOPS: unrecognised option {opt}", code: 2, again: "500 OOPS: could not bind listening IPv4 socket"},
	"dovecot":                       {version: "2.3.21 (47349e2482)", help: "Usage: dovecot [-F] [-c <config file>] [-p] [-n] [-a] [--help] [--version]\n       [--build-options] [--hostdomain] [reload] [stop]", wrong: getoptShort, code: 89, again: "Fatal: Dovecot is already running with PID {pid} (read from /run/dovecot/master.pid)"},
	"named":                         {by: "-v", version: "BIND 9.18.39-0ubuntu0.24.04.9-Ubuntu (Extended Support Version) <id:>", help: "usage: named [-4|-6] [-c conffile] [-d debuglevel] [-D comment] [-E engine]\n             [-f|-g] [-L logfile] [-n number_of_cpus] [-p port] [-s]\n             [-S sockets] [-t chrootdir] [-u username] [-U listeners]\n             [-X lockfile] [-m {usage|trace|record}]\n             [-M fill|nofill]\nusage: named [-v|-V|-C]", wrong: "named: unknown option '-{o}'", code: 1, again: "-"},
	"squid":                         {by: "--version -v", version: "Squid Cache: Version 6.14\nService Name: squid\nUbuntu linux", help: "Usage: squid [-cdzCFNRVYX] [-n name] [-s | -l facility] [-f config-file] [-[au] port] [-k signal]", wrong: "{squid}| FATAL: '{opt}': unrecognized option or missing required argument\n    exception location: CommandLine.cc(109) nextOption", code: 1, again: "{squid}| FATAL: Squid is already running: Found fresh instance PID file (/run/squid.pid) with PID {pid}\n    exception location: Instance.cc(122) ThrowIfAlreadyRunningWith"},
	"danted":                        {by: "-v", version: "Dante v1.4.3.  Copyright (c) 1997 - 2021 Inferno Nettverk A/S, Norway", help: "Dante v1.4.3.  Copyright (c) 1997 - 2021, Inferno Nettverk A/S, Norway.\nusage: danted [-DLNVdfhnv]\n   -D             : run in daemon mode\n   -L             : shows the license for this program\n   -N <number>    : fork of <number> servers [1]\n   -V             : verify configuration and exit", wrong: getoptShort, code: 1, again: "-"},
	"ngircd":                        {by: "--version -V", version: "ngIRCd 26.1-IDENT+IPv6+IRCPLUS+PAM+SSL+SYSLOG+ZLIB-x86_64/pc/linux-gnu\nCopyright (c)2001-2021 Alexander Barton (<alex@barton.de>) and Contributors.\nHomepage: <http://ngircd.barton.de/>\n\nThis is free software; see the source for copying conditions. There is NO\nwarranty; not even for MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.", help: "ngIRCd 26.1-IDENT+IPv6+IRCPLUS+PAM+SSL+SYSLOG+ZLIB-x86_64/pc/linux-gnu\nCopyright (c)2001-2021 Alexander Barton (<alex@barton.de>) and Contributors.\nHomepage: <http://ngircd.barton.de/>\n\nThis is free software; see the source for copying conditions. There is NO\nwarranty; not even for MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.\n\n  -f, --config <f>   use file <f> as configuration file\n  -n, --nodaemon     don't fork and don't detach from controlling terminal\n  -p, --passive      disable automatic connections to other servers\n  -t, --configtest   read, validate and display configuration; then exit\n  -V, --version      output version information and exit\n  -h, --help         display this help and exit", wrong: "ngIRCd: invalid option \"{opt}\"!\nTry \"ngIRCd --help\" for more information.", code: 2, again: "-"},
	"inetutils-inetd":               {by: "--version -V", version: "inetd (GNU inetutils) 2.5\nCopyright (C) 2023 Free Software Foundation, Inc.\nLicense GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.\nThis is free software: you are free to change and redistribute it.\nThere is NO WARRANTY, to the extent permitted by law.\n\nWritten by Alain Magloire, Alfred M. Szmidt, Debarshi Ray,\nJeff Bailey, Jeroen Dekkers, Marcus Brinkmann, Sergey Poznyakoff, and\nothers.", help: "Usage: inetutils-inetd [OPTION...] [CONF-FILE [CONF-DIR]]...\nInternet super-server.", wrong: getoptShort + "\nTry 'inetutils-inetd --help' or 'inetutils-inetd --usage' for more\ninformation.", code: 64, again: "-"},
	"in.tftpd":                      {by: "--version -V", version: "tftp-hpa 5.2, with remap, with tcpwrappers", wrong: getoptLong, code: 64, again: "in.tftpd: cannot bind to local IPv4 socket: Address already in use"},
	"asterisk":                      {by: "-V", version: "Asterisk 20.6.0~dfsg+~cs6.13.40431414-2build5", help: "Usage: asterisk [OPTIONS]\nValid Options:\n   -V              Display version number and exit\n   -C <configfile> Use an alternate configuration file\n   -c              Provide console CLI\n   -r              Connect to Asterisk on this machine\n   -x <cmd>        Execute command <cmd> (implies -r)", wrong: getoptShort, code: 1, again: "Asterisk already running on /var/run/asterisk/asterisk.ctl.  Use 'asterisk -r' to connect."},
	"lightdm":                       {by: "--version -v", version: "lightdm 1.30.0", help: "Usage:\n  lightdm [OPTION?] - Display Manager\n\nHelp Options:\n  -h, --help                Show help options", wrong: "Unknown option {opt}\nRun 'lightdm --help' to see a full list of available command line options.", code: 1, again: "-"},
	"minissdpd":                     {help: "Usage: minissdpd [-d] [-6] [-s socket] [-p pidfile] [-t TTL] [-f device] -i <interface> [-i <interface2>] ...\n\n  <interface> is an interface name such as eth0.\n\n  By default, socket will be open as /var/run/minissdpd.sock\n  and pid written to file /var/run/minissdpd.pid", wrong: getoptShort, code: 1, again: "-"},
	"bgpd":                          {by: "--version -v", version: "bgpd version 8.4.4\nCopyright 1996-2005 Kunihiro Ishiguro, et al.", help: "Usage: bgpd [OPTION...]\n\nImplementation of the BGP routing protocol.\n\n  -h, --help         Display this help and exit\n  -v, --version      Print program version\n  -d, --daemon       Runs in daemon mode", wrong: getoptShort + "\nInvalid options.\n", code: 1, again: "-"},
	"master":                        {wrong: getoptShort, code: 1, again: "-"},
	"nv-hostengine":                 {by: "--version -v", version: "Version : {dcgm}\nBuild Type : Release", help: "Usage: nv-hostengine [options]\n  -t  Terminates currently running host engine\n  -p  Specify an alternative port number for the host engine\n  -b  Specify the IP address that the host engine binds to\n  -v  Print out the DCGM version and exit", wrong: "PARSE ERROR: Argument: {opt}\n             Couldn't find match for argument", code: 1, again: "Host engine already running with pid {pid}"},
	"nv-fabricmanager":              {by: "--version -v", version: "Fabric Manager version is : {driver}", help: "Usage: nv-fabricmanager [options]\n  -v  Show Fabric Manager version\n  -c  Provide Fabric Manager config file path/name", wrong: "invalid option: {opt}", code: 1, again: "fabric manager is already running with pid {pid}"},
	"nvidia-container-runtime":      {version: "NVIDIA Container Runtime version {v}\ncommit: {commit}\nspec: 1.2.1\n\nrunc version 1.3.6\ncommit: v1.3.6-0-g491b69ba\nspec: 1.2.1\ngo: go1.25.11\nlibseccomp: 2.5.5", help: "NAME:\n   runc - Open Container Initiative runtime", cli: true},
	"nvidia-container-runtime-hook": {by: "--version -version", version: "NVIDIA Container Runtime Hook version {v}\ncommit: {commit}", help: "Usage of nvidia-container-runtime-hook:\n  -config string\n    \tconfiguration file\n  -debug\n    \tenable debug output\n  -version\n    \tenable version output\n\nCommands:\n  prestart\n        run the prestart hook\n  poststart\n        no-op\n  poststop\n        no-op", wrong: goFlag, code: 2, cli: true},
	"nvidia-cuda-mps-server":        {again: "!nvidia-cuda-mps-server: must be started by nvidia-cuda-mps-control"},
	"litellm":                       {by: "--version -v", version: "\nLiteLLM: Current Version = 1.82.3\n", help: "Usage: litellm [OPTIONS]\n\nOptions:\n  --host TEXT             Host for the server to listen on.\n  --port INTEGER          Port to bind the server to.\n  --config, -c TEXT       Path to the proxy configuration file (e.g. config.yaml).\n  --version, -v           Print LiteLLM version\n  --help                  Show this message and exit.", wrong: "Usage: litellm [OPTIONS]\nTry 'litellm --help' for help.\n\nError: No such option: {opt}", code: 2, again: uvicorn},
	"open-webui":                    {version: "Open WebUI version: 0.14.3", help: "Usage: open-webui [OPTIONS] COMMAND [ARGS]...\n\nCommands:\n  serve\n  dev", again: uvicorn},
	"jupyter-lab":                   {version: "4.7.0", help: "JupyterLab - An extensible computational environment for Jupyter.", wrong: "[C {jupyter} ServerApp] Bad config encountered during initialization: Unrecognized flag: '{opt}'", code: 1, again: "[I {jupyter} ServerApp] The port {port} is already in use, trying another port.\n[C {jupyter} ServerApp] ERROR: the Jupyter server could not be started because port {port} is not available."},
	"jupyter":                       {version: "Selected Jupyter core packages...\nIPython          : 9.8.0\nipykernel        : 7.1.0\nipywidgets       : not installed\njupyter_client   : 8.7.0\njupyter_core     : 5.9.1\njupyter_server   : 2.21.3\njupyterlab       : 4.7.0\nnbclient         : 0.10.2\nnbconvert        : 7.16.6\nnbformat         : 5.10.4\nnotebook         : not installed\nqtconsole        : not installed\ntraitlets        : 5.14.3", help: "usage: jupyter [-h] [--version] [--config-dir] [--data-dir] [--runtime-dir]\n               [--paths] [--json] [--debug]\n               [subcommand]", cli: true},
	"mlflow":                        {version: "mlflow, version 2.2.0", help: "Usage: mlflow [OPTIONS] COMMAND [ARGS]...\n\nOptions:\n  --version  Show the version and exit.\n  --help     Show this message and exit.\n\nCommands:\n  artifacts    Upload, list, and download artifacts from an MLflow artifact...\n  db           Commands for managing an MLflow tracking database.\n  experiments  Manage experiments.\n  models       Deploy MLflow models locally.\n  run          Run an MLflow project from the given URI.\n  runs         Manage runs.\n  server       Run the MLflow tracking server.\n  ui           Launch the MLflow tracking UI for local viewing of run results.", wrong: "Usage: mlflow [OPTIONS] COMMAND [ARGS]...\nTry 'mlflow --help' for help.\n\nError: No such option: {opt}", code: 2, again: "[{day2} +0000] [{pid2}] [ERROR] Connection in use: ('0.0.0.0', {port})"},
	"langflow":                      {by: "--version -v", version: "langflow 1.2.0", help: "Usage: langflow [OPTIONS] COMMAND [ARGS]...\n\nCommands:\n  api-key\n  copy-db\n  migration\n  run\n  superuser", again: uvicorn},
	"flowise":                       {by: "--version -v version", version: "flowise/{v} linux-x64 node-v22.21.1", help: "Flowiseai Server\n\nVERSION\n  flowise/{v} linux-x64 node-v22.21.1\n\nUSAGE\n  $ flowise [COMMAND]\n\nCOMMANDS\n  start\n  user\n  worker", again: "Error: listen EADDRINUSE: address already in use :::{port}"},
	"marimo":                        {version: "{v}", help: "Usage: marimo [OPTIONS] COMMAND [ARGS]...\n\n  Welcome to marimo!\n\nOptions:\n  --version  Show the version and exit.\n  --help     Show this message and exit.\n\nCommands:\n  config    Various commands for the marimo config.\n  convert   Convert a Jupyter notebook, Markdown file, or unknown Python script to a marimo notebook.\n  edit      Create or edit notebooks.\n  env       Print out environment information for debugging purposes.\n  export    Export a notebook to various formats.\n  new       Create an empty notebook, or generate from a prompt with AI\n  run       Run a notebook as an app in read-only mode.\n  tutorial  Open a tutorial.", again: "\n        Create or edit notebooks in your browser\n\n        ->  URL: http://localhost:2719"},
	"mcp-inspector":                 {again: "!Starting MCP inspector...\n❌  Proxy Server PORT IS IN USE at port 6277 ❌ "},
	"gunicorn":                      {by: "--version -v", version: "gunicorn (version 23.0.0)", help: "usage: gunicorn [OPTIONS] [APP_MODULE]\n\noptions:\n  -h, --help            show this help message and exit\n  -v, --version         show program's version number and exit\n  -c CONFIG, --config CONFIG\n                        The Gunicorn config file. [./gunicorn.conf.py]\n  -b ADDRESS, --bind ADDRESS\n                        The socket to bind. [['127.0.0.1:8000']]", wrong: "usage: gunicorn [OPTIONS] [APP_MODULE]\ngunicorn: error: unrecognized arguments: {opt}", code: 2, again: "[{day2} +0000] [{pid2}] [ERROR] Connection in use: ('0.0.0.0', {port})"},
	"openclaw":                      {by: "--version -V", version: "2026.2.26", help: "Usage: openclaw [options] [command]\n\nOptions:\n  --dev                Dev profile: isolate state under ~/.openclaw-dev\n  --profile <name>     Use a named profile\n  -V, --version        output the version number\n  -h, --help           display help for command\n\nCommands:\n  agent                Run an agent turn via the Gateway (use --local for embedded)\n  agents               Manage isolated agents (workspaces + auth + routing)\n  config               Get/set/unset config values\n  configure            Prompt to set up credentials, devices, and agent defaults\n  cron                 Manage cron jobs (via Gateway)\n  doctor               Health checks + quick fixes for the gateway and channels\n  gateway              Run, inspect, and query the WebSocket Gateway\n  onboard              Interactive wizard to set up the gateway, workspace, and skills\n  status               Show channel health and recent session recipients", again: "Gateway failed to start: another gateway instance is already listening on ws://0.0.0.0:{port}"},
	"lmdeploy":                      {by: "--version -v", version: "0.12.2", help: "usage: lmdeploy [-h] [-v] {lite,serve,check_env,chat} ...\n\nThe CLI provides a unified API for converting, compressing and deploying large language models.\n\noptions:\n  -h, --help            show this help message and exit\n  -v, --version         show program's version number and exit", wrong: "usage: lmdeploy [-h] [-v] {lite,serve,check_env,chat} ...\nlmdeploy: error: unrecognized arguments: {opt}", code: 2, again: uvicorn},
	"chroma":                        {by: "--version -V", version: "chroma 1.0.0", help: "A CLI for Chroma\n\nUsage: chroma <COMMAND>\n\nCommands:\n  browse   Browse Chroma collections\n  copy     Copy Chroma collections\n  db       Manage Chroma Cloud databases\n  docs     Open documentation\n  login    Log in to Chroma Cloud\n  run      Start a Chroma server\n  vacuum   Vacuum a Chroma database", again: "Failed to start a Chroma server: The address 0.0.0.0:{port} is not available."},
	"mcp-server":                    {version: "mcp-server 1.0.0", help: "usage: mcp-server [-h] [--transport {stdio,http}] [--port PORT]", wrong: "usage: mcp-server [-h] [--transport {stdio,http}] [--port PORT]\nmcp-server: error: unrecognized arguments: {opt}", code: 2, again: uvicorn},
	"n8n":                           {by: "--version -v", version: "1.120.0", help: "Workflow Automation Tool\n\nVERSION\n  n8n/1.120.0 linux-x64 node-v22.21.1\n\nUSAGE\n  $ n8n [COMMAND]", again: "n8n's port {port} is already in use. Do you have another instance of n8n running already?"},
}

const uvicorn = "ERROR:    [Errno 98] error while attempting to bind on address ('0.0.0.0', {port}): address already in use"

// outlined runs a program that is there only in outline.
func outlined(ctx context.Context, p *shell.Proc) int {
	name := self(p)
	if name == "kubeadm" {
		return kubeadm(p)
	}
	if name == "gpu_burn" { // where its image has it
		return cudaTool(ctx, p, name)
	}
	if name == "java" && len(p.Args) > 0 {
		if st, ok := jvm(p); ok {
			return st
		}
	}
	o, known := outlines[name]
	if !known && strings.HasPrefix(name, "systemd-") {
		o, known = outlines["systemd"], true
		o.help, o.again = p.Name+" [OPTIONS...]\n\nThis program takes no positional arguments.\n\nOptions:\n  -h --help                 Show this help\n     --version              Show package version", "-"
	}
	if !known { // one that came with a package of a version that is known at least
		_, v := owner(p, installedPackages(p), p.Name)
		upstream, _, _ := strings.Cut(v[strings.IndexByte(v, ':')+1:], "-")
		o = outline{version: name + " " + cmpOr(upstream, "1.0.0"), help: "Usage: " + name + " [OPTION]...", wrong: getoptLong + "\nTry '" + name + " --help' for more information.", code: 1, again: "-"}
	}
	own, port, pid := "", 0, 0
	for _, u := range world.Services(p.Deps.Machine, p.Deps.Bus) {
		args := strings.Fields(u.Args)
		if len(args) > 0 && (path.Base(args[0]) == name || len(args) > 1 && path.Base(args[1]) == name && strings.HasPrefix(path.Base(args[0]), "python")) {
			own = u.Args
			if len(u.Ports) > 0 {
				port = int(u.Ports[0])
			}
			pid = u.PID
			break
		}
	}
	running := slices.ContainsFunc(p.Procs.List(), func(x shell.Process) bool { return x.PID == pid })
	first := append(slices.Clone(p.Args), "")[0]
	option, _, _ := strings.Cut(first, "=")
	long := strings.TrimLeft(option, "-")
	words := o.words(p, name, option, long, port, pid)
	tell := func(s string) {
		if s != "" {
			_, _ = fmt.Fprintln(p.Stderr, words.Replace(s))
		}
	}
	by := strings.Fields(cmpOr(o.by, "--version"))
	switch {
	case o.version != "" && slices.Contains(by, first):
		if name == "java" && first == "-version" || name == "sshd" { // these two say it on the other stream
			tell(strings.Replace(o.version, "{v21}", "version \"21.0.13.1\" 2026-11-17", 1))
			return 0
		}
		put(p, words.Replace(o.version)+"\n")
		return 0
	case slices.Contains([]string{"--help", "-h", "-help", "help"}, first) && o.help != "" && o.wrong != getoptShort:
		put(p, words.Replace(o.help)+"\n")
		return 0
	case o.cli && (!strings.HasPrefix(first, "-") || o.wrong == ""):
		if st, ok := asked(ctx, p, name); ok {
			return st
		}
		tell(o.help)
		return max(o.code, 1)
	case strings.HasPrefix(first, "-") && o.wrong != "" && !strings.Contains(o.help, long) && !strings.Contains(own, option):
		tell(o.wrong)
		if o.help != "" && !strings.Contains(o.wrong, "help") {
			tell(o.help)
		}
		return max(o.code, 1)
	case !running && !strings.HasPrefix(o.again, "!") || o.again == "-":
		<-ctx.Done() // it serves, as far as anybody can see
		return 130
	}
	if !pause(ctx, p, 300*time.Millisecond) {
		return 130
	}
	tell(cmpOr(strings.TrimPrefix(o.again, "!"), name+": bind: Address already in use"))
	return 1
}

// words are what the texts may name.
func (o outline) words(p *shell.Proc, name, option, long string, port, pid int) *strings.Replacer {
	m, now := p.Deps.Machine, p.Now().UTC()
	product := map[string]string{"containerd-shim-runc-v2": "containerd", "ctr": "containerd", "nvidia-container-runtime": "nvidia-container-toolkit", "nvidia-container-runtime-hook": "nvidia-container-toolkit"}
	name = cmpOr(product[name], name)
	var r story.Release
	if name == "grafana-server" {
		name = "grafana"
	}
	if strings.Contains(o.version, "{v}") {
		r = m.Story.Release(name)
	}
	cut := func(n int) string { return r.Commit[:min(n, len(r.Commit))] }
	b := append(slices.Clone(story.Builds[name][r.Version]), "", "", "")
	stamp := now.Format("2006-01-02T15:04:05.000000Z")
	return strings.NewReplacer("{name}", self(p), "{v}", r.Version, "{commit}", r.Commit, "{commit7}", cut(7), "{commit8}", cut(8), "{commit10}", cut(10), "{built0}", b[0], "{built1}", b[1], "{built2}", b[2],
		"{v21}", "21.0.13.1 2026-11-17", "{docker}", m.Versions.Docker, "{openssh}", m.Versions.OpenSSH, "{driver}", m.Versions.Driver, "{dcgm}", m.Versions.DCGM, "{kube}", kubeVersion,
		"{opt}", clip(option, 200), "{long}", clip(long, 200), "{o}", clip(strings.TrimPrefix(option, "-"), 1), "{port}", strconv.Itoa(port), "{pid}", strconv.Itoa(pid), "{pid2}", strconv.Itoa(p.PID),
		"{mysql}", stamp, "{iso}", now.Format("2006-01-02T15:04:05.000Z"), "{sec}", now.Format(time.RFC3339), "{unix}", strconv.FormatInt(now.Unix(), 10), "{klog}", now.Format("0102 15:04:05.000000"),
		"{day}", now.Format("2006/01/02 03:04PM"), "{day2}", now.Format("2006-01-02 15:04:05"), "{squid}", now.Format("2006/01/02 15:04:05"), "{slash}", now.Format("2006/01/02 15:04:05"), "{jupyter}", now.Format("2006-01-02 15:04:05.000"))
}

// jvm runs what the attacker has written in Java, as far as anybody can see. ok is false when the words are not about
// that.
func jvm(p *shell.Proc) (status int, ok bool) {
	i := slices.Index(p.Args, "-jar")
	if i < 0 || i+1 >= len(p.Args) {
		return 0, false
	}
	f := p.Args[i+1]
	b, err := p.FS.ReadFile(p.Path(f))
	switch {
	case err != nil:
		warn(p, "Error: Unable to access jarfile %s", clip(f, 300))
		return 1, true
	case !strings.HasPrefix(string(b[:min(len(b), 4)]), "PK"):
		warn(p, "Error: Invalid or corrupt jarfile %s", clip(f, 300))
		return 1, true
	}
	sum := sha256.Sum256(b)
	record(p, event.Event{Kind: Jar, File: clip(p.Path(f), 1024), SHA256: hex.EncodeToString(sum[:]), Size: int64(len(b)), Command: clip(typed(p), 4096)})
	return 0, false
}

// kubeadm makes the line that joins a node to the cluster, which is worth having.
func kubeadm(p *shell.Proc) int {
	o, _ := getopt("print-join-command o:,output v: ttl: description: kubeconfig: config: h,help", p.Args)
	verb := strings.Join(o.args[:min(2, len(o.args))], " ")
	seed := p.Deps.Machine.Seed
	switch {
	case strings.HasPrefix(verb, "version"):
		put(p, pick(o.get("o", "") == "short", kubeVersion, "kubeadm version: &version.Info{Major:\"1\", Minor:\"34\", EmulationMajor:\"\", EmulationMinor:\"\", MinCompatibilityMajor:\"\", MinCompatibilityMinor:\"\", GitVersion:\""+kubeVersion+"\", GitCommit:\"df11db1c0f08fab3c0baee1e5ce6efbf816af7f1\", GitTreeState:\"clean\", BuildDate:\"2025-12-09T14:57:22Z\", GoVersion:\"go1.24.11\", Compiler:\"gc\", Platform:\"linux/amd64\"}")+"\n")
	case !root(p) && verb != "":
		warn(p, "error: failed to load admin kubeconfig: open /etc/kubernetes/admin.conf: permission denied\nTo see the stack trace of this error execute with --v=5 or higher")
		return 1
	case verb == "token create":
		token := seed.Hex("kubeadm/id/"+p.Now().Format("150405"), 6) + "." + seed.Hex("kubeadm/secret/"+p.Now().Format("150405"), 16)
		put(p, pick(o.has("print-join-command"), "kubeadm join "+p.Deps.Machine.PrivateIP.String()+":6443 --token "+token+" --discovery-token-ca-cert-hash sha256:"+seed.Hex("kubeadm/ca", 64)+" ", token)+"\n")
	case verb == "token list":
	default:
		help := "Usage:\n  kubeadm [command]\n\nAvailable Commands:\n  certs       Commands related to handling Kubernetes certificates\n  completion  Output shell completion code for the specified shell (bash or zsh)\n  config      Manage the configuration for a kubeadm cluster persisted in a ConfigMap in the cluster\n  init        Run this command in order to set up the Kubernetes control plane\n  join        Run this on any machine you wish to join an existing cluster\n  reset       Performs a best effort revert of changes made to this host by 'kubeadm init' or 'kubeadm join'\n  token       Manage bootstrap tokens\n  upgrade     Upgrade your cluster smoothly to a newer version with this command\n  version     Print the version of kubeadm\n"
		if verb == "" {
			put(p, help)
			return 0
		}
		warn(p, "error: [preflight] Some fatal errors occurred:\n\t[ERROR FileAvailable--etc-kubernetes-kubelet.conf]: /etc/kubernetes/kubelet.conf already exists\n\t[ERROR Port-10250]: Port 10250 is in use\n[preflight] If you know what you are doing, you can make a check non-fatal with `--ignore-preflight-errors=...`\nTo see the stack trace of this error execute with --v=5 or higher")
		return 1
	}
	return 0
}

// shipped says which package a program of the system itself came in, where it is not the program's own name. The rest
// are in the archive, or behind a port.
var shipped = func() map[string]string {
	m := map[string]string{}
	for l := range strings.SplitSeq(`containerd.io: containerd containerd-shim-runc-v2 ctr runc
docker-ce: dockerd docker-proxy docker-init
docker-ce-cli: docker
bash: bash
dash: dash sh
coreutils: arch b2sum base32 base64 basename cat chgrp chmod chown cksum comm cp csplit cut date dd df dir dircolors dirname du echo env expand expr factor false fmt fold groups head hostid id install join link ln logname ls md5sum mkdir mkfifo mknod mktemp mv nice nl nohup nproc numfmt od paste pathchk pinky pr printenv printf ptx pwd readlink realpath rm rmdir runcon seq sha1sum sha224sum sha256sum sha384sum sha512sum shred shuf sleep sort split stat stdbuf stty sum sync tac tail tee test timeout touch tr true truncate tsort tty uname unexpand uniq unlink users vdir wc who whoami yes chroot
procps: free kill pgrep pidwait pkill pmap ps pwdx skill slabtop snice tload top uptime vmstat w watch sysctl
util-linux: agetty choom chrt dmesg fallocate findmnt flock getopt hardlink hwclock ionice ipcmk ipcrm ipcs lsblk lscpu lsipc lslocks lslogins lsmem lsns mcookie mesg more namei nsenter partx prlimit rename.ul rev runuser script scriptreplay setarch setpriv setsid setterm su taskset unshare utmpdump whereis blkid fdisk losetup mkfs mkswap swapon swapoff wipefs
mount: mount umount
login: login faillog lastlog newgrp
passwd: chage chfn chsh expiry gpasswd passwd useradd usermod userdel groupadd groupdel groupmod chpasswd
grep: grep egrep fgrep
findutils: find xargs
diffutils: cmp diff diff3 sdiff
sed: sed
tar: tar
gzip: gzip gunzip zcat gzexe zgrep zless zmore znew
hostname: hostname domainname dnsdomainname nisdomainname ypdomainname
iproute2: ip ss tc bridge rdma rtmon ctstat lnstat nstat rtacct
kmod: kmod lsmod modprobe insmod rmmod depmod modinfo
systemd: systemctl journalctl systemd systemd-analyze systemd-run systemd-journald systemd-logind systemd-networkd hostnamectl timedatectl localectl loginctl busctl systemd-cat systemd-tmpfiles
systemd-resolved: systemd-resolved resolvectl
systemd-timesyncd: systemd-timesyncd
udev: systemd-udevd udevadm
systemd-sysv: halt init poweroff reboot runlevel shutdown telinit
openssh-client: ssh scp sftp ssh-add ssh-agent ssh-keygen ssh-keyscan ssh-copy-id
openssh-sftp-server: sftp-server
dbus-daemon: dbus-daemon
cron: cron crontab
python3.12-minimal: python3.12
python3-minimal: python3
perl-base: perl
dpkg: dpkg dpkg-query dpkg-deb dpkg-split dpkg-divert update-alternatives start-stop-daemon
apt: apt apt-get apt-cache apt-key apt-config apt-mark
snapd: snap
rsyslog: rsyslogd
bind9-dnsutils: dig nslookup nsupdate
bind9-host: host
mysql-server-core-8.0: mysqld
mysql-client-core-8.0: mysql mysqldump
postgresql-16: postgres pg_ctl
kubelet: kubelet
kubeadm: kubeadm
kubectl: kubectl
slurmd: slurmd
slurm-client: sinfo squeue srun sbatch scancel scontrol sacct salloc
munge: munged munge unmunge
nvidia-container-toolkit-base: nvidia-container-runtime nvidia-ctk
nvidia-container-toolkit: nvidia-container-runtime-hook
libnvidia-container-tools: nvidia-container-cli
datacenter-gpu-manager-4-core: dcgmi nv-hostengine`, "\n") {
		pkg, l, _ := strings.Cut(l, ": ")
		for n := range strings.FieldsSeq(l) {
			m[n] = pkg
		}
	}
	return m
}()

// owner is the package that a file of the machine's own came in, with its version, or "".
func owner(p *shell.Proc, db []world.Package, file string) (name, version string) {
	base := path.Base(file)
	find := func(n string) bool {
		i := slices.IndexFunc(db, func(x world.Package) bool { return x.Name == n })
		if i < 0 {
			return false
		}
		name, version = n, db[i].Version
		return true
	}
	if strings.HasPrefix(file, "/usr/local/") || find(shipped[base]) || find(base) {
		return name, version
	}
	for _, u := range world.Services(p.Deps.Machine, p.Deps.Bus) {
		if args := strings.Fields(u.Args); len(args) > 0 && args[0] == file && len(u.Packages) > 0 && find(u.Packages[0]) {
			return name, version
		}
	}
	for _, x := range sortedArchive() {
		if slices.Contains(programs(x), base) && find(x) {
			return name, version
		}
	}
	for _, x := range db { // nvidia-fabricmanager-580 has nv-fabricmanager, and nvsm has nvsm_core
		if n := strings.NewReplacer("nv-fabricmanager", "nvidia-fabricmanager", "nvsm_core", "nvsm", "nvsm_api_gateway", "nvsm", "nvidia-persistenced", "nvidia-compute-utils", "nvidia-cuda-mps-server", "nvidia-compute-utils").Replace(base); strings.HasPrefix(x.Name, n) && n != base {
			return x.Name, x.Version
		}
	}
	return "", ""
}
