package world

// daemon is the program behind services that are not among the machine's own Units, with everything it left on the disk
// when it was installed. ps, ss, systemctl, dpkg, /etc/passwd and the file system all read this one table.
type daemon struct {
	services, user, args string // %d in args is the port, for a program that is started once for each
	unit, desc           string // of systemd. What has no package has its unit in /etc
	exec                 string // what the unit runs, if ps shows something else
	dir                  string // where it runs; empty for /
	pkgs                 []Package
	account              account // the one that its package makes
	files                string  // "-- path --" and the contents after it; a path that ends in / is a directory
	own                  bool    // the program is the machine's own, whatever package it runs on
}

type account struct {
	name       string
	uid        int // the group has the next number
	home, full string
}

const (
	nginx  = "nginx: master process /usr/sbin/nginx -g daemon on; master_process on;"
	caddy  = "/usr/bin/caddy run --environ --config /etc/caddy/Caddyfile"
	python = "/usr/bin/python3 /usr/local/bin/"
)

// caddyUnit is the unit that comes with Caddy's package.
const caddyUnit = `# caddy.service
#
# For using Caddy with a config file.
#
# Make sure the ExecStart and ExecReload commands are correct
# for your installation.
#
# See https://caddyserver.com/docs/install for instructions.
#
# WARNING: This service does not use the --resume flag, so if you
# use the API to make changes, they will be overwritten by the
# Caddyfile next time the service is restarted. If you intend to
# use Caddy's API to configure it, add the --resume flag to the
# ` + "`caddy run`" + ` command or use the caddy-api.service file instead.

[Unit]
Description=Caddy
Documentation=https://caddyserver.com/docs/
After=network.target network-online.target
Requires=network-online.target

[Service]
Type=notify
User=caddy
Group=caddy
ExecStart=/usr/bin/caddy run --environ --config /etc/caddy/Caddyfile
ExecReload=/usr/bin/caddy reload --config /etc/caddy/Caddyfile --force
TimeoutStopSec=5s
LimitNOFILE=1048576
PrivateTmp=true
ProtectSystem=full
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
`

// packaged reports whether the unit came with the program's own package. What was unpacked into /opt has its unit in /etc.
func (d daemon) packaged() bool { return d.pkgs != nil && d.pkgs[0] != java && !d.own }

// java is what the servers written in it run on.
var java = Package{"openjdk-21-jre-headless", Java.Package, "amd64", "OpenJDK Java runtime, using Hotspot JIT (headless)"}

// daemons are in the order of their PIDs. Files may use {host}, {fqdn}, {ip}, {domain}, {head}, {port} and {ports}; those
// in /var belong to the account, or else to the user.
var daemons = []daemon{
	{services: "telnet finger gopher whois", user: "root", args: "/usr/sbin/inetutils-inetd", unit: "inetutils-inetd", desc: "Internet superserver", // four small ones behind one listener
		pkgs:  []Package{{"inetutils-inetd", "2:2.5-3ubuntu4.2", "amd64", "internet super server"}, {"inetutils-telnetd", "2:2.5-3ubuntu4.2", "amd64", "telnet server"}, {"cfingerd", "1.4.3-5ubuntu1", "amd64", "configurable finger daemon"}, {"gophernicus", "3.1.1-3", "amd64", "Modern Gopher server"}},
		files: "-- /etc/inetd.conf --\n# /etc/inetd.conf:  see inetd(8) for further informations.\n#\n# <service_name> <sock_type> <proto> <flags> <user> <server_path> <args>\n#\n#:STANDARD: These are standard services.\n{inetd}"},
	{services: "http https", user: "root", args: nginx, unit: "nginx", desc: "A high performance web server and a reverse proxy server", exec: "/usr/sbin/nginx -g 'daemon on; master_process on;'",
		pkgs: []Package{{"nginx", "1.24.0-2ubuntu7.23", "amd64", "small, powerful, scalable web/proxy server"}, {"nginx-common", "1.24.0-2ubuntu7.23", "all", "small, powerful, scalable web/proxy server - common files"}},
		files: `-- /etc/nginx/nginx.conf --
user www-data;
worker_processes auto;
pid /run/nginx.pid;
error_log /var/log/nginx/error.log;
include /etc/nginx/modules-enabled/*.conf;

events {
	worker_connections 768;
	# multi_accept on;
}

http {
	sendfile on;
	tcp_nopush on;
	types_hash_max_size 2048;
	include /etc/nginx/mime.types;
	default_type application/octet-stream;
	ssl_protocols TLSv1 TLSv1.1 TLSv1.2 TLSv1.3; # Dropping SSLv3, ref: POODLE
	ssl_prefer_server_ciphers on;
	access_log /var/log/nginx/access.log;
	gzip on;
	include /etc/nginx/conf.d/*.conf;
	include /etc/nginx/sites-enabled/*;
}
-- /etc/nginx/sites-available/default --
server {
{listen}
	root /var/www/html;
	index index.php index.html index.htm;
	server_name {fqdn};

	location / {
		try_files $uri $uri/ =404;
	}
	location ~ \.php$ {
		include snippets/fastcgi-php.conf;
		fastcgi_pass unix:/run/php/php8.3-fpm.sock;
	}
}
-- /etc/nginx/conf.d/ --
-- /etc/nginx/modules-enabled/ --
-- /var/www/html/ --
-- /var/log/nginx/ --
`},
	// Where the site has HTTPS, this one is there in place of nginx: Secured says why.
	{services: "http https", user: "caddy", args: caddy, unit: "caddy", desc: "Caddy", account: account{"caddy", 983, "/var/lib/caddy", "Caddy web server"},
		pkgs: []Package{{"caddy", CaddyVersion, "amd64", "Caddy - Powerful, enterprise-ready, open source web server with automatic HTTPS written in Go"}},
		files: `-- /etc/caddy/Caddyfile --
{caddyfile}-- /var/lib/caddy/ --
-- /var/log/caddy/ --
-- /etc/apt/sources.list.d/caddy-stable.list --
# Source: Caddy
# Site: https://github.com/caddyserver/caddy
# Repository: Caddy / stable
# Description: Fast, multi-platform web server with automatic HTTPS


deb [signed-by=/usr/share/keyrings/caddy-stable-archive-keyring.gpg] https://dl.cloudsmith.io/public/caddy/stable/deb/debian any-version main

deb-src [signed-by=/usr/share/keyrings/caddy-stable-archive-keyring.gpg] https://dl.cloudsmith.io/public/caddy/stable/deb/debian any-version main
`},
	{services: "dns", user: "bind", args: "/usr/sbin/named -f -u bind", unit: "named", desc: "BIND Domain Name Server", account: account{"bind", 116, "/var/cache/bind", ""},
		pkgs: []Package{{"bind9", BIND.Package, "amd64", "Internet Domain Name Server"}},
		files: `-- /etc/bind/named.conf --
// This is the primary configuration file for the BIND DNS server named.
include "/etc/bind/named.conf.options";
include "/etc/bind/named.conf.local";
include "/etc/bind/named.conf.default-zones";
-- /etc/bind/named.conf.options --
options {
	directory "/var/cache/bind";
	recursion yes;
	allow-query { any; };
	dnssec-validation auto;
	listen-on { any; };
};
-- /etc/bind/named.conf.local --
zone "{domain}" {
	type secondary;
	primaries { {headip}; };
	file "/var/cache/bind/db.{domain}";
};
-- /etc/bind/named.conf.default-zones --
zone "." {
	type hint;
	file "/usr/share/dns/root.hints";
};
-- /var/cache/bind/ --
`},
	{services: "smtp", user: "root", args: "/usr/lib/postfix/sbin/master -w", unit: "postfix@-", desc: "Postfix Mail Transport Agent (instance -)", exec: "/usr/sbin/postfix start", account: account{"postfix", 117, "/var/spool/postfix", ""},
		pkgs: []Package{{"postfix", "3.8.6-1ubuntu0.1", "amd64", "High-performance mail transport agent"}},
		files: `-- /etc/postfix/main.cf --
smtpd_banner = $myhostname ESMTP $mail_name (Ubuntu)
biff = no
append_dot_mydomain = no
readme_directory = no
compatibility_level = 3.6
smtpd_tls_cert_file=/etc/ssl/certs/ssl-cert-snakeoil.pem
smtpd_tls_key_file=/etc/ssl/private/ssl-cert-snakeoil.key
smtpd_tls_security_level=may
smtp_tls_CApath=/etc/ssl/certs
smtp_tls_security_level=may
smtp_tls_session_cache_database = btree:${data_directory}/smtp_scache
smtpd_relay_restrictions = permit_mynetworks permit_sasl_authenticated defer_unauth_destination
myhostname = {fqdn}
alias_maps = hash:/etc/aliases
alias_database = hash:/etc/aliases
mydestination = $myhostname, {domain}, {host}, localhost
relayhost =
mynetworks = 127.0.0.0/8 [::ffff:127.0.0.0]/104 [::1]/128
mailbox_size_limit = 0
recipient_delimiter = +
inet_interfaces = all
inet_protocols = all
-- /etc/aliases --
# See man 5 aliases for format
postmaster:    root
-- /usr/lib/systemd/system/postfix.service --
[Unit]
Description=Postfix Mail Transport Agent
Documentation=man:postfix(1)
Conflicts=sendmail.service exim4.service
ConditionPathExists=/etc/postfix/main.cf

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/true
ExecReload=/bin/true

[Install]
WantedBy=multi-user.target
-- /var/spool/postfix/ --
-- /var/mail/ --
`},
	{services: "pop3 imap", user: "root", args: "/usr/sbin/dovecot -F", unit: "dovecot", desc: "Dovecot IMAP/POP3 email server", account: account{"dovecot", 118, "/usr/lib/dovecot", "Dovecot mail server,,,"},
		pkgs: []Package{{"dovecot-core", "1:2.3.21+dfsg1-2ubuntu6.5", "amd64", "secure POP3/IMAP server - core files"}, {"dovecot-imapd", "1:2.3.21+dfsg1-2ubuntu6.5", "amd64", "secure POP3/IMAP server - IMAP daemon"}, {"dovecot-pop3d", "1:2.3.21+dfsg1-2ubuntu6.5", "amd64", "secure POP3/IMAP server - POP3 daemon"}},
		files: `-- /etc/dovecot/dovecot.conf --
!include_try /usr/share/dovecot/protocols.d/*.protocol
dict {
}
!include conf.d/*.conf
!include_try local.conf
-- /etc/dovecot/conf.d/10-mail.conf --
mail_location = mbox:~/mail:INBOX=/var/mail/%u
mail_privileged_group = mail
-- /etc/dovecot/conf.d/10-auth.conf --
disable_plaintext_auth = no
auth_mechanisms = plain login
!include auth-system.conf.ext
-- /var/lib/dovecot/ --
-- /var/mail/ --
`},
	{services: "ftp", user: "root", args: "/usr/sbin/vsftpd /etc/vsftpd.conf", unit: "vsftpd", desc: "vsftpd FTP server", account: account{"ftp", 119, "/srv/ftp", "ftp daemon,,,"},
		pkgs: []Package{{"vsftpd", "3.0.5-0ubuntu3.1", "amd64", "lightweight, efficient FTP server written for security"}},
		files: `-- /etc/vsftpd.conf --
listen=NO
listen_ipv6=YES
anonymous_enable=YES
local_enable=YES
write_enable=YES
dirmessage_enable=YES
use_localtime=YES
xferlog_enable=YES
connect_from_port_20=YES
secure_chroot_dir=/var/run/vsftpd/empty
pam_service_name=vsftpd
rsa_cert_file=/etc/ssl/certs/ssl-cert-snakeoil.pem
rsa_private_key_file=/etc/ssl/private/ssl-cert-snakeoil.key
ssl_enable=NO
-- /srv/ftp/ --
`},
	{services: "tftp", user: "root", args: "/usr/sbin/in.tftpd --listen --user tftp --address :69 --secure /srv/tftp", unit: "tftpd-hpa", desc: "LSB: HPA's tftp server", account: account{"tftp", 120, "/srv/tftp", "tftp daemon,,,"},
		pkgs:  []Package{{"tftpd-hpa", "5.2+20150808-1.4build1", "amd64", "HPA's tftp server"}},
		files: "-- /etc/default/tftpd-hpa --\n# /etc/default/tftpd-hpa\n\nTFTP_USERNAME=\"tftp\"\nTFTP_DIRECTORY=\"/srv/tftp\"\nTFTP_ADDRESS=\":69\"\nTFTP_OPTIONS=\"--secure\"\n-- /srv/tftp/ --\n"},
	{services: "snmp", user: "Debian-snmp", args: "/usr/sbin/snmpd -LOw -u Debian-snmp -g Debian-snmp -I -smux mteTrigger mteTriggerConf -f", unit: "snmpd", desc: "Simple Network Management Protocol (SNMP) Daemon.", account: account{"Debian-snmp", 121, "/var/lib/snmp", ""},
		pkgs: []Package{{"snmpd", "5.9.4+dfsg-1.1ubuntu3.3", "amd64", "SNMP (Simple Network Management Protocol) agents"}},
		files: `-- /etc/snmp/snmpd.conf --
sysLocation    {hall}
sysContact     {contact}
sysServices    72
master  agentx
agentaddress udp:161
rocommunity  public default
rouser authPrivUser authpriv -V systemonly
includeDir /etc/snmp/snmpd.conf.d
-- /var/lib/snmp/ --
`},
	{services: "ldap", user: "openldap", args: "/usr/sbin/slapd -h ldap:/// ldapi:/// ldaps:/// -g openldap -u openldap -F /etc/ldap/slapd.d", unit: "slapd", desc: "LSB: OpenLDAP standalone server (Lightweight Directory Access Protocol)", account: account{"openldap", 122, "/var/lib/ldap", "OpenLDAP Server Account,,,"},
		pkgs: []Package{{"slapd", "2.6.10+dfsg-0ubuntu0.24.04.1", "amd64", "OpenLDAP server (slapd)"}},
		files: `-- /etc/default/slapd --
SLAPD_CONF=
SLAPD_USER="openldap"
SLAPD_GROUP="openldap"
SLAPD_PIDFILE=
SLAPD_SERVICES="ldap:/// ldapi:/// ldaps:///"
SLAPD_SENTINEL_FILE=/etc/ldap/noslapd
SLAPD_OPTIONS=""
-- /etc/ldap/slapd.d/cn=config/ --
-- /var/lib/ldap/ --
`},
	{services: "rsync", user: "root", args: "/usr/bin/rsync --daemon --no-detach", unit: "rsync", desc: "fast remote file copy program daemon",
		files: "-- /etc/rsyncd.conf --\nuid = nobody\ngid = nogroup\nuse chroot = yes\nmax connections = 16\nlog file = /var/log/rsyncd.log\n{shares}-- /etc/rsyncd.secrets --\nbackup:{secret}\n"},
	{services: "socks5", user: "nobody", args: "/usr/sbin/danted -D", unit: "danted", desc: "SOCKS (v4 and v5) proxy daemon (danted)",
		pkgs: []Package{{"dante-server", "1.4.3+dfsg-1", "amd64", "SOCKS (v4 and v5) proxy daemon (danted)"}},
		files: `-- /etc/danted.conf --
logoutput: syslog
user.privileged: root
user.unprivileged: nobody
internal: 0.0.0.0 port = {port}
external: {nic}
socksmethod: username
clientmethod: none
client pass {
	from: 0.0.0.0/0 to: 0.0.0.0/0
	log: error
}
socks pass {
	from: 0.0.0.0/0 to: 0.0.0.0/0
	log: connect error
}
`},
	{services: "http-proxy", user: "proxy", args: "/usr/sbin/squid --foreground -sYC", unit: "squid", desc: "Squid Web Proxy Server",
		pkgs: []Package{{"squid", Squid.Package, "amd64", "Full featured Web Proxy cache (HTTP proxy GnuTLS flavour)"}},
		files: `-- /etc/squid/squid.conf --
acl localnet src 10.0.0.0/8
acl SSL_ports port 443
acl CONNECT method CONNECT
http_access allow localhost manager
http_access deny manager
http_access allow all
http_port {port}
coredump_dir /var/spool/squid
-- /var/log/squid/ --
-- /var/spool/squid/ --
`},
	{services: "redis", user: "root", args: "/usr/bin/redis-server 0.0.0.0:%d", unit: "redis-server", desc: "Advanced key-value store", exec: "/usr/bin/redis-server /etc/redis/redis.conf --supervised systemd --daemonize no", account: account{"redis", 115, "/var/lib/redis", ""},
		pkgs: []Package{{"redis-server", Redis.Package, "amd64", "Persistent key-value database with network interface"}, {"redis-tools", Redis.Package, "amd64", "Persistent key-value database with network interface (client)"}},
		files: `-- /etc/redis/redis.conf --
bind 0.0.0.0
protected-mode no
enable-protected-configs yes
enable-module-command yes
port {port}
tcp-backlog 511
timeout 0
tcp-keepalive 300
daemonize yes
supervised no
pidfile /run/redis/redis-server.pid
loglevel notice
logfile /var/log/redis/redis-server.log
databases 16
always-show-logo no
set-proc-title yes
proc-title-template "{title} {listen-addr} {server-mode}"
stop-writes-on-bgsave-error yes
rdbcompression yes
rdbchecksum yes
dbfilename dump.rdb
dir /var/lib/redis
appendonly no
-- /var/lib/redis/ --
-- /var/log/redis/ --
`},
	{services: "memcached", user: "memcache", args: "/usr/bin/memcached -m 1024 -p %d -u memcache -l 0.0.0.0", unit: "memcached", desc: "memcached daemon", exec: "/usr/share/memcached/scripts/systemd-memcached-wrapper /etc/memcached.conf", account: account{"memcache", 123, "/nonexistent", "Memcached,,,"},
		pkgs:  []Package{{"memcached", "1.6.24-1ubuntu0.3", "amd64", "High-performance in-memory object caching system"}},
		files: "-- /etc/memcached.conf --\n-d\nlogfile /var/log/memcached.log\n-m 1024\n-p {port}\n-u memcache\n-l 0.0.0.0\n-P /var/run/memcached/memcached.pid\n"},
	{services: "mysql", user: "mysql", args: "/usr/sbin/mysqld", unit: "mysql", desc: "MySQL Community Server", account: account{"mysql", 114, "/nonexistent", "MySQL Server,,,"},
		pkgs: []Package{{"mysql-server", MySQL.Package, "all", "MySQL database server (metapackage depending on the latest version)"}, {"mysql-server-8.0", MySQL.Package, "amd64", "MySQL database server binaries and system database setup"}, {"mysql-client-8.0", MySQL.Package, "amd64", "MySQL database client binaries"}},
		files: `-- /etc/mysql/my.cnf --
!includedir /etc/mysql/conf.d/
!includedir /etc/mysql/mysql.conf.d/
-- /etc/mysql/conf.d/ --
-- /etc/mysql/debian.cnf --
# Automatically generated for Debian scripts. DO NOT TOUCH!
[client]
host     = localhost
user     = debian-sys-maint
password = {maint}
socket   = /var/run/mysqld/mysqld.sock
[mysql_upgrade]
host     = localhost
user     = debian-sys-maint
password = {maint}
socket   = /var/run/mysqld/mysqld.sock
-- /etc/mysql/mysql.conf.d/mysqld.cnf --
[mysqld]
user		= mysql
bind-address		= 0.0.0.0
mysqlx-bind-address	= 127.0.0.1
key_buffer_size		= 16M
myisam-recover-options  = BACKUP
log_error = /var/log/mysql/error.log
max_binlog_size   = 100M
-- /var/lib/mysql/auto.cnf --
[auto]
server-uuid={uuid}
-- /var/lib/mysql/mysql/ --
-- /var/lib/mysql/performance_schema/ --
-- /var/lib/mysql/sys/ --
-- /var/lib/mysql/{billing}/ --
-- /var/lib/mysql/{app}/ --
-- /var/lib/mysql/ibdata1 --
-- /var/lib/mysql/mysql.ibd --
-- /var/lib/mysql/undo_001 --
-- /var/lib/mysql/undo_002 --
-- /var/lib/mysql/ib_buffer_pool --
-- /var/lib/mysql-files/ --
-- /var/log/mysql/ --
-- /etc/systemd/system/mysql.service.d/restart.conf --
[Service]
Restart=always
`},
	{services: "postgres", user: "postgres", args: "/usr/lib/postgresql/16/bin/postgres -D /var/lib/postgresql/16/main -c config_file=/etc/postgresql/16/main/postgresql.conf", unit: "postgresql@16-main", desc: "PostgreSQL Cluster 16-main", exec: "/usr/bin/pg_ctlcluster --skip-systemctl-redirect 16-main start", account: account{"postgres", 113, "/var/lib/postgresql", "PostgreSQL administrator,,,"},
		pkgs: []Package{{"postgresql", "16+257build1.1", "all", "object-relational SQL database (supported version)"}, {"postgresql-16", "16.16-0ubuntu0.24.04.1", "amd64", "The World's Most Advanced Open Source Relational Database"}, {"postgresql-client-16", "16.16-0ubuntu0.24.04.1", "amd64", "front-end programs for PostgreSQL 16"}},
		files: `-- /etc/postgresql/16/main/postgresql.conf --
data_directory = '/var/lib/postgresql/16/main'
hba_file = '/etc/postgresql/16/main/pg_hba.conf'
ident_file = '/etc/postgresql/16/main/pg_ident.conf'
external_pid_file = '/var/run/postgresql/16-main.pid'
listen_addresses = '*'
port = {port}
max_connections = 100
unix_socket_directories = '/var/run/postgresql'
ssl = on
ssl_cert_file = '/etc/ssl/certs/ssl-cert-snakeoil.pem'
ssl_key_file = '/etc/ssl/private/ssl-cert-snakeoil.key'
shared_buffers = 128MB
dynamic_shared_memory_type = posix
max_wal_size = 1GB
min_wal_size = 80MB
log_line_prefix = '%m [%p] %q%u@%d '
log_timezone = 'Etc/UTC'
cluster_name = '16/main'
datestyle = 'iso, mdy'
timezone = 'Etc/UTC'
lc_messages = 'en_US.UTF-8'
default_text_search_config = 'pg_catalog.english'
include_dir = 'conf.d'
-- /etc/postgresql/16/main/pg_hba.conf --
# Database administrative login by Unix domain socket
local   all             postgres                                peer

# TYPE  DATABASE        USER            ADDRESS                 METHOD

# "local" is for Unix domain socket connections only
local   all             all                                     peer
# IPv4 local connections:
host    all             all             127.0.0.1/32            scram-sha-256
host    all             all             0.0.0.0/0               scram-sha-256
# IPv6 local connections:
host    all             all             ::1/128                 scram-sha-256
# Allow replication connections from localhost, by a user with the
# replication privilege.
local   replication     all                                     peer
host    replication     all             127.0.0.1/32            scram-sha-256
host    replication     all             ::1/128                 scram-sha-256
-- /etc/postgresql/16/main/pg_ident.conf --
# MAPNAME       SYSTEM-USERNAME         PG-USERNAME
-- /etc/postgresql/16/main/conf.d/ --
-- /var/lib/postgresql/16/main/PG_VERSION --
16
-- /var/lib/postgresql/16/main/base/1/ --
-- /var/lib/postgresql/16/main/base/5/ --
-- /var/lib/postgresql/16/main/base/16386/ --
-- /var/lib/postgresql/16/main/global/ --
-- /var/lib/postgresql/16/main/pg_wal/ --
-- /var/lib/postgresql/16/main/pg_xact/ --
-- /var/log/postgresql/ --
`},
	{services: "mongodb", user: "mongodb", args: "/usr/bin/mongod --config /etc/mongod.conf", unit: "mongod", desc: "MongoDB Database Server", account: account{"mongodb", 124, "/home/mongodb", ""},
		pkgs: []Package{{"mongodb-org-server", "{mongodb}", "amd64", "MongoDB database server"}, {"mongodb-org-mongos", "{mongodb}", "amd64", "MongoDB sharded cluster query router"}},
		files: `-- /etc/mongod.conf --
storage:
  dbPath: /var/lib/mongodb
systemLog:
  destination: file
  logAppend: true
  path: /var/log/mongodb/mongod.log
net:
  port: {port}
  bindIp: 0.0.0.0
processManagement:
  timeZoneInfo: /usr/share/zoneinfo
-- /var/lib/mongodb/WiredTiger --
WiredTiger
WiredTiger 11.2.0: (November 10, 2022)
-- /var/lib/mongodb/diagnostic.data/ --
-- /var/lib/mongodb/journal/ --
-- /var/log/mongodb/ --
`},
	{services: "clickhouse", user: "clickhouse", args: "/usr/bin/clickhouse-server --config=/etc/clickhouse-server/config.xml --pid-file=/run/clickhouse-server/clickhouse-server.pid", unit: "clickhouse-server", desc: "ClickHouse Server (analytic DBMS for big data)", account: account{"clickhouse", 125, "/nonexistent", ""},
		pkgs: []Package{{"clickhouse-common-static", "24.8.14.39", "amd64", "Common files for ClickHouse"}, {"clickhouse-server", "24.8.14.39", "amd64", "Server binary for ClickHouse"}, {"clickhouse-client", "24.8.14.39", "amd64", "Client binary for ClickHouse"}},
		files: `-- /etc/clickhouse-server/config.xml --
<clickhouse>
    <logger>
        <level>information</level>
        <log>/var/log/clickhouse-server/clickhouse-server.log</log>
        <errorlog>/var/log/clickhouse-server/clickhouse-server.err.log</errorlog>
    </logger>
    <http_port>{port}</http_port>
    <listen_host>0.0.0.0</listen_host>
    <path>/var/lib/clickhouse/</path>
    <tmp_path>/var/lib/clickhouse/tmp/</tmp_path>
    <user_files_path>/var/lib/clickhouse/user_files/</user_files_path>
    <default_profile>default</default_profile>
    <default_database>default</default_database>
</clickhouse>
-- /var/lib/clickhouse/data/ --
-- /var/lib/clickhouse/metadata/ --
-- /var/lib/clickhouse/store/ --
-- /var/lib/clickhouse/user_files/ --
-- /var/log/clickhouse-server/ --
`},
	{services: "couchdb", user: "couchdb", args: "/opt/couchdb/erts-14.2.5.12/bin/beam.smp -K true -A 16 -Bd -- -root /opt/couchdb -progname couchdb", unit: "couchdb", desc: "Apache CouchDB", exec: "/opt/couchdb/bin/couchdb", account: account{"couchdb", 126, "/opt/couchdb", "CouchDB Administrator,,,"},
		pkgs:  []Package{{"couchdb", CouchDB.Package, "amd64", "RESTful document oriented database"}},
		files: "-- /opt/couchdb/etc/local.ini --\n[couchdb]\nuuid = {couch}\n\n[chttpd]\nport = {port}\nbind_address = 0.0.0.0\n-- /var/lib/couchdb/shards/ --\n-- /var/log/couchdb/ --\n"},
	{services: "zookeeper", user: "zookeeper", args: "/usr/lib/jvm/java-21-openjdk-amd64/bin/java -Dzookeeper.log.dir=/opt/zookeeper/bin/../logs -Dzookeeper.log.file=zookeeper-zookeeper-server-{host}.log -XX:+HeapDumpOnOutOfMemoryError -XX:OnOutOfMemoryError=kill -9 %p -cp /opt/zookeeper/bin/../lib/*:/opt/zookeeper/bin/../conf: -Xmx1000m org.apache.zookeeper.server.quorum.QuorumPeerMain /opt/zookeeper/bin/../conf/zoo.cfg", unit: "zookeeper", desc: "Apache ZooKeeper", exec: "/opt/zookeeper/bin/zkServer.sh start-foreground", account: account{"zookeeper", 127, "/opt/zookeeper", ""},
		pkgs:  []Package{java},
		files: "-- /opt/zookeeper/conf/zoo.cfg --\ntickTime=2000\ninitLimit=10\nsyncLimit=5\ndataDir=/var/lib/zookeeper\nclientPort={port}\n4lw.commands.whitelist=*\n-- /opt/zookeeper/lib/zookeeper-" + ZooKeeper.Version + ".jar 1308720 --\n-- /var/lib/zookeeper/version-2/ --\n-- /opt/zookeeper/logs/ --\n"},
	{services: "elasticsearch", user: "elasticsearch", args: "/usr/share/elasticsearch/jdk/bin/java -Xms31g -Xmx31g org.elasticsearch.server", unit: "elasticsearch", desc: "Elasticsearch", exec: "/usr/share/elasticsearch/bin/systemd-entrypoint -p ${PID_DIR}/elasticsearch.pid --quiet", account: account{"elasticsearch", 128, "/nonexistent", ""},
		pkgs:  []Package{{"elasticsearch", "8.19.4", "amd64", "Distributed RESTful search engine built for the cloud"}},
		files: "-- /etc/elasticsearch/elasticsearch.yml --\nnode.name: {host}\npath.data: /var/lib/elasticsearch\npath.logs: /var/log/elasticsearch\nnetwork.host: 0.0.0.0\nhttp.port: {port}\ndiscovery.type: single-node\nxpack.security.enabled: false\n-- /var/lib/elasticsearch/indices/ --\n-- /var/lib/elasticsearch/node.lock --\n-- /var/log/elasticsearch/ --\n"},
	{services: "kibana", user: "kibana", args: "/usr/share/kibana/bin/../node/bin/node /usr/share/kibana/bin/../src/cli/dist", unit: "kibana", desc: "Kibana", exec: "/usr/share/kibana/bin/kibana", account: account{"kibana", 129, "/usr/share/kibana", ""},
		pkgs:  []Package{{"kibana", "8.19.4", "amd64", "Explore and visualize your Elasticsearch data"}},
		files: "-- /etc/kibana/kibana.yml --\nserver.port: {port}\nserver.host: \"0.0.0.0\"\nserver.name: \"{host}\"\nelasticsearch.hosts: [\"http://localhost:9200\"]\npid.file: /run/kibana/kibana.pid\n-- /var/lib/kibana/ --\n-- /var/log/kibana/ --\n"},
	{services: "prometheus", user: "prometheus", args: "/usr/local/bin/prometheus --config.file=/etc/prometheus/prometheus.yml --storage.tsdb.path=/var/lib/prometheus", unit: "prometheus", desc: "Prometheus", account: account{"prometheus", 130, "/var/lib/prometheus", ""},
		files: "-- /etc/prometheus/prometheus.yml --\n{prometheus}-- /etc/prometheus/rules/ --\n-- /var/lib/prometheus/wal/ --\n-- /var/lib/prometheus/chunks_head/ --\n-- /var/lib/prometheus/lock --\n"},
	{services: "grafana", user: "grafana", args: "/usr/sbin/grafana-server --config=/etc/grafana/grafana.ini --pidfile=/run/grafana/grafana-server.pid --packaging=deb cfg:default.paths.logs=/var/log/grafana cfg:default.paths.data=/var/lib/grafana cfg:default.paths.plugins=/var/lib/grafana/plugins cfg:default.paths.provisioning=/etc/grafana/provisioning", unit: "grafana-server", desc: "Grafana instance", exec: "/usr/sbin/grafana-server --config=${CONF_FILE} --pidfile=${PID_FILE_DIR}/grafana-server.pid --packaging=deb cfg:default.paths.logs=${LOG_DIR} cfg:default.paths.data=${DATA_DIR} cfg:default.paths.plugins=${PLUGINS_DIR} cfg:default.paths.provisioning=${PROVISIONING_CFG_DIR}", account: account{"grafana", 131, "/usr/share/grafana", ""},
		pkgs:  []Package{{"grafana", "{grafana}", "amd64", "Grafana"}},
		files: "-- /etc/grafana/grafana.ini --\n[paths]\ndata = /var/lib/grafana\nlogs = /var/log/grafana\n\n[server]\nhttp_port = {port}\ndomain = {fqdn}\ncdn_url = {cdn}\n\n[security]\nadmin_user = admin\nadmin_password = {ipmi}\nsecret_key = {grafanakey}\n-- /etc/grafana/provisioning/datasources/datasources.yaml --\napiVersion: 1\ndatasources:\n- name: Prometheus\n  type: prometheus\n  url: http://localhost:9090\n  isDefault: true\n- name: MLflow\n  type: postgres\n  url: {head}:5432\n  user: mlflow\n  database: mlflow\n  secureJsonData:\n    password: {db}\n-- /var/lib/grafana/plugins/ --\n-- /var/lib/grafana/grafana.db --\n-- /var/log/grafana/ --\n"},
	{services: "etcd", user: "root", args: "/usr/local/bin/etcd --data-dir=/var/lib/etcd --listen-client-urls=http://0.0.0.0:%d", unit: "etcd", desc: "etcd key-value store", files: "-- /var/lib/etcd/member/snap/db --\n-- /var/lib/etcd/member/wal/ --\n"},
	{services: "kube-apiserver", user: "root", args: "/usr/local/bin/kube-apiserver --etcd-servers=http://127.0.0.1:2379 --secure-port=%d", unit: "kube-apiserver", desc: "Kubernetes API Server", files: "-- /etc/kubernetes/pki/ --\n"},
	{services: "registry", user: "root", args: "/usr/local/bin/registry serve /etc/docker/registry/config.yml", unit: "docker-registry", desc: "Docker Registry", files: "-- /etc/docker/registry/config.yml --\nversion: 0.1\nstorage:\n  filesystem:\n    rootdirectory: /var/lib/registry\nhttp:\n  addr: :{port}\n-- /var/lib/registry/docker/registry/v2/repositories/ --\n-- /var/lib/registry/docker/registry/v2/blobs/sha256/ --\n"},
	{services: "consul", user: "consul", args: "/usr/bin/consul agent -config-dir=/etc/consul.d/", unit: "consul", desc: "\"HashiCorp Consul - A service mesh solution\"", account: account{"consul", 132, "/etc/consul.d", ""},
		pkgs:  []Package{{"consul", "{consul}-1", "amd64", "Consul is a tool for service discovery and configuration."}},
		files: "-- /etc/consul.d/consul.hcl --\ndata_dir = \"/opt/consul\"\nclient_addr = \"0.0.0.0\"\nenable_script_checks = true\n-- /opt/consul/ --\n"},
	{services: "nomad", user: "root", args: "/usr/bin/nomad agent -config=/etc/nomad.d", unit: "nomad", desc: "Nomad", pkgs: []Package{{"nomad", "{nomad}-1", "amd64", "Nomad is an easy-to-use, flexible, and performant workload orchestrator."}},
		files: "-- /etc/nomad.d/nomad.hcl --\ndata_dir  = \"/opt/nomad/data\"\nbind_addr = \"0.0.0.0\"\n\nserver {\n  enabled          = true\n  bootstrap_expect = 1\n}\n\nclient {\n  enabled = true\n}\n\nui {\n  enabled = false\n}\n-- /opt/nomad/data/ --\n"},
	{services: "vault", user: "vault", args: "/usr/bin/vault server -config=/etc/vault.d/vault.hcl", unit: "vault", desc: "\"HashiCorp Vault - A tool for managing secrets\"", account: account{"vault", 133, "/etc/vault.d", ""},
		pkgs:  []Package{{"vault", "{vault}-1", "amd64", "Vault is a tool for secrets management, encryption as a service, and privileged access management"}},
		files: "-- /etc/vault.d/vault.hcl --\nstorage \"file\" {\n  path = \"/opt/vault/data\"\n}\n\nlistener \"tcp\" {\n  address     = \"0.0.0.0:{port}\"\n  tls_disable = 1\n}\n-- /opt/vault/data/ --\n"},
	{services: "minio", user: "minio", args: "/usr/local/bin/minio server /raid/minio{console}", unit: "minio", desc: "MinIO", account: account{"minio", 134, "/raid/minio", ""},
		files: "-- /etc/default/minio --\nMINIO_VOLUMES=\"/raid/minio\"\n{browser}\n-- /raid/minio/.minio.sys/config/ --\n-- /raid/minio/backups/ --\n"},
	{services: "portainer", user: "root", args: "/opt/portainer/portainer --bind=:%d --data=/opt/portainer/data", unit: "portainer", desc: "Portainer", files: "-- /opt/portainer/data/portainer.db --\n-- /opt/portainer/data/compose/ --\n"},
	{services: "jenkins", user: "jenkins", args: "/usr/bin/java -Djava.awt.headless=true -jar /usr/share/java/jenkins.war --webroot=/var/cache/jenkins/war --httpPort=%d", unit: "jenkins", dir: "/var/lib/jenkins", desc: "Jenkins Continuous Integration Server", exec: "/usr/bin/jenkins", account: account{"jenkins", 135, "/var/lib/jenkins", "Jenkins"},
		pkgs:  []Package{{"jenkins", "{jenkins}", "all", "Jenkins is the leading open source automation server supported by a large and growing community of developers, testers, designers and other people interested in continuous integration, continuous delivery and modern software delivery practices."}},
		files: "-- /var/lib/jenkins/jobs/ --\n-- /var/lib/jenkins/users/ --\n-- /var/lib/jenkins/plugins/ --\n-- /var/lib/jenkins/secrets/master.key --\n{long}\n-- /var/lib/jenkins/config.xml --\n<?xml version='1.1' encoding='UTF-8'?>\n<hudson>\n  <version>{jenkins}</version>\n  <numExecutors>2</numExecutors>\n  <mode>NORMAL</mode>\n  <useSecurity>true</useSecurity>\n</hudson>\n-- /var/cache/jenkins/war/ --\n"},
	{services: "argocd", user: "root", args: "/usr/local/bin/argocd-server --insecure --port %d", unit: "argocd-server", desc: "Argo CD API server"},
	{services: "ollama", user: "ollama", args: "/usr/local/bin/ollama serve", unit: "ollama", desc: "Ollama Service", account: account{"ollama", 984, "/usr/share/ollama", ""},
		files: "-- /usr/share/ollama/.ollama/models/blobs/ --\n-- /usr/share/ollama/.ollama/models/manifests/registry.ollama.ai/library/ --\n"},
	{services: "triton", user: "root", args: "/opt/tritonserver/bin/tritonserver --model-repository=/raid/triton --http-port=%d", unit: "triton", desc: "Triton Inference Server", files: "-- /raid/triton/ --\n"},
	{services: "sglang", user: "root", args: "/usr/bin/python3 -m sglang.launch_server --model-path {side} --host 0.0.0.0 --port %d --enable-metrics", unit: "sglang", desc: "SGLang", files: "-- /root/.cache/huggingface/hub/{sidedir}/refs/ --\n"},
	{services: "lmdeploy", user: "root", args: python + "lmdeploy serve api_server {vision} --server-port %d", unit: "lmdeploy", desc: "LMDeploy", files: "-- /root/.cache/huggingface/hub/{visiondir}/refs/ --\n"},
	{services: "chroma", user: "root", args: python + "chroma run --path /opt/chroma/data --host 0.0.0.0 --port %d", unit: "chroma", desc: "Chroma", files: "-- /opt/chroma/data/chroma.sqlite3 --\n"},
	{services: "mcp", user: "root", args: python + "mcp-server --transport http --port %d", unit: "mcp-server", desc: "MCP server"},
	{services: "litellm", user: "root", args: python + "litellm --config /opt/litellm/config.yaml --port %d", unit: "litellm", desc: "LiteLLM Proxy", files: "-- /opt/litellm/config.yaml --\n{models}general_settings:\n  master_key: os.environ/LITELLM_MASTER_KEY\n  database_url: os.environ/DATABASE_URL\n-- /opt/litellm/.env --\n{proxyenv}"},
	{services: "openwebui", user: "root", args: python + "open-webui serve --port %d", unit: "open-webui", desc: "Open WebUI", files: "-- /opt/open-webui/.env --\nDATA_DIR=/opt/open-webui/data\nWEBUI_SECRET_KEY={webuikey}\n-- /opt/open-webui/data/cache/ --\n-- /opt/open-webui/data/webui.db --\n-- /opt/open-webui/data/uploads/ --\n-- /opt/open-webui/data/vector_db/ --\n"},
	{services: "jupyter", user: "root", args: python + "jupyter-lab --ip=0.0.0.0 --port=%d --allow-root --no-browser", unit: "jupyter", desc: "JupyterLab", files: "-- /root/.jupyter/jupyter_server_config.py --\nc = get_config()  #noqa\nc.ServerApp.ip = \"0.0.0.0\"\nc.ServerApp.port = {port}\nc.ServerApp.allow_root = True\nc.ServerApp.root_dir = \"/root\"\nc.ServerApp.disable_check_xsrf = True\nc.IdentityProvider.token = \"\"\n"},
	{services: "ray", user: "root", args: "/usr/bin/python3 /usr/local/lib/python3.12/dist-packages/ray/dashboard/dashboard.py --host=0.0.0.0 --port=%d", unit: "ray", desc: "Ray head node", exec: "/usr/local/bin/ray start --head --block --dashboard-host=0.0.0.0", files: "-- /tmp/ray/session_latest/logs/ --\n"},
	{services: "comfyui", user: "root", args: "/usr/bin/python3 /opt/ComfyUI/main.py --listen 0.0.0.0 --port %d", unit: "comfyui", dir: "/opt/ComfyUI", desc: "ComfyUI", files: "-- /opt/ComfyUI/custom_nodes/ --\n-- /opt/ComfyUI/models/checkpoints/ --\n-- /opt/ComfyUI/output/ --\n-- /opt/ComfyUI/input/ --\n"},
	{services: "langflow", user: "root", args: python + "langflow run --host 0.0.0.0 --port %d", unit: "langflow", desc: "Langflow", files: "-- /root/.cache/langflow/ --\n"},
	{services: "flowise", user: "root", args: "/usr/bin/node /usr/local/bin/flowise start --PORT=%d", unit: "flowise", desc: "Flowise", pkgs: []Package{sourceNode}, own: true, files: "-- /root/.flowise/encryption.key --\n{b64}\n-- /root/.flowise/database.sqlite --\n-- /root/.flowise/storage/ --\n-- /root/.flowise/logs/ --\n"},
	{services: "marimo", user: "root", args: python + "marimo edit --headless --host 0.0.0.0 --port %d", unit: "marimo", desc: "marimo notebooks", files: "-- /root/.config/marimo/marimo.toml --\n[runtime]\nauto_instantiate = false\n\n[save]\nautosave = \"after_delay\"\n"},
	{services: "mcp-inspector mcp-inspector-ui", user: "root", args: "/usr/bin/node /usr/local/bin/mcp-inspector --config /opt/mcp-inspector/mcp.json --server {inspected}", unit: "mcp-inspector", desc: "MCP Inspector", pkgs: []Package{sourceNode}, own: true, files: "-- /opt/mcp-inspector/mcp.json --\n{mcpjson}"},
	{services: "anythingllm", user: "root", args: "/usr/bin/node {anything}/server/index.js", unit: "anythingllm", desc: "AnythingLLM server", pkgs: []Package{sourceNode}, own: true, files: "-- {anything}/server/.env --\nSERVER_PORT={port}\nNODE_ENV=production\nSTORAGE_DIR=\"{anything}/server/storage\"\nJWT_SECRET=\"{jwt}\" # Please generate random string at least 12 chars long.\nLLM_PROVIDER='generic-openai'\nGENERIC_OPEN_AI_BASE_PATH='http://{ip}:8000/v1'\nGENERIC_OPEN_AI_MODEL_PREF='{model}'\nGENERIC_OPEN_AI_MODEL_TOKEN_LIMIT=32768\nGENERIC_OPEN_AI_API_KEY='{gateway}'\nEMBEDDING_ENGINE='native'\nVECTOR_DB='qdrant'\nQDRANT_ENDPOINT='{qdrant}'\nQDRANT_API_KEY='{qdrantkey}'\n-- {anything}/server/storage/anythingllm.db --\n-- {anything}/server/storage/documents/custom-documents/ --\n-- {anything}/server/storage/plugins/anythingllm_mcp_servers.json --\n{\n  \"mcpServers\": {}\n}\n-- {anything}/collector/hotdir/ --\n"},
	{services: "openclaw", user: "root", args: "/usr/bin/node /usr/local/bin/openclaw gateway --port %d", unit: "openclaw-gateway", desc: "OpenClaw Gateway", pkgs: []Package{sourceNode}, own: true, files: "-- /root/.openclaw/openclaw.json --\n{claw}-- /root/.openclaw/agents/main/agent/auth-profiles.json --\n{clawkeys}-- /root/.openclaw/workspace/IDENTITY.md --\n{clawname}-- /root/.openclaw/workspace/USER.md --\n{clawuser}-- /root/.openclaw/workspace/HEARTBEAT.md --\n# HEARTBEAT.md\n-- /root/.openclaw/agents/main/sessions/ --\n-- /root/.openclaw/cron/ --\n"},
	{services: "crawl4ai", user: "root", args: python + "gunicorn --bind 0.0.0.0:%d --workers 1 --threads 4 --timeout 1800 --graceful-timeout 30 --keep-alive 300 --log-level info --worker-class uvicorn.workers.UvicornWorker server:app", unit: "crawl4ai", desc: "Crawl4AI API server", files: "-- /opt/crawl4ai/server.py --\nfrom crawl4ai.server import app  # noqa: F401\n-- /opt/crawl4ai/config.yml --\napp:\n  title: \"Crawl4AI API\"\n  version: \"1.0.0\"\n  host: \"0.0.0.0\"\n  port: {port}\n\nllm:\n  provider: \"openai/gpt-4o-mini\"\n\nsecurity:\n  enabled: false\n  jwt_enabled: false\n"},
	{services: "kestra", user: "root", args: "/usr/lib/jvm/java-21-openjdk-amd64/bin/java -jar /opt/kestra/kestra server standalone --config /opt/kestra/application.yaml --port %d", unit: "kestra", desc: "Kestra", pkgs: []Package{java}, own: true, files: "-- /opt/kestra/application.yaml --\ndatasources:\n  postgres:\n    url: jdbc:postgresql://{head}:5432/kestra\n    driver-class-name: org.postgresql.Driver\n    username: {app}\n    password: {db}\nkestra:\n  server:\n    basic-auth:\n      username: admin@{domain}\n      password: {kestra}\n  repository:\n    type: postgres\n  queue:\n    type: postgres\n  storage:\n    type: local\n    local:\n      base-path: /opt/kestra/storage\n-- /opt/kestra/storage/ --\n"},
	{services: "sdwebui", user: "root", args: "/usr/bin/python3 /opt/stable-diffusion-webui/launch.py --listen --port %d", unit: "sdwebui", dir: "/opt/stable-diffusion-webui", desc: "Stable Diffusion web UI", files: "-- /opt/stable-diffusion-webui/models/Stable-diffusion/ --\n-- /opt/stable-diffusion-webui/extensions/ --\n-- /opt/stable-diffusion-webui/outputs/ --\n"},
	{services: "gradio", user: "root", args: "/usr/bin/python3 /opt/demo/app.py --port %d", unit: "demo", desc: "Model demo"},
	{services: "mlflow", user: "root", args: python + "mlflow server --host 0.0.0.0 --port %d", unit: "mlflow", desc: "MLflow tracking server", files: "-- /raid/mlflow/ --\n"},
	{services: "n8n", user: "root", args: "/usr/bin/node /usr/local/bin/n8n", unit: "n8n", desc: "n8n", pkgs: []Package{sourceNode}, own: true, files: "-- /root/.n8n/config --\n{\n\t\"encryptionKey\": \"{b64}\"\n}\n-- /root/.n8n/database.sqlite --\n"},
	{services: "qdrant", user: "root", args: "/usr/local/bin/qdrant --config-path /etc/qdrant/config.yaml", unit: "qdrant", desc: "Qdrant", files: "-- /etc/qdrant/config.yaml --\nstorage:\n  storage_path: /var/lib/qdrant/storage\nservice:\n  host: 0.0.0.0\n  http_port: {port}\n-- /var/lib/qdrant/storage/collections/ --\n"},
	{services: "sip", user: "asterisk", args: "/usr/sbin/asterisk -g -f -p -U asterisk", unit: "asterisk", desc: "Asterisk PBX", account: account{"asterisk", 136, "/var/lib/asterisk", "Asterisk PBX daemon,,,"},
		pkgs:  []Package{{"asterisk", "1:20.6.0~dfsg+~cs6.13.40431414-2build5", "amd64", "Open Source Private Branch Exchange (PBX)"}},
		files: "-- /etc/asterisk/asterisk.conf --\n[directories]\nastetcdir => /etc/asterisk\nastspooldir => /var/spool/asterisk\nastlogdir => /var/log/asterisk\n-- /etc/asterisk/pjsip.conf --\n[transport-udp]\ntype=transport\nprotocol=udp\nbind=0.0.0.0\n-- /etc/asterisk/extensions.conf --\n[general]\nstatic=yes\nwriteprotect=no\n\n[default]\n-- /var/log/asterisk/ --\n-- /var/spool/asterisk/ --\n"},
	{services: "rtsp", user: "root", args: "/opt/mediamtx/mediamtx", unit: "mediamtx", desc: "MediaMTX", files: "-- /opt/mediamtx/mediamtx.yml --\nrtsp: yes\nrtspAddress: :{port}\npaths:\n  all_others:\n"},
	{services: "bgp", user: "frr", args: "/usr/lib/frr/bgpd -d -F traditional -A 127.0.0.1", unit: "frr", desc: "FRRouting", exec: "/usr/lib/frr/frrinit.sh start", account: account{"frr", 137, "/nonexistent", "Frr routing suite,,,"},
		pkgs:  []Package{{"frr", "8.4.4-1.1ubuntu6.8", "amd64", "FRRouting suite of internet protocols (BGP, OSPF, IS-IS, ...)"}},
		files: "-- /etc/frr/daemons --\nbgpd=yes\nospfd=no\nvtysh_enable=yes\nzebra_options=\"  -A 127.0.0.1 -s 90000000\"\nbgpd_options=\"   -A 127.0.0.1\"\n-- /var/log/frr/ --\n"},
	{services: "ssdp", user: "root", args: "/usr/sbin/minissdpd -i 0.0.0.0", unit: "minissdpd", desc: "keep memory of all UPnP devices that announced themselves", pkgs: []Package{{"minissdpd", "1.6.0-2", "amd64", "daemon keeping track of UPnP devices up"}},
		files: "-- /etc/default/minissdpd --\nSTART_DAEMON=1\nMiniSSDPd_INTERFACE_ADDRESS=\"0.0.0.0\"\nMiniSSDPd_OTHER_OPTIONS=\"\"\n"},
	{services: "x11", user: "root", args: "/usr/lib/xorg/Xorg :0 -ac -listen tcp -auth /var/run/lightdm/root/:0", unit: "lightdm", desc: "Light Display Manager", exec: "/usr/sbin/lightdm", pkgs: []Package{{"lightdm", "1.30.0-0ubuntu14", "amd64", "Display Manager"}, {"xserver-xorg-core", "2:21.1.12-1ubuntu1.9", "amd64", "Xorg X server - core server"}, {"xterm", "390-1ubuntu3", "amd64", "X terminal emulator"}},
		files: "-- /etc/lightdm/lightdm.conf --\n[Seat:*]\nxserver-command=X -listen tcp\n"},
	{services: "irc", user: "irc", args: "/usr/sbin/ngircd", unit: "ngircd", desc: "Next Generation IRC Daemon", pkgs: []Package{{"ngircd", NgIRCd.Package, "amd64", "lightweight Internet Relay Chat server"}},
		files: "-- /etc/ngircd/ngircd.conf --\n[Global]\n\tName = {fqdn}\n\tInfo = {slug}\n\tPorts = {port}\n\tMotdFile = /etc/ngircd/ngircd.motd\n\tPidFile = /run/ngircd/ngircd.pid\n\tServerGID = irc\n\tServerUID = irc\n\n[Limits]\n\tMaxConnections = 500\n\tMaxConnectionsIP = 0\n\tMaxJoins = 20\n\tMaxNickLength = 32\n\n[Options]\n\tAllowedChannelTypes = #\n\tOperCanUseMode = yes\n\tPAM = no\n\tSyslogFacility = local1\n"},
	{services: "minecraft", user: "root", args: "/usr/bin/java -Xmx8G -jar /opt/minecraft/server.jar nogui", unit: "minecraft", desc: "Minecraft Server", pkgs: []Package{java}, files: "-- /opt/minecraft/eula.txt --\neula=true\n-- /opt/minecraft/server.properties --\nserver-port={port}\nonline-mode=true\nmax-players=20\n-- /opt/minecraft/world/region/ --\n"},
	{services: "catchall", user: "root", args: "/usr/bin/socat TCP-LISTEN:%d,fork,reuseaddr UNIX-CONNECT:/run/relay.sock", unit: "relay-%d", desc: "TCP relay"},
}
