package services

import (
	_ "github.com/the-it-dept/honeypot/internal/services/data/clickhouse" // databases, directories and file servers
	_ "github.com/the-it-dept/honeypot/internal/services/data/couchdb"
	_ "github.com/the-it-dept/honeypot/internal/services/data/ldap"
	_ "github.com/the-it-dept/honeypot/internal/services/data/memcached"
	_ "github.com/the-it-dept/honeypot/internal/services/data/mongodb"
	_ "github.com/the-it-dept/honeypot/internal/services/data/mysql"
	_ "github.com/the-it-dept/honeypot/internal/services/data/postgres"
	_ "github.com/the-it-dept/honeypot/internal/services/data/redis"
	_ "github.com/the-it-dept/honeypot/internal/services/data/rsync"
	_ "github.com/the-it-dept/honeypot/internal/services/data/zookeeper"
	_ "github.com/the-it-dept/honeypot/internal/services/mail"         // SMTP, POP3 and IMAP
	_ "github.com/the-it-dept/honeypot/internal/services/net/catchall" // everything else
	_ "github.com/the-it-dept/honeypot/internal/services/net/eapi"     // the switches
	_ "github.com/the-it-dept/honeypot/internal/services/net/ftp"
	_ "github.com/the-it-dept/honeypot/internal/services/net/ics"
	_ "github.com/the-it-dept/honeypot/internal/services/net/ipmi"
	_ "github.com/the-it-dept/honeypot/internal/services/net/line"
	_ "github.com/the-it-dept/honeypot/internal/services/net/minecraft"
	_ "github.com/the-it-dept/honeypot/internal/services/net/mqtt"
	_ "github.com/the-it-dept/honeypot/internal/services/net/proxy"
	_ "github.com/the-it-dept/honeypot/internal/services/net/router"
	_ "github.com/the-it-dept/honeypot/internal/services/net/rtsp"
	_ "github.com/the-it-dept/honeypot/internal/services/net/sip"
	_ "github.com/the-it-dept/honeypot/internal/services/net/udp"
	_ "github.com/the-it-dept/honeypot/internal/services/net/x11"
)
