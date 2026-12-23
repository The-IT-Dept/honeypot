// Package internal pins modules while the packages that use them are written.
package internal

import (
	_ "github.com/caddyserver/certmagic"
	_ "github.com/coder/websocket"
	_ "github.com/libdns/libdns"
	_ "github.com/miekg/dns"
	_ "github.com/pkg/sftp"
	_ "golang.org/x/crypto/ssh"
	_ "mvdan.cc/sh/v3/expand"
	_ "mvdan.cc/sh/v3/syntax"
)
