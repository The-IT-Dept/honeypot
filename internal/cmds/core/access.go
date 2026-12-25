package core

import (
	"context"
	"regexp"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/access"
	"github.com/the-it-dept/honeypot/internal/cmds/core/unix"
	"github.com/the-it-dept/honeypot/internal/shell"
)

func init() { access.Verify = verify }

// hashed is a hash that can be worked out, and at what cost.
var hashed = regexp.MustCompile(`^\$(?:1\$[^$]{0,8}\$[./0-9A-Za-z]{22}|[56]\$(?:rounds=(\d+)\$)?[^$]{0,16}\$[./0-9A-Za-z]{43,86})$`)

// mostRounds is what a visitor may have each password of others cost that is tried against a hash of theirs.
const mostRounds = 20_000

// verify implements access.Verify. The hashes of passwd itself, yescrypt, cannot be worked out here.
func verify(hash, pass string) (ok, can bool) {
	m := hashed.FindStringSubmatch(hash)
	if m == nil {
		return false, false
	}
	if n, _ := strconv.Atoi(m[1]); m[1] != "" && (len(m[1]) > 6 || n > mostRounds) {
		return false, false
	}
	if pass == "" {
		return false, true
	}
	got, _ := unix.Crypt(context.Background(), pass, hash)
	return strings.TrimSpace(got) == hash, true
}

// settle makes a change to an account count at the next login. A password that came as a hash which cannot be worked out
// is the next one tried.
func settle(p *shell.Proc, action, user, password string, data map[string]any) {
	if p.Sess == nil {
		return
	}
	if changed, ok := data["changed"].(bool); ok && !changed {
		return
	}
	a, src := p.Deps.Access, p.Sess.Src.Addr()
	hashed, _ := data["hashed"].(bool)
	if locked, _ := data["locked"].(bool); locked {
		a.Lock(src, user)
		return
	}
	switch action {
	case "passwd", "chpasswd", "newusers", "useradd", "usermod":
		if password == "" {
			return
		}
		if hashed {
			a.SetHash(src, user, password)
		} else {
			a.Set(src, user, password)
		}
	case "passwd.delete":
		a.Set(src, user, "")
	case "passwd.lock", "userdel":
		a.Lock(src, user)
	case "passwd.unlock":
		a.Forget(src, user)
	}
}
