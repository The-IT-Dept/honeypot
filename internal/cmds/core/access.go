package core

import "github.com/the-it-dept/honeypot/internal/shell"

// settle makes a change to an account count at the next login. A password that came as a hash is not worked out: the
// next one tried is taken for it.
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
			a.Forget(src, user)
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
