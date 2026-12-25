package web

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/world"
)

// keycloak is where people sign in to everything else. Its realm is the organisation's, beside the one it comes with.
func (s *site) keycloak() *program {
	version := s.m.Pick("web/keycloak", "21.1.2", "22.0.5", "23.0.7", "24.0.4")
	realms := []string{"master", s.m.Story.Slug}
	clients := []string{"account", "account-console", "admin-cli", "broker", "realm-management", "security-admin-console", "grafana", "gateway"}
	kid := world.Token(s.m.Seed, "web/keycloak/kid", letters, 43)
	key := world.Token(s.m.Seed, "web/keycloak/key", letters, 342)
	base := func(q *req, realm string) string { return q.origin() + "/realms/" + realm }
	sign := func(body string) string { return s.token("keycloak/sign/"+body, 342) }
	token := func(q *req, realm, user, client string) string {
		now := time.Now().Unix()
		part := func(v any) string { b, _ := json.Marshal(v); return url64.EncodeToString(b) }
		body := part(map[string]string{"alg": "RS256", "typ": "JWT", "kid": kid}) + "." + part(map[string]any{"exp": now + 60, "iat": now, "iss": base(q, realm), "typ": "Bearer", "azp": client, "preferred_username": user, "scope": "email profile", "session_state": s.m.Seed.UUID("web/keycloak/state/" + user)})
		return body + "." + sign(body)
	}
	bearer := func(q *req) (string, bool) { // one of ours that has not expired: nothing is kept of them
		t := strings.TrimPrefix(q.r.Header.Get("Authorization"), "Bearer ")
		i := strings.LastIndexByte(t, '.')
		if i < 0 || t[i+1:] != sign(t[:i]) {
			return "", false
		}
		_, mid, _ := strings.Cut(t[:i], ".")
		b, _ := url64.DecodeString(mid)
		var v struct {
			Exp  int64
			User string `json:"preferred_username"`
		}
		return v.User, json.Unmarshal(b, &v) == nil && v.Exp > time.Now().Unix()
	}
	fail := func(q *req, code int, what, why string) {
		v := map[string]string{"error": what}
		if why != "" {
			v["error_description"] = why
		}
		q.dynamic(code, "application/json", toJSON(v))
	}
	config := func(q *req, realm string) {
		b := base(q, realm)
		at := b + "/protocol/openid-connect/"
		q.dynamic(http.StatusOK, "application/json;charset=UTF-8", toJSON(map[string]any{"issuer": b, "authorization_endpoint": at + "auth", "token_endpoint": at + "token", "introspection_endpoint": at + "token/introspect", "userinfo_endpoint": at + "userinfo", "end_session_endpoint": at + "logout", "jwks_uri": at + "certs", "check_session_iframe": at + "login-status-iframe.html",
			"grant_types_supported": []string{"authorization_code", "implicit", "refresh_token", "password", "client_credentials", "urn:ietf:params:oauth:grant-type:device_code"}, "response_types_supported": []string{"code", "none", "id_token", "token", "id_token token", "code id_token", "code token", "code id_token token"}, "subject_types_supported": []string{"public", "pairwise"},
			"registration_endpoint": b + "/clients-registrations/openid-connect", "scopes_supported": []string{"openid", "email", "profile", "roles", "offline_access"}, "code_challenge_methods_supported": []string{"plain", "S256"}}), "Cache-Control", "no-cache, must-revalidate, no-transform, no-store")
	}
	form := func(q *req, realm string, more ...string) {
		q.page("keycloak.html", map[string]any{"Realm": realm, "Action": base(q, realm) + "/login-actions/authenticate?session_code=" + s.seal("none", 32) + "&execution=" + s.m.Seed.UUID("web/keycloak/execution") + "&client_id=" + url.QueryEscape(httpx.Query(q.r).Get("client_id")) + "&redirect_uri=" + url.QueryEscape(httpx.Query(q.r).Get("redirect_uri")), "User": q.get("username"), "Failed": q.r.Method == http.MethodPost},
			append([]string{"Cache-Control", "no-store, must-revalidate, max-age=0", "Set-Cookie", "AUTH_SESSION_ID=" + s.m.Seed.UUID("web/keycloak/session/"+q.source()) + "; Version=1; Path=/realms/" + realm + "/; Secure; HttpOnly; SameSite=None", "Set-Cookie", "KC_RESTART=" + token(q, realm, "", "") + "; Version=1; Path=/realms/" + realm + "/; Secure; HttpOnly"}, more...)...)
	}
	admin := func(q *req, at string) {
		if _, ok := bearer(q); !ok {
			fail(q, http.StatusUnauthorized, "HTTP 401 Unauthorized", "")
			return
		}
		realm, rest, _ := strings.Cut(strings.Trim(at, "/"), "/")
		switch {
		case realm == "":
			var l []any
			for _, r := range realms {
				l = append(l, map[string]any{"id": s.m.Seed.UUID("web/keycloak/realm/" + r), "realm": r, "enabled": true})
			}
			q.json(toJSON(l))
		case !slices.Contains(realms, realm):
			fail(q, http.StatusNotFound, "Realm not found.", "")
		case rest == "users":
			names := s.staff
			if realm == "master" {
				names = []string{"admin"}
			}
			var l []any
			for _, u := range names {
				l = append(l, map[string]any{"id": s.m.Seed.UUID("web/keycloak/user/" + u), "username": u, "enabled": true, "totp": false, "emailVerified": true, "email": u + "@" + s.m.Domain, "createdTimestamp": s.m.Installed.UnixMilli()})
			}
			q.json(toJSON(l))
		case rest == "clients":
			var l []any
			for _, c := range clients {
				v := map[string]any{"id": s.m.Seed.UUID("web/keycloak/client/" + c), "clientId": c, "enabled": true, "publicClient": c != "gateway" && c != "grafana"}
				if c == "gateway" {
					v["secret"] = s.k.JWT
				}
				l = append(l, v)
			}
			q.json(toJSON(l))
		default:
			q.json("[]")
		}
	}
	p := &program{head: []string{"Referrer-Policy", "no-referrer", "X-Frame-Options", "SAMEORIGIN", "Strict-Transport-Security", "max-age=31536000; includeSubDomains", "X-Content-Type-Options", "nosniff", "X-Xss-Protection", "1; mode=block"}, css: [2]string{"/css/login.css", "keycloak"}, icon: s.drawn(0x4d4d4d, 0x18_3c_66_c3_c3_66_3c_18),
		exact: map[string]func(*req){
			"/":              func(q *req) { q.redirect(q.origin() + "/admin/") },
			"/admin/":        func(q *req) { q.redirect(q.origin() + "/admin/master/console/") },
			"/robots.txt":    func(q *req) { q.send(http.StatusOK, "text/plain;charset=UTF-8", []byte("User-agent: *\nDisallow: /")) },
			"/health/ready":  func(q *req) { q.json("{\n    \"status\": \"UP\",\n    \"checks\": [\n    ]\n}") },
			"/admin/realms":  func(q *req) { admin(q, "") },
			"/admin/realms/": func(q *req) { admin(q, "") },
			"/admin/serverinfo": func(q *req) {
				if _, ok := bearer(q); !ok {
					fail(q, http.StatusUnauthorized, "HTTP 401 Unauthorized", "")
					return
				}
				q.json(`{"systemInfo":{"version":"` + version + `","javaVersion":"17.0.11","osName":"Linux"}}`)
			},
		},
		under: map[string]func(*req){"/admin/realms/": func(q *req) { admin(q, strings.TrimPrefix(q.path, "/admin/realms/")) }, "/admin/master/console/": func(q *req) {
			q.redirect(base(q, "master") + "/protocol/openid-connect/auth?client_id=security-admin-console&redirect_uri=" + url.QueryEscape(q.origin()+"/admin/master/console/") + "&response_mode=fragment&response_type=code&scope=openid")
		}}, none: func(q *req) {
			fail(q, http.StatusNotFound, "RESTEASY003210: Could not find resource for full path: "+q.origin()+q.path, "")
		}}
	p.first = func(q *req) bool {
		rest, ok := strings.CutPrefix(strings.TrimPrefix(q.path, "/auth"), "/realms/")
		if !ok {
			return false
		}
		realm, at, _ := strings.Cut(rest, "/")
		if !slices.Contains(realms, realm) {
			fail(q, http.StatusNotFound, "Realm does not exist", "")
			return true
		}
		client := q.get("client_id")
		if u, _, ok := q.r.BasicAuth(); ok && client == "" {
			client = u
		}
		switch strings.TrimSuffix(at, "/") {
		case "":
			q.json(toJSON(map[string]any{"realm": realm, "public_key": key, "token-service": base(q, realm) + "/protocol/openid-connect", "account-service": base(q, realm) + "/account", "tokens-not-before": 0}))
		case ".well-known/openid-configuration":
			config(q, realm)
		case "protocol/openid-connect/certs":
			q.json(toJSON(map[string]any{"keys": []any{map[string]string{"kid": kid, "kty": "RSA", "alg": "RS256", "use": "sig", "n": key, "e": "AQAB"}}}))
		case "protocol/openid-connect/auth":
			if to := httpx.Query(q.r).Get("request_uri"); to != "" { // it would fetch that (CVE-2020-10770)
				httpx.Log(q.r, event.Event{Kind: event.Forward, Data: map[string]any{"target": event.Cut(to, 300), "via": "keycloak"}})
			}
			if !slices.Contains(clients, client) {
				q.pageAs(http.StatusBadRequest, "keycloak.html", map[string]any{"Realm": realm, "Error": "Client not found."})
				return true
			}
			form(q, realm)
		case "login-actions/authenticate":
			if q.r.Method != http.MethodPost {
				form(q, realm)
				return true
			}
			user, _, ok := q.login("admin")
			if !ok {
				form(q, realm)
				return true
			}
			to := cmpString(httpx.Query(q.r).Get("redirect_uri"), base(q, realm)+"/account/")
			if u, err := url.Parse(to); err != nil || u.Host != "" && u.Host != q.r.Host {
				to = base(q, realm) + "/account/"
			}
			q.redirect(to+"#session_state="+s.m.Seed.UUID("web/keycloak/state/"+user)+"&code="+s.seal("none", 64), "Set-Cookie", "KEYCLOAK_IDENTITY="+token(q, realm, user, client)+"; Version=1; Path=/realms/"+realm+"/; Secure; HttpOnly")
		case "protocol/openid-connect/token":
			grant := q.get("grant_type")
			switch {
			case q.r.Method != http.MethodPost:
				q.dynamic(http.StatusMethodNotAllowed, "application/json", `{"error":"HTTP 405 Method Not Allowed"}`)
			case !slices.Contains(clients, client):
				fail(q, http.StatusUnauthorized, "invalid_client", "Invalid client or Invalid client credentials")
			case grant == "password":
				user := q.get("username")
				if !q.enter(user, q.get("password"), "admin") {
					fail(q, http.StatusUnauthorized, "invalid_grant", "Invalid user credentials")
					return true
				}
				q.json(toJSON(map[string]any{"access_token": token(q, realm, user, client), "expires_in": 60, "refresh_expires_in": 1800, "refresh_token": token(q, realm, user, client+" "), "token_type": "Bearer", "not-before-policy": 0, "session_state": s.m.Seed.UUID("web/keycloak/state/" + user), "scope": "email profile"}))
			case grant == "client_credentials" && client == "gateway" && q.get("client_secret") == s.k.JWT:
				q.offered(client, q.get("client_secret"), true)
				q.json(toJSON(map[string]any{"access_token": token(q, realm, "service-account-gateway", client), "expires_in": 60, "refresh_expires_in": 0, "token_type": "Bearer", "not-before-policy": 0, "scope": "email profile"}))
			case grant == "client_credentials":
				q.offered(client, q.get("client_secret"), false)
				fail(q, http.StatusUnauthorized, "unauthorized_client", "Invalid client or Invalid client credentials")
			default:
				fail(q, http.StatusBadRequest, "unsupported_grant_type", "Unsupported grant_type")
			}
		case "protocol/openid-connect/userinfo":
			user, ok := bearer(q)
			if !ok {
				q.dynamic(http.StatusUnauthorized, "application/json", `{"error":"invalid_token","error_description":"Token verification failed"}`, "WWW-Authenticate", `Bearer realm="`+realm+`", error="invalid_token", error_description="Token verification failed"`)
				return true
			}
			q.json(toJSON(map[string]any{"sub": s.m.Seed.UUID("web/keycloak/user/" + user), "email_verified": true, "preferred_username": user, "email": user + "@" + s.m.Domain}))
		case "account":
			q.redirect(base(q, realm) + "/protocol/openid-connect/auth?client_id=account-console&redirect_uri=" + url.QueryEscape(base(q, realm)+"/account/") + "&response_type=code&scope=openid")
		case "clients-registrations/openid-connect":
			fail(q, http.StatusForbidden, "insufficient_scope", "Policy 'Trusted Hosts' rejected request to client-registration service. Details: Host not trusted.")
		default:
			return false
		}
		return true
	}
	return p
}
