package loot

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/accounts"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/world"
)

// This file is the services that a found key is tried at. To a key that nobody here knows each says what the real one
// says to one that is wrong; those that lie on the machine open an account with little in it.

// key is what a request identifies itself with: what stands in the head, or the password of a login, or its name where
// there is no password.
func (r *req) key(headers ...string) string {
	for _, h := range headers {
		if s := r.Header.Get(h); s != "" {
			return s
		}
	}
	how, s, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok {
		return how
	}
	if strings.EqualFold(how, "Basic") {
		user, pw := r.login()
		return cmpOr(pw, user)
	}
	return strings.TrimSpace(s)
}

func (r *req) login() (user, pw string) {
	_, s, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	b, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	user, pw, _ = strings.Cut(string(b), ":")
	return user, pw
}

// refuse is a service that knows none of our keys: none says what it answers to a request without one, bad to a wrong one.
func refuse(cloud string, f web.Format, code int, none, bad any, headers []string, more ...string) place {
	return func(v *Visit, r *req) (Answer, bool) {
		if a, moved := v.secureOnly(r, "cloudflare"); moved {
			return a, true
		}
		k := r.key(headers...)
		if k == "" && none != nil {
			return v.json(f, code, none, more...), true
		}
		v.Tried(cloud, r.Method+" "+r.URL.Path, k, http.StatusText(code))
		return v.json(f, code, bad, more...), true
	}
}

var (
	spaced = web.Format{Comma: ", ", Colon: ": "}
	// checkers are the services, by their hosts.
	checkers = map[string]place{
		"api.stripe.com": stripe, "api.twilio.com": twilio, "api.sendgrid.com": sendGrid,
		"api.mailgun.net": mailgun, "api.eu.mailgun.net": mailgun,
		"*.api.mailchimp.com": refuse("mailchimp", web.Compact, 401, nil, O{"type", "https://mailchimp.com/developer/marketing/docs/errors/", "title", "API Key Invalid", "status", 401, "detail", "Your API key may be invalid, or you've attempted to access the wrong datacenter.", "instance", ""}, nil, "Server: openresty"),
		"mandrillapp.com": func(v *Visit, r *req) (Answer, bool) {
			v.Tried("mandrill", r.Method+" "+r.URL.Path, r.get("key"), "Invalid_Key")
			return v.json(web.Compact, 401, O{"status", "error", "code", 401, "name", "Invalid_Key", "message", "Invalid API key"}, "Server: nginx/1.30.7"), true
		},
		"api.postmarkapp.com": refuse("postmark", web.Compact, 401, O{"ErrorCode", 10, "Message", "Request does not contain a valid Server token."}, O{"ErrorCode", 10, "Message", "Request does not contain a valid Server token."}, []string{"X-Postmark-Server-Token", "X-Postmark-Account-Token"}, "Server: cloudflare"),
		"api.cloudflare.com": func(v *Visit, r *req) (Answer, bool) {
			k := r.key("X-Auth-Key")
			fail := func(code, n int, why string) (Answer, bool) {
				v.Tried("cloudflare", r.Method+" "+r.URL.Path, k, why)
				return v.json(web.Compact, code, O{"success", false, "errors", A{O{"code", n, "message", why}}, "messages", A{}, "result", nil}, "Server: cloudflare", "cf-auditlog-id: "+v.uuid("cloudflare")), true
			}
			switch {
			case k == "":
				return fail(400, 9106, "Missing X-Auth-Key, X-Auth-Email or Authorization headers")
			case r.Header.Get("X-Auth-Key") != "":
				return fail(400, 9103, "Unknown X-Auth-Key or X-Auth-Email")
			case len(k) < 40:
				v.Tried("cloudflare", r.Method+" "+r.URL.Path, k, "Invalid format for Authorization header")
				return v.json(web.Compact, 400, O{"success", false, "errors", A{O{"code", 6003, "message", "Invalid request headers", "error_chain", A{O{"code", 6111, "message", "Invalid format for Authorization header"}}}}, "messages", A{}, "result", nil}, "Server: cloudflare"), true
			}
			return fail(401, 1000, "Invalid API Token")
		},
		"api.digitalocean.com": refuse("digitalocean", spaced, 401, nil, O{"id", "Unauthorized", "message", "Unable to authenticate you"}, nil, "Server: cloudflare"),
		"*.myshopify.com":      refuse("shopify", web.Compact, 404, nil, O{"errors", "Not Found"}, []string{"X-Shopify-Access-Token"}, "Server: cloudflare"),
		"api-m.paypal.com":     paypal, "api-m.sandbox.paypal.com": paypal, "api.paypal.com": paypal,
		"api.brevo.com":        refuse("brevo", web.Compact, 401, O{"message", "authentication not found in headers", "code", "unauthorized"}, O{"message", "Key not found", "code", "unauthorized"}, []string{"api-key"}, "Server: cloudflare"),
		"api.resend.com":       resend,
		"api.heroku.com":       refuse("heroku", web.Format{Comma: ",", Colon: ": ", Indent: "  "}, 401, nil, O{"id", "unauthorized", "message", "Invalid credentials provided."}, nil, "Server: Heroku", `Www-Authenticate: Bearer realm="Heroku"`),
		"rest.nexmo.com":       vonage,
		"connect.squareup.com": refuse("square", web.Compact, 401, nil, O{"errors", A{O{"category", "AUTHENTICATION_ERROR", "code", "UNAUTHORIZED", "detail", "This request could not be authorized."}}}, nil, "Server: cloudflare", "square-version: 2026-10-15"),
	}
)

func mailgun(v *Visit, r *req) (Answer, bool) {
	v.Tried("mailgun", r.Method+" "+r.URL.Path, r.key(), "Invalid private key")
	return v.json(web.Compact, 401, O{"message", "Invalid private key"}, `WWW-Authenticate: Basic realm="MG API"`, "Access-Control-Allow-Origin: *", "X-Xss-Protection: 1; mode=block"), true
}

func paypal(v *Visit, r *req) (Answer, bool) {
	user, _ := r.login()
	v.Tried("paypal", r.Method+" "+r.URL.Path, cmpOr(user, r.key()), "Client Authentication failed")
	if r.URL.Path != "/v1/oauth2/token" {
		return v.json(web.Compact, 401, O{"error", "invalid_token", "error_description", "The token passed in was not found in the system"}, "Paypal-Debug-Id: "+v.hex("paypal", 13)), true
	}
	return v.json(web.Compact, 401, O{"error", "invalid_client", "error_description", "Client Authentication failed"}, "Paypal-Debug-Id: "+v.hex("paypal", 13)), true
}

func resend(v *Visit, r *req) (Answer, bool) {
	k := r.key()
	if k == "" {
		return v.json(web.Compact, 401, O{"statusCode", 401, "message", "Missing API Key", "name", "missing_api_key"}, "Server: cloudflare"), true
	}
	v.Tried("resend", r.Method+" "+r.URL.Path, k, "API key is invalid")
	return v.json(web.Compact, 400, O{"statusCode", 400, "message", "API key is invalid", "name", "validation_error"}, "Server: cloudflare"), true
}

func vonage(v *Visit, r *req) (Answer, bool) {
	k := cmpOr(r.get("api_key"), r.key())
	v.Tried("vonage", r.Method+" "+r.URL.Path, k, "Bad Credentials")
	if strings.HasPrefix(r.URL.Path, "/sms/") {
		return v.json(web.Pretty, 200, O{"message-count", "1", "messages", A{O{"status", "4", "error-text", "Bad Credentials"}}}), true
	}
	return v.json(web.Compact, 401, O{"type", "https://developer.vonage.com/api-errors#unauthorized", "title", "Unauthorized", "detail", "You did not provide correct credentials.", "instance", v.uuid("vonage")}), true
}

// used records what somebody did with one of our keys. more is what he sent with it: to whom, and what.
func (v *Visit) used(cloud, action, key, outcome string, more ...any) {
	v.Asked(cloud, action, key, accounts.Bait, outcome, more...)
}

// stripe: https://docs.stripe.com/api. The key is of the test mode, in which there is no money.
func stripe(v *Visit, r *req) (Answer, bool) {
	say := func(code int, o any, head ...string) (Answer, bool) {
		return Answer{Code: code, Head: append([]string{"Server: nginx", v.date(), "Content-Type: application/json", "Connection: keep-alive", "access-control-allow-credentials: true", "access-control-allow-methods: GET, HEAD, PUT, PATCH, POST, DELETE", "access-control-allow-origin: *", "cache-control: no-cache, no-store", "request-id: req_" + v.id("stripe/request", 14), "stripe-version: 2025-11-17.clover", "vary: Origin", "strict-transport-security: max-age=63072000; includeSubDomains; preload"}, head...),
			Body: []byte(web.Format{Comma: ",", Colon: ": ", Indent: "  "}.JSON(o))}, true
	}
	fail := func(code int, why, param string) (Answer, bool) {
		e := O{"message", why, "type", "invalid_request_error"}
		if param != "" {
			e = O{"code", "resource_missing", "message", why, "param", param, "type", "invalid_request_error"}
		}
		return say(code, O{"error", e}, pick(code == 401, `www-authenticate: Basic realm="Stripe"`, "Stripe-Should-Retry: false"))
	}
	if a, moved := v.secureOnly(r, "nginx"); moved {
		return a, true
	}
	k, action := r.key(), r.Method+" "+r.URL.Path
	s := world.SendersOf(v.M)
	if k == "" {
		return fail(401, "You did not provide an API key. You need to provide your API key in the Authorization header, using Bearer auth (e.g. 'Authorization: Bearer YOUR_SECRET_KEY'). See https://stripe.com/docs/api#authentication for details, or we can help at https://support.stripe.com/.", "")
	}
	if k != s.Stripe {
		shown := k
		if n := len(k) - 12; n > 0 {
			shown = k[:8] + strings.Repeat("*", n) + k[len(k)-4:]
		}
		v.Tried("stripe", action, k, "Invalid API Key provided")
		return fail(401, "Invalid API Key provided: "+shown, "")
	}
	id := func(kind string) string { return kind + "_" + v.id("stripe/"+kind, 24) }
	made := v.M.Installed.Unix()
	what, one, _ := strings.Cut(strings.Trim(strings.TrimPrefix(r.URL.Path, "/v1"), "/"), "/")
	sent := string(r.body[:min(len(r.body), maxText)])
	outcome := func(s string) { v.used("stripe", action, k, s, "text", sent) }
	account := "acct_1" + s.Stripe[10:26]
	list := func(l ...any) O { return O{"object", "list", "data", l, "has_more", false, "url", "/v1/" + what} }
	customer := O{"id", "cus_" + v.M.Seed.Of("loot/stripe").Hex("customer", 14), "object", "customer", "address", nil, "balance", 0, "created", made + 86400*9, "currency", "usd", "delinquent", false, "description", v.M.Story.Team + " (internal)", "email", s.To, "livemode", false, "metadata", O{}, "name", v.M.Story.Legal, "phone", nil}
	if r.Method == http.MethodPost {
		kinds := map[string]string{"customers": "cus customer", "charges": "ch charge", "payment_intents": "pi payment_intent", "payment_methods": "pm payment_method", "refunds": "re refund", "tokens": "tok token", "invoices": "in invoice", "invoiceitems": "ii invoiceitem", "products": "prod product", "prices": "price price", "payouts": "po payout", "transfers": "tr transfer", "payment_links": "plink payment_link", "checkout": "cs_test checkout.session", "webhook_endpoints": "we webhook_endpoint", "accounts": "acct account", "coupons": "cou coupon", "subscriptions": "sub subscription", "setup_intents": "seti setup_intent"}
		f := strings.Fields(kinds[what])
		switch {
		case f == nil:
			outcome("Unrecognized request URL")
			return fail(404, "Unrecognized request URL ("+r.Method+": "+r.URL.Path+"). If you are trying to list objects, remove the trailing slash. If you are trying to retrieve an object, make sure you passed a valid (non-empty) identifier in your code. Please see https://stripe.com/docs or we can help at https://support.stripe.com/.", "")
		case r.get("card[number]") != "" || r.get("payment_method_data[card][number]") != "": // cards are tried with a stolen key
			outcome("card_declined")
			return say(402, O{"error", O{"code", "card_declined", "decline_code", "test_mode_live_card", "doc_url", "https://stripe.com/docs/error-codes/card-declined", "message", "Your card was declined. Your request was in test mode, but used a non test (live) card. For a list of valid test cards, visit: https://stripe.com/docs/testing.", "param", "", "type", "card_error"}})
		case what == "payouts" || what == "transfers":
			outcome("balance_insufficient")
			return say(400, O{"error", O{"code", "balance_insufficient", "doc_url", "https://stripe.com/docs/error-codes/balance-insufficient", "message", "You have insufficient funds in your Stripe account for this transfer. Your card balance is too low.", "type", "invalid_request_error"}})
		}
		outcome("made")
		o := O{"id", id(f[0]), "object", f[1]}
		for _, k := range []string{"amount", "currency", "customer", "description", "email", "name", "url"} {
			if s := r.get(k); k == "amount" && s != "" {
				o = o.With(k, number(s))
			} else if s != "" {
				o = o.With(k, s)
			}
		}
		if f[1] == "payment_intent" {
			o = o.With("client_secret", o[1].(string)+"_secret_"+v.id("stripe/secret", 25), "status", "requires_payment_method")
		}
		return say(200, o.With("created", v.Now.Unix(), "livemode", false, "metadata", O{}))
	}
	switch what {
	case "balance":
		outcome("shown")
		return say(200, O{"object", "balance", "available", A{O{"amount", 0, "currency", "usd", "source_types", O{"card", 0}}}, "livemode", false, "pending", A{O{"amount", 0, "currency", "usd", "source_types", O{"card", 0}}}})
	case "account":
		outcome("shown")
		return say(200, O{"id", account, "object", "account", "business_profile", O{"name", v.M.Story.Organisation, "support_email", nil, "url", nil}, "business_type", nil, "charges_enabled", false, "country", v.M.Story.Site.CC, "default_currency", "usd", "details_submitted", false, "email", s.To, "payouts_enabled", false, "settings", O{"dashboard", O{"display_name", v.M.Story.Organisation, "timezone", v.M.Story.Site.Zone}, "payouts", O{"debit_negative_balances", true}}, "type", "standard"})
	case "customers":
		outcome("shown")
		if one == "" {
			return say(200, list(customer))
		}
		if one == customer[1] {
			return say(200, customer)
		}
		return fail(404, "No such customer: '"+short(one)+"'", "id")
	case "charges", "payment_intents", "invoices", "invoiceitems", "balance_transactions", "products", "prices", "payouts", "refunds", "subscriptions", "events", "disputes", "webhook_endpoints", "accounts", "transfers", "coupons", "payment_methods":
		outcome("shown")
		if one != "" {
			return fail(404, "No such "+strings.TrimSuffix(what, "s")+": '"+short(one)+"'", "id")
		}
		return say(200, list())
	}
	outcome("Unrecognized request URL")
	return fail(404, "Unrecognized request URL ("+r.Method+": "+r.URL.Path+"). Please see https://stripe.com/docs or we can help at https://support.stripe.com/.", "")
}

// sendGrid: https://www.twilio.com/docs/sendgrid/api-reference.
func sendGrid(v *Visit, r *req) (Answer, bool) {
	if a, moved := v.secureOnly(r, "nginx"); moved {
		return a, true
	}
	say := func(code int, o any, head ...string) (Answer, bool) {
		a := v.json(web.Compact, code, o, append([]string{"Server: nginx", "Connection: keep-alive", "Access-Control-Allow-Methods: HEAD, GET, PUT, POST, DELETE, OPTIONS, PATCH", "Strict-Transport-Security: max-age=31536000; includeSubDomains"}, head...)...)
		if o == nil {
			a.Body = nil
		}
		return a, true
	}
	fail := func(code int, field any, why string) (Answer, bool) {
		return say(code, O{"errors", A{O{"message", why, "field", field, "help", nil}}})
	}
	k, action := r.key(), r.Method+" "+r.URL.Path
	s := world.SendersOf(v.M)
	if k != s.SendGrid {
		if k != "" {
			v.Tried("sendgrid", action, k, "authorization required")
		}
		return say(401, O{"errors", A{O{"field", nil, "message", pick(k == "", "authorization required", "The provided authorization grant is invalid, expired, or revoked")}}})
	}
	did := func(outcome string, more ...any) { v.used("sendgrid", action, k, outcome, more...) }
	switch r.URL.Path {
	case "/v3/scopes":
		did("shown")
		return say(200, O{"scopes", []string{"mail.send", "mail.batch.read", "sender_verification_eligible", "2fa_required", "user.account.read", "user.credits.read", "user.profile.read", "user.email.read", "verified_senders.read", "stats.read", "templates.read", "suppression.read"}})
	case "/v3/user/account":
		did("shown")
		return say(200, O{"type", "paid", "reputation", 97.4 + float64(v.M.Seed.Int("loot/sendgrid/reputation", 20))/10})
	case "/v3/user/credits":
		did("shown")
		used := v.M.Seed.Int("loot/sendgrid/used", 900)
		first := time.Date(v.Now.Year(), v.Now.Month(), 1, 0, 0, 0, 0, time.UTC)
		return say(200, O{"remain", 50000 - used, "total", 50000, "overage", 0, "used", used, "last_reset", first.Format(time.DateOnly), "next_reset", first.AddDate(0, 1, 0).Format(time.DateOnly), "reset_frequency", "monthly"})
	case "/v3/user/profile":
		did("shown")
		return say(200, O{"address", "", "city", v.M.Story.Site.City, "company", v.M.Story.Organisation, "country", v.M.Story.Site.CC, "first_name", v.M.Story.People[0].First, "last_name", v.M.Story.People[0].Last, "phone", "", "state", "", "website", "", "zip", ""})
	case "/v3/user/email":
		did("shown")
		return say(200, O{"email", s.To})
	case "/v3/user/username":
		did("shown")
		return say(200, O{"username", v.M.Story.Slug, "user_id", 20_000_000 + v.M.Seed.Int("loot/sendgrid/id", 20_000_000)})
	case "/v3/verified_senders", "/v3/senders", "/v3/marketing/senders":
		did("shown")
		name := v.M.Story.Organisation
		id := 4_000_000 + v.M.Seed.Int("loot/sendgrid/sender", 4_000_000)
		if r.URL.Path == "/v3/verified_senders" {
			return say(200, O{"results", A{O{"id", id, "nickname", v.M.Story.Team, "from_email", s.Mail, "from_name", name, "reply_to", s.To, "reply_to_name", name, "address", "", "address2", "", "state", "", "city", v.M.Story.Site.City, "country", v.M.Story.Site.Country, "zip", "", "verified", true, "locked", false}}})
		}
		return say(200, A{O{"id", id, "nickname", v.M.Story.Team, "from", O{"email", s.Mail, "name", name}, "reply_to", O{"email", s.To, "name", name}, "city", v.M.Story.Site.City, "country", v.M.Story.Site.Country, "verified", O{"status", true, "reason", nil}, "locked", false}})
	case "/v3/whitelabel/domains":
		did("shown")
		return say(200, A{O{"id", 9_000_000 + v.M.Seed.Int("loot/sendgrid/domain", 9_000_000), "subdomain", "em" + v.M.Seed.Digits("loot/sendgrid/em", 4), "domain", v.M.Domain, "username", v.M.Story.Slug, "ips", A{}, "custom_spf", false, "default", true, "legacy", false, "automatic_security", true, "valid", true}})
	case "/v3/mail/send":
		o := accounts.Parse(r.body)
		from, _ := o["from"].(map[string]any)
		people, _ := o["personalizations"].([]any)
		content, _ := o["content"].([]any)
		var to []string
		subject := text(o["subject"])
		for _, p := range people {
			p, _ := p.(map[string]any)
			subject = cmpOr(subject, text(p["subject"]))
			for _, k := range []string{"to", "cc", "bcc"} {
				l, _ := p[k].([]any)
				for _, x := range l {
					if x, ok := x.(map[string]any); ok && len(to) < 100 {
						to = append(to, short(text(x["email"])))
					}
				}
			}
		}
		said := ""
		for _, c := range content {
			if c, ok := c.(map[string]any); ok && said == "" {
				said = text(c["value"])
			}
		}
		why, field := "", ""
		switch {
		case r.Method != http.MethodPost:
			return fail(405, nil, "method not allowed")
		case o == nil:
			why = "Bad Request"
		case len(to) == 0:
			why, field = "The personalizations field is required and must have at least one personalization.", "personalizations"
		case text(from["email"]) == "":
			why, field = "The from object must be provided for every email send. It is an object that requires the email parameter, but may also contain a name parameter.  e.g. {\"email\" : \"example@example.com\"}  or {\"email\" : \"example@example.com\", \"name\" : \"Example Recipient\"}.", "from.email"
		case subject == "" && text(o["template_id"]) == "":
			why, field = "The subject is required. You can get around this requirement if you use a template with a subject defined or if every personalization has a subject defined.", "subject"
		case said == "" && text(o["template_id"]) == "":
			why, field = "Unless a valid template_id is provided, the content parameter is required. There must be at least one defined content block. We typically suggest both text/plain and text/html blocks are included, but only one block is required.", "content"
		case !strings.HasSuffix(strings.ToLower(text(from["email"])), "@"+v.M.Domain):
			did("from another's address", "from", text(from["email"]), "to", to, "subject", subject, "text", said)
			return say(403, O{"errors", A{O{"message", "The from address does not match a verified Sender Identity. Mail cannot be sent until this error is resolved. Visit https://sendgrid.com/docs/for-developers/sending-email/sender-identity/ to see the Sender Identity requirements", "field", "from", "help", nil}}})
		}
		if why != "" {
			did(why, "to", to)
			var at any
			if field != "" {
				at = field
			}
			return fail(400, at, why)
		}
		did("taken; it only seemed to go", "from", text(from["email"]), "to", to, "subject", subject, "text", said, "sha256", v.held([]byte(said)))
		return say(202, nil, "X-Message-Id: "+v.id("sendgrid", 22))
	}
	did("access forbidden")
	return say(403, O{"errors", A{O{"field", nil, "message", "access forbidden"}}})
}

// held keeps b in quarantine.
func (v *Visit) held(b []byte) string {
	if v.Keep == nil || len(b) == 0 {
		return ""
	}
	return v.Keep(b)
}

var twilioPath = regexp.MustCompile(`^/2010-04-01/Accounts(?:/(AC[0-9a-fA-F]{32}))?(?:/([A-Za-z]+))?(?:/([A-Z]{2}[0-9a-f]{32}))?(\.json|\.xml)?/?$`)

// twilio: https://www.twilio.com/docs/usage/api.
func twilio(v *Visit, r *req) (Answer, bool) {
	if a, moved := v.secureOnly(r, "CloudFront"); moved {
		return a, true
	}
	say := func(code int, o O, head ...string) (Answer, bool) {
		return v.json(spaced, code, o, append([]string{"Connection: keep-alive", "Twilio-Request-Id: RQ" + v.hex("twilio/request", 32), "Twilio-Request-Duration: 0.0" + fmt.Sprint(20+v.Now.Nanosecond()/1000%60), "X-Home-Region: us1", "X-API-Domain: api.twilio.com", "Strict-Transport-Security: max-age=31536000", "Access-Control-Allow-Origin: *"}, head...)...), true
	}
	fail := func(code, n int, why string) (Answer, bool) {
		return say(code, O{"code", n, "message", why, "more_info", fmt.Sprintf("https://www.twilio.com/docs/errors/%d", n), "status", code}, fmt.Sprintf("X-Twilio-Error-Code: %d", n), pick(code == 401, `WWW-Authenticate: Basic realm="Twilio API"`, "Vary: Accept-Encoding"))
	}
	user, pw := r.login()
	action, s := r.Method+" "+r.URL.Path, world.SendersOf(v.M)
	if user != s.TwilioSID || pw != s.TwilioToken {
		if user == "" {
			return fail(401, 20003, "Authentication Error - No credentials provided")
		}
		v.Asked("twilio", action, pw, pick(pw == s.TwilioToken, accounts.Bait, accounts.Theirs), "Authenticate", "account", short(user)) // its number is no secret
		return fail(401, 20003, pick(user == s.TwilioSID || !strings.HasPrefix(user, "AC"), "Authenticate", "auth account "+short(user)+" does not exist"))
	}
	did := func(outcome string, more ...any) { v.used("twilio", action, s.TwilioToken, outcome, more...) }
	m := twilioPath.FindStringSubmatch(r.URL.Path)
	if m == nil || m[1] != "" && m[1] != s.TwilioSID {
		did("not found")
		return fail(404, 20404, "The requested resource "+r.URL.Path+" was not found")
	}
	base := "/2010-04-01/Accounts/" + s.TwilioSID
	made, stamp := v.M.Installed.UTC(), time.RFC1123Z
	account := O{"sid", s.TwilioSID, "friendly_name", v.M.Story.Organisation, "status", "active", "type", "Full", "owner_account_sid", s.TwilioSID, "auth_token", s.TwilioToken, "date_created", made.Format(stamp), "date_updated", made.Format(stamp), "uri", base + ".json"}
	list := func(what string, l ...any) O {
		at := base + "/" + m[2] + ".json?PageSize=50&Page=0"
		return O{what, l, "end", max(len(l)-1, 0), "first_page_uri", at, "next_page_uri", nil, "page", 0, "page_size", 50, "previous_page_uri", nil, "start", 0, "uri", at}
	}
	switch {
	case m[1] == "":
		did("shown")
		return say(200, O{"accounts", A{account}, "end", 0, "first_page_uri", "/2010-04-01/Accounts.json?PageSize=50&Page=0", "next_page_uri", nil, "page", 0, "page_size", 50, "previous_page_uri", nil, "start", 0, "uri", "/2010-04-01/Accounts.json?PageSize=50&Page=0"})
	case m[2] == "":
		did("shown")
		return say(200, account)
	case m[2] == "Balance":
		did("shown")
		return say(200, O{"account_sid", s.TwilioSID, "balance", fmt.Sprintf("%d.%02d", 11+v.M.Seed.Int("loot/twilio/balance", 60), v.M.Seed.Int("loot/twilio/cents", 100)), "currency", "USD"})
	case m[2] == "IncomingPhoneNumbers" && r.Method == http.MethodGet:
		did("shown")
		return say(200, list("incoming_phone_numbers", O{"sid", "PN" + v.M.Seed.Hex("loot/twilio/number", 32), "account_sid", s.TwilioSID, "friendly_name", s.From, "phone_number", s.From, "capabilities", O{"voice", true, "sms", true, "mms", true, "fax", false}, "status", "in-use", "date_created", made.Format(stamp)}))
	case m[2] == "Messages" && r.Method == http.MethodPost, m[2] == "Calls" && r.Method == http.MethodPost:
		plus := func(s string) string { // which an address without quotes turns into a space
			if t, ok := strings.CutPrefix(s, " "); ok {
				return "+" + t
			}
			return s
		}
		to, from, said := plus(r.get("To")), plus(cmpOr(r.get("From"), r.get("MessagingServiceSid"))), cmpOr(r.get("Body"), r.get("Url"), r.get("Twiml"), r.get("MediaUrl"))
		why, n := "", 0
		switch {
		case to == "":
			why, n = pick(m[2] == "Calls", "No 'To' number is specified", "A 'To' phone number is required."), 21604
		case from == "":
			why, n = "A 'From' phone number is required.", 21603
		case said == "":
			why, n = "Message body is required.", 21602
		case from != s.From:
			why, n = "Mismatch between the 'From' number "+short(from)+" and the account "+s.TwilioSID, 21660
		}
		if why != "" {
			did(why, "to", []string{short(to)}, "from", from, "text", said)
			return fail(400, n, why)
		}
		did("taken; it only seemed to go", "to", []string{short(to)}, "from", from, "text", said, "sha256", v.held([]byte(said)))
		sid, now := pick(m[2] == "Calls", "CA", "SM")+v.hex("twilio/message", 32), v.Now.UTC().Format(stamp)
		o := O{"account_sid", s.TwilioSID, "api_version", "2010-04-01", "body", said, "date_created", now, "date_sent", nil, "date_updated", now, "direction", "outbound-api", "error_code", nil, "error_message", nil, "from", from, "messaging_service_sid", nil, "num_media", "0", "num_segments", fmt.Sprint(1 + (len(said)-1)/153), "price", nil, "price_unit", "USD", "sid", sid, "status", "queued", "subresource_uris", O{"media", base + "/Messages/" + sid + "/Media.json"}, "to", to, "uri", base + "/" + m[2] + "/" + sid + ".json"}
		return say(201, o)
	case r.Method == http.MethodGet:
		did("shown")
		name := map[string]string{"Messages": "messages", "Calls": "calls", "OutgoingCallerIds": "outgoing_caller_ids", "Keys": "keys", "Recordings": "recordings", "Applications": "applications"}[m[2]]
		if name == "" || m[3] != "" {
			return fail(404, 20404, "The requested resource "+r.URL.Path+" was not found")
		}
		return say(200, list(name))
	}
	did("not allowed")
	return fail(405, 20004, "Method not allowed")
}

// slack is its web API: https://docs.slack.dev/reference/methods. A bot of somebody else's may write, since that is how
// some send what they stole; whether it is one at all only Slack knows, so asked who it is it is nobody.
func slack(v *Visit, r *req) (Answer, bool) {
	if a, moved := v.secureOnly(r, "Apache"); moved {
		return a, true
	}
	method, ok := strings.CutPrefix(r.URL.Path, "/api/")
	if !ok {
		return v.html(http.StatusOK, "<!DOCTYPE html><html lang=\"en-US\"><head><meta charset=\"utf-8\"><title>Slack</title></head><body></body></html>", "Server: Apache"), true
	}
	say := func(o O) (Answer, bool) {
		return Answer{Code: 200, Head: []string{v.date(), "Server: Apache", "x-frame-options: SAMEORIGIN", "access-control-allow-origin: *", "access-control-expose-headers: x-slack-req-id, retry-after", "x-slack-req-id: " + v.hex("slack/request", 32), "x-content-type-options: nosniff", "expires: Sat, 26 Jul 1997 05:00:00 GMT", "cache-control: private, no-cache, no-store, must-revalidate", "pragma: no-cache", "x-xss-protection: 0", "vary: Accept-Encoding", "strict-transport-security: max-age=31536000; includeSubDomains; preload", "x-slack-unique-id: " + v.id("slack", 27), "x-slack-backend: r", "Content-Type: application/json; charset=utf-8"}, Body: []byte(web.Compact.JSON(o))}, true
	}
	no := func(why string) (Answer, bool) {
		a, ok := say(O{"ok", false, "error", why})
		a.Head = append(a.Head, "x-slack-failure: "+why)
		return a, ok
	}
	k := cmpOr(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), r.get("token"))
	s := world.SendersOf(v.M)
	stamp := fmt.Sprintf("%d.%06d", v.Now.Unix(), v.Now.Nanosecond()/1000)
	channel := r.get("channel")
	said := cmpOr(r.get("text"), string(jsonOf("", r.obj)), r.get("blocks"), r.get("attachments"), r.get("initial_comment"), r.get("content"))
	posts := method == "chat.postMessage" || method == "files.upload"
	room := func(name string) string {
		if len(name) > 8 && (name[0] == 'C' || name[0] == 'D' || name[0] == 'G') && strings.ToUpper(name) == name {
			return name
		}
		return "C0" + strings.ToUpper(v.M.Seed.Hex("loot/slack/channel/"+strings.TrimPrefix(name, "#"), 9))
	}
	posted := func(bot, user, team string) O {
		o := O{"ok", true, "channel", room(channel), "ts", stamp, "message", O{"user", user, "type", "message", "ts", stamp, "bot_id", bot, "app_id", "A0" + bot[2:], "text", said, "team", team, "blocks", A{O{"type", "rich_text", "block_id", v.id("slack/block", 5), "elements", A{O{"type", "rich_text_section", "elements", A{O{"type", "text", "text", said}}}}}}}}
		if method == "files.upload" {
			o = O{"ok", true, "file", O{"id", "F0" + strings.ToUpper(v.hex("slack/file", 9)), "created", v.Now.Unix(), "name", cmpOr(r.get("filename"), "untitled"), "size", v.Size}}
		}
		return o
	}
	if k != s.Slack {
		switch {
		case k == "":
			return no("not_authed")
		case posts && strings.HasPrefix(k, "xox"):
			d := drop{service: "slack", to: "bot of workspace " + strings.SplitN(k+"--", "-", 3)[1], at: channel, secret: k, how: method, text: said, files: r.files()}
			if channel == "" {
				d.outcome = "channel_not_found"
				v.sent(r.host, r.address(), d)
				return no(d.outcome)
			}
			v.sent(r.host, r.address(), d)
			n := v.M.Seed.Of("loot/slack/" + k)
			up := func(s string) string { return strings.ToUpper(n.Hex(s, 9)) }
			return say(posted("B0"+up("bot"), "U0"+up("user"), "T0"+up("team")))
		}
		v.Tried("slack", method, k, "invalid_auth")
		return no("invalid_auth")
	}
	did := func(outcome string, more ...any) { v.used("slack", method, k, outcome, more...) }
	st := v.M.Story
	mine := strings.TrimPrefix(s.Channel, "#")
	scoped := func(o O, scopes string) (Answer, bool) {
		a, ok := say(o)
		a.Head = append(a.Head, "x-oauth-scopes: chat:write,channels:read,users:read", "x-accepted-oauth-scopes: "+scopes)
		return a, ok
	}
	switch method {
	case "auth.test":
		did("shown")
		return scoped(O{"ok", true, "url", "https://" + st.Slug + ".slack.com/", "team", st.Organisation, "user", "gpu_alerts", "team_id", s.SlackTeam, "user_id", s.SlackU, "bot_id", s.SlackBot, "is_enterprise_install", false}, "")
	case "api.test":
		return say(O{"ok", true})
	case "users.list":
		did("shown")
		l := A{}
		for i, x := range st.People {
			l = append(l, O{"id", "U0" + strings.ToUpper(v.M.Seed.Hex("loot/slack/user/"+x.Login, 9)), "team_id", s.SlackTeam, "name", x.Login, "deleted", false, "real_name", x.Name(), "tz", st.Site.Zone, "profile", O{"title", "", "real_name", x.Name(), "display_name", x.Login}, "is_admin", i == 0, "is_owner", i == 0, "is_bot", false})
		}
		return scoped(O{"ok", true, "members", l, "cache_ts", v.Now.Unix(), "response_metadata", O{"next_cursor", ""}}, "users:read")
	case "conversations.list":
		did("shown")
		l := A{}
		for _, x := range []string{"general", mine} {
			l = append(l, O{"id", room(x), "name", x, "is_channel", true, "is_private", false, "is_archived", false, "is_general", x == "general", "is_member", x == mine, "num_members", len(st.People) + 1})
		}
		return scoped(O{"ok", true, "channels", l, "response_metadata", O{"next_cursor", ""}}, "channels:read")
	case "chat.postMessage":
		why := ""
		switch {
		case channel == "":
			why = "channel_not_found"
		case said == "":
			why = "no_text"
		case channel != room(mine) && strings.TrimPrefix(channel, "#") != mine:
			why = pick(channel == room("general") || strings.TrimPrefix(channel, "#") == "general", "not_in_channel", "channel_not_found")
		}
		if why != "" {
			did(why, "to", []string{short(channel)}, "text", said)
			return no(why)
		}
		channel = mine
		did("taken; it only seemed to go", "to", []string{s.Channel}, "text", said, "sha256", v.held([]byte(said)))
		return scoped(posted(s.SlackBot, s.SlackU, s.SlackTeam), "chat:write")
	case "team.info", "conversations.history", "conversations.members", "files.list", "files.upload", "files.getUploadURLExternal", "admin.users.list", "users.info", "search.messages", "im.list":
		did("missing_scope")
		need := map[string]string{"team.info": "team:read", "conversations.history": "channels:history", "conversations.members": "channels:read", "files.list": "files:read", "files.upload": "files:write", "files.getUploadURLExternal": "files:write", "admin.users.list": "admin.users:read", "users.info": "users:read", "search.messages": "search:read", "im.list": "im:read"}[method]
		return say(O{"ok", false, "error", "missing_scope", "needed", need, "provided", "chat:write,channels:read,users:read"})
	}
	did("unknown_method")
	return no("unknown_method")
}
