package loot

import (
	"context"
	"encoding/base64"
	"fmt"
	"html"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/the-it-dept/honeypot/internal/accounts"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
)

// This file is the bots and webhooks of chats.

var (
	telegramJSON = web.Format{Comma: ",", Colon: ":", ASCII: true}
	botPath      = regexp.MustCompile(`^/(?:file/)?bot([^/]*)/?([^/]*)$`)
	channelName  = regexp.MustCompile(`^@[A-Za-z][A-Za-z0-9_]{3,31}$`)
	botToken     = regexp.MustCompile(`^([0-9]{6,12}):([A-Za-z0-9_-]{30,50})$`)
)

// people are the first names of those who a chat is with, and of bots. They are nobody's.
var people = strings.Fields("Alex Max Leo Dan Nick Sam Tony Mike Artem Kai Ray Jack Ivan Denis Viktor Oleg Lin Jay Rob Emil")

// telegram takes any token that looks like one: whose it is only Telegram knows.
func telegram(v *Visit, r *req) (Answer, bool) {
	if a, moved := v.secureOnly(r, "nginx/1.30.7"); moved {
		return a, true
	}
	say := func(code int, o O) Answer {
		return Answer{Code: code, Head: []string{"Server: nginx/1.30.7", v.date(), "Content-Type: application/json", "Connection: keep-alive", "Strict-Transport-Security: max-age=31536000; includeSubDomains; preload", "Access-Control-Allow-Origin: *", "Access-Control-Allow-Methods: GET, POST, OPTIONS", "Access-Control-Expose-Headers: Content-Length,Content-Type,Date,Server,Connection"}, Body: []byte(telegramJSON.JSON(o))}
	}
	fail := func(code int, why string) (Answer, bool) {
		return say(code, O{"ok", false, "error_code", code, "description", why}), true
	}
	m := botPath.FindStringSubmatch(r.URL.Path)
	if m == nil {
		if r.URL.Path != "/" {
			return fail(http.StatusNotFound, "Not Found")
		}
		return Answer{Code: http.StatusFound, Head: []string{"Server: nginx/1.30.7", v.date(), "Content-Type: text/html", "Connection: keep-alive", "Location: https://core.telegram.org/bots"},
			Body: []byte("<html>\r\n<head><title>302 Found</title></head>\r\n<body>\r\n<center><h1>302 Found</h1></center>\r\n<hr><center>nginx/1.30.7</center>\r\n</body>\r\n</html>\r\n")}, true
	}
	t := botToken.FindStringSubmatch(m[1])
	if t == nil || m[2] == "" {
		if strings.Contains(m[1], ":") && m[2] != "" {
			return fail(http.StatusUnauthorized, "Unauthorized")
		}
		return fail(http.StatusNotFound, "Not Found")
	}
	bot, chat := t[1], cmpOr(r.get("chat_id"), r.get("from_chat_id"))
	d := drop{service: "telegram", place: "telegram bot " + bot, to: "bot " + bot, at: chat, secret: t[2], how: m[2], text: cmpOr(r.get("text"), r.get("caption")), files: r.files()}
	done := func(result any) (Answer, bool) {
		v.sent(r.host, r.address(), d)
		return say(http.StatusOK, O{"ok", true, "result", result}), true
	}
	bad := func(why string) (Answer, bool) {
		d.outcome = "Bad Request: " + why
		v.sent(r.host, r.address(), d)
		return fail(http.StatusBadRequest, d.outcome)
	}
	name := "Bot"
	n := v.M.Seed.Of("loot/telegram/" + bot)
	if n.Int("shape", 2) == 0 {
		name = n.Pick("first", people...)
	}
	user := strings.ToLower(n.Pick("first", people...)) + n.Digits("number", 3) + pick(n.Int("bot", 2) == 0, "_bot", "bot")
	from := O{"id", number(bot), "is_bot", true, "first_name", name, "username", user}
	method := strings.ToLower(m[2])
	message := func(more ...any) O {
		at, sender := v.telegramChat(chat)
		o := O{"message_id", int64(20+n.Int("message/"+chat, 3000)) + v.next("telegram/"+bot+"/"+chat)}
		if sender {
			o = o.With("author_signature", name, "sender_chat", at)
		} else {
			o = o.With("from", from)
		}
		return o.With("chat", at, "date", v.Now.Unix()).With(more...)
	}
	said := func(key string, most int) (O, string) { // a text with its marks taken out
		s, marks, why := styled(r.get(key), r.get("parse_mode"))
		if why != "" {
			return nil, "can't parse entities: " + why
		}
		if utf8.RuneCountInString(s) > most {
			return nil, pick(key == "text", "message is too long", "message caption is too long")
		}
		if s = strings.TrimSpace(s); s == "" {
			return O{}, ""
		}
		o := O{key, s}
		if len(marks) > 0 {
			o = o.With(pick(key == "text", "entities", "caption_entities"), marks)
		}
		return o, ""
	}
	switch method {
	case "getme":
		return done(from.With("can_join_groups", true, "can_read_all_group_messages", false, "supports_inline_queries", false, "can_connect_to_business", false, "has_main_web_app", false))
	case "getupdates":
		if s, _ := strconv.Atoi(r.get("timeout")); s > 0 { // there is nothing to tell for as long as they care to wait
			v.wait(r.ctx, time.Duration(min(s, 50))*time.Second)
		}
		return done(A{})
	case "getwebhookinfo":
		return done(O{"url", "", "has_custom_certificate", false, "pending_update_count", 0})
	case "setwebhook":
		d.text = r.get("url")
		v.sent(r.host, r.address(), d)
		return say(http.StatusOK, O{"ok", true, "result", true, "description", "Webhook was set"}), true
	case "deletewebhook":
		v.sent(r.host, r.address(), d)
		return say(http.StatusOK, O{"ok", true, "result", true, "description", pick(v.next("telegram/hook/"+bot) == 1, "Webhook was deleted", "Webhook is already deleted")}), true
	case "getmycommands", "getchatadministrators":
		return done(A{})
	case "getfile":
		return bad("invalid file_id")
	case "logout", "close", "sendchataction", "setmycommands", "deletemycommands", "deletemessage", "deletemessages", "pinchatmessage", "unpinchatmessage", "answercallbackquery", "setmessagereaction", "setmydescription", "setmyname":
		return done(true)
	}
	if !slices.Contains([]string{"sendmessage", "senddocument", "sendphoto", "sendvideo", "sendaudio", "sendvoice", "sendanimation", "sendmediagroup", "sendlocation", "sendcontact", "editmessagetext", "forwardmessage", "copymessage", "getchat", "getchatmembercount", "getchatmember"}, method) {
		return fail(http.StatusNotFound, "Not Found")
	}
	if strings.TrimSpace(chat) == "" {
		return bad("chat_id is empty")
	}
	if !channelName.MatchString(chat) && number(chat) == 0 {
		return bad("chat not found")
	}
	switch method {
	case "getchat":
		at, _ := v.telegramChat(chat)
		return done(at.With("accent_color_id", n.Int("colour/"+chat, 7)))
	case "getchatmembercount":
		return done(2 + n.Int("members/"+chat, 5))
	case "getchatmember":
		return done(O{"user", from, "status", "member"})
	case "copymessage":
		return done(O{"message_id", message()[1]})
	case "sendmessage", "editmessagetext":
		o, why := said("text", 4096)
		if why != "" {
			return bad(why)
		}
		if len(o) == 0 {
			return bad("message text is empty")
		}
		return done(message(o...))
	case "forwardmessage", "sendlocation", "sendcontact":
		return done(message())
	}
	caption, why := said("caption", 1024)
	if why != "" {
		return bad(why)
	}
	file := func(kind string, f part) O {
		id := func(k string, n int) string { return v.hex("telegram/"+k+f.file, n) }
		unique := base64.RawURLEncoding.EncodeToString([]byte(id("unique", 11)))
		name, size := f.file, int64(len(f.data))
		if v.Size > maxHeld && len(d.files) == 1 {
			size = max(size, v.Size-1000)
		}
		letter := map[string]string{"document": "BQACAgQAAxkDAA", "photo": "AgACAgQAAxkDAA", "video": "BAACAgQAAxkDAA", "audio": "CQACAgQAAxkDAA", "voice": "AwACAgQAAxkDAA", "animation": "CgACAgQAAxkDAA"}[kind]
		o := O{"file_id", letter + base64.RawURLEncoding.EncodeToString([]byte(id("file", 40)))[:52], "file_unique_id", "AgAD" + unique[:11], "file_size", size}
		if kind == "photo" {
			return o.With("width", 1280, "height", 720)
		}
		return O{"file_name", name, "mime_type", cmpOr(mimeOf(f), "application/octet-stream")}.With(o...)
	}
	kind := strings.TrimPrefix(method, "send")
	one := func(kind string, f part) O {
		var x any = file(kind, f)
		if kind == "photo" {
			x = A{x}
		}
		return message(kind, x).With(caption...)
	}
	switch {
	case len(d.files) == 0: // by the address of it, or by one that was sent before
		link := cmpOr(r.get(kind), r.get("media"))
		if link == "" {
			return bad("there is no " + kind + " in the request")
		}
		d.text = strings.TrimSpace(d.text + "\n" + link)
		return done(one(pick(kind == "mediagroup", "document", kind), part{file: link[strings.LastIndexByte(link, '/')+1:]}))
	case len(d.files[0].data) == 0:
		return bad("file must be non-empty")
	case TooBig(r.host, v.Size):
		d.outcome = "Request Entity Too Large"
		v.sent(r.host, r.address(), d)
		return fail(http.StatusRequestEntityTooLarge, d.outcome)
	case method == "sendmediagroup":
		var l A
		for _, f := range d.files[:min(len(d.files), 10)] {
			l = append(l, one("document", f))
		}
		return done(l)
	}
	return done(one(kind, d.files[0]))
}

func number(s string) int64 { n, _ := strconv.ParseInt(strings.TrimSpace(s), 10, 64); return n }

func mimeOf(f part) string { s, _, _ := strings.Cut(f.ctype, ";"); return s }

// telegramChat is what a bot is told of a chat, and whether that is a channel, which speaks for itself.
func (v *Visit) telegramChat(id string) (o O, channel bool) {
	n := v.M.Seed.Of("loot/telegram/chat/" + id)
	first := n.Pick("first", people...)
	switch {
	case strings.HasPrefix(id, "@"):
		return O{"id", -1000000000000 - 1_000_000_000 - int64(n.Int("id", 1_500_000_000)), "title", id[1:], "username", id[1:], "type", "channel"}, true
	case strings.HasPrefix(id, "-100"):
		return O{"id", number(id), "title", pick(n.Int("title", 2) == 0, "logs", strings.ToLower(first)), "type", "supergroup"}, false
	case strings.HasPrefix(id, "-"):
		return O{"id", number(id), "title", pick(n.Int("title", 2) == 0, "logs", strings.ToLower(first)), "type", "group", "all_members_are_administrators", true}, false
	}
	o = O{"id", number(id), "first_name", first}
	if n.Int("user", 3) > 0 {
		o = o.With("username", strings.ToLower(first)+n.Digits("number", 4))
	}
	return o.With("type", "private"), false
}

var tagged = regexp.MustCompile(`<(/?)([a-zA-Z-]*)([^<>]*)>`)

// styled takes the marks out of a text as Telegram does, and says where they were, or why it will not have them.
func styled(s, mode string) (string, []O, string) {
	if !strings.EqualFold(mode, "html") {
		if mode != "" { // Markdown: only what it looks like without the marks
			s = strings.NewReplacer("```", "", "`", "", "*", "").Replace(s)
		}
		return s, nil, ""
	}
	kinds := map[string]string{"b": "bold", "strong": "bold", "i": "italic", "em": "italic", "u": "underline", "ins": "underline", "s": "strikethrough", "strike": "strikethrough", "del": "strikethrough", "code": "code", "pre": "pre", "a": "text_link", "blockquote": "blockquote", "tg-spoiler": "spoiler", "span": "spoiler"}
	units := func(s string) int { return len(utf16.Encode([]rune(s))) }
	type open struct {
		tag  string
		from int
	}
	var b strings.Builder
	var stack []open
	var l []O
	at, long := 0, 0
	add := func(t string) { t = html.UnescapeString(t); b.WriteString(t); long += units(t) }
	for _, m := range tagged.FindAllStringSubmatchIndex(s, 400) {
		add(s[at:m[0]])
		at = m[1]
		tag := strings.ToLower(s[m[4]:m[5]])
		switch {
		case kinds[tag] == "":
			return "", nil, fmt.Sprintf("Unsupported start tag \"%s\" at byte offset %d", tag, m[0])
		case m[2] == m[3]:
			stack = append(stack, open{tag, long})
		case len(stack) == 0 || stack[len(stack)-1].tag != tag:
			return "", nil, fmt.Sprintf("Unexpected end tag at byte offset %d", m[0])
		default:
			x := stack[len(stack)-1]
			if stack = stack[:len(stack)-1]; long > x.from {
				l = append(l, O{"offset", x.from, "length", long - x.from, "type", kinds[tag]})
			}
		}
	}
	add(s[at:])
	if len(stack) > 0 {
		return "", nil, fmt.Sprintf("Can't find end tag corresponding to start tag \"%s\"", stack[len(stack)-1].tag)
	}
	slices.SortStableFunc(l, func(a, b O) int { return a[1].(int) - b[1].(int) })
	return b.String(), l, ""
}

var (
	discordHook = regexp.MustCompile(`^/api(?:/v[0-9]{1,2})?/webhooks/([0-9]{17,20})(?:/([A-Za-z0-9_-]{60,90}))?(?:/(github|slack|messages/[^/]+))?/?$`)
	discordAPI  = regexp.MustCompile(`^/api(?:/v[0-9]{1,2})?(/.*)$`)
	discordBot  = regexp.MustCompile(`^([A-Za-z0-9_-]{20,30})\.([A-Za-z0-9_-]{5,8})\.([A-Za-z0-9_-]{25,45})$`)
	discordRoom = regexp.MustCompile(`^/channels/([0-9]{17,20})/messages$`)
	discordJSON = web.Format{Comma: ", ", Colon: ": ", ASCII: true}
)

// snowflake is the number of something made now, as Discord numbers them.
func (v *Visit) snowflake() string {
	return strconv.FormatInt((v.Now.UnixMilli()-1420070400000)<<22|int64(v.M.Seed.Rand("loot/flake/"+v.Src+fmt.Sprint(v.Now.UnixNano())).IntN(1<<22)), 10)
}

func discord(v *Visit, r *req) (Answer, bool) {
	if !r.secure {
		return Answer{Code: http.StatusMovedPermanently, Head: []string{v.date(), "Content-Type: text/html", "Connection: keep-alive", "Location: https://" + r.host + r.URL.RequestURI(), "Server: cloudflare"}}, true
	}
	head := func(bucket string) []string {
		return []string{v.date(), "Content-Type: application/json", "Connection: keep-alive", "x-ratelimit-bucket: " + v.M.Seed.Hex("loot/discord/"+bucket, 32), "x-ratelimit-limit: 5", "x-ratelimit-remaining: 4",
			fmt.Sprintf("x-ratelimit-reset: %d", v.Now.Unix()+1), "x-ratelimit-reset-after: 1", "strict-transport-security: max-age=31536000; includeSubDomains; preload", "via: 1.1 google", "CF-Cache-Status: DYNAMIC", "X-Content-Type-Options: nosniff", "Server: cloudflare"}
	}
	say := func(code int, o any) (Answer, bool) {
		a := Answer{Code: code, Head: head(r.host)}
		if o != nil {
			a.Body = []byte(discordJSON.JSON(o))
		}
		return a, true
	}
	unknown := func() (Answer, bool) {
		return say(http.StatusNotFound, O{"message", "Unknown Webhook", "code", 10015})
	}
	content := func() string { return cmpOr(r.get("content"), text(r.payload()["content"])) }
	message := func(room, author, name string) O {
		s := content()
		files := A{}
		for i, f := range r.files() {
			id := v.snowflake()
			files = append(files, O{"id", id, "filename", f.file, "size", len(f.data), "url", fmt.Sprintf("https://cdn.discordapp.com/attachments/%s/%s/%s?ex=%x&is=%x&hm=%s&", room, id, f.file, v.Now.Unix()+86400, v.Now.Unix(), v.hex("discord/file"+fmt.Sprint(i), 64)), "proxy_url", "https://media.discordapp.net/attachments/" + room + "/" + id + "/" + f.file, "content_scan_version", 0})
		}
		o := O{"type", 0, "content", s, "mentions", A{}, "mention_roles", A{}, "attachments", files, "embeds", A{}, "timestamp", v.Now.UTC().Format("2006-01-02T15:04:05.000000+00:00"), "edited_timestamp", nil, "flags", 0, "components", A{},
			"id", v.snowflake(), "channel_id", room, "author", O{"id", author, "username", name, "avatar", nil, "discriminator", "0000", "public_flags", 0, "flags", 0, "bot", true, "global_name", nil}, "pinned", false, "mention_everyone", false, "tts", false}
		return o
	}
	d := drop{service: "discord", how: r.Method, files: r.files()}
	d.text = cmpOr(content(), string(jsonOf(r.get("embeds"), r.payload())))
	wrong := func() (Answer, bool, bool) { // what is refused of a message
		switch {
		case TooBig(r.host, v.Size):
			d.outcome = "Request entity too large"
			v.sent(r.host, r.address(), d)
			a, ok := say(http.StatusRequestEntityTooLarge, O{"message", d.outcome, "code", 40005})
			return a, ok, true
		case d.text == "" && len(d.files) == 0:
			d.outcome = "Cannot send an empty message"
			v.sent(r.host, r.address(), d)
			a, ok := say(http.StatusBadRequest, O{"message", d.outcome, "code", 50006})
			return a, ok, true
		case utf8.RuneCountInString(content()) > 2000:
			d.outcome = "Invalid Form Body"
			v.sent(r.host, r.address(), d)
			a, ok := say(http.StatusBadRequest, O{"message", d.outcome, "code", 50035, "errors", O{"content", O{"_errors", A{O{"code", "BASE_TYPE_MAX_LENGTH", "message", "Must be 2000 or fewer in length."}}}}})
			return a, ok, true
		}
		return Answer{}, false, false
	}
	if m := discordHook.FindStringSubmatch(r.URL.Path); m != nil {
		var gone []string
		if v.Load("loot/discord", &gone); slices.Contains(gone, m[1]) || m[2] == "" {
			if m[2] == "" && len(gone) == 0 {
				return say(http.StatusUnauthorized, O{"message", "401: Unauthorized", "code", 0})
			}
			return unknown()
		}
		n := v.M.Seed.Of("loot/discord/" + m[1])
		room, name := strconv.FormatInt(number(m[1])-int64(n.Int("room", 1<<30)), 10), cmpOr(r.get("username"), n.Pick("name", "Captain Hook", "Spidey Bot", "logs", "Captain Hook"))
		d.to, d.place, d.secret = "webhook "+m[1], "discord webhook "+m[1], m[2]
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodPatch:
			d.outcome = "it was looked at"
			v.sent(r.host, r.address(), d)
			return say(http.StatusOK, O{"application_id", nil, "avatar", nil, "channel_id", room, "guild_id", strconv.FormatInt(number(room)-int64(n.Int("guild", 1<<30)), 10), "id", m[1], "name", name, "type", 1, "token", m[2], "url", "https://discord.com/api/webhooks/" + m[1] + "/" + m[2]})
		case http.MethodDelete:
			v.Save("loot/discord", append(gone, m[1])[max(0, len(gone)-30):])
			d.outcome = "the webhook seemed to be deleted"
			v.sent(r.host, r.address(), d)
			return say(http.StatusNoContent, nil)
		}
		if a, ok, no := wrong(); no {
			return a, ok
		}
		v.sent(r.host, r.address(), d)
		if r.get("wait") == "true" || r.get("wait") == "1" {
			return say(http.StatusOK, message(room, m[1], name).With("webhook_id", m[1]))
		}
		return say(http.StatusNoContent, nil)
	}
	api := discordAPI.FindStringSubmatch(r.URL.Path)
	if api == nil {
		return Answer{Code: http.StatusOK, Head: []string{v.date(), "Content-Type: text/html", "Connection: keep-alive", "Server: cloudflare"}, Body: []byte("<!DOCTYPE html><html lang=\"en-US\"><head><meta charset=\"utf-8\"/><title>Discord</title></head><body></body></html>")}, true
	}
	key, isBot := strings.CutPrefix(r.Header.Get("Authorization"), "Bot ")
	t := discordBot.FindStringSubmatch(key)
	if t == nil || !isBot {
		if key != "" {
			v.Tried("discord", r.Method+" "+api[1], key, "401: Unauthorized")
		}
		return say(http.StatusUnauthorized, O{"message", "401: Unauthorized", "code", 0})
	}
	id, _ := base64.RawURLEncoding.DecodeString(t[1])
	if !snowflakes.Match(id) {
		return say(http.StatusUnauthorized, O{"message", "401: Unauthorized", "code", 0})
	}
	n := v.M.Seed.Of("loot/discord/" + string(id))
	name := strings.ToLower(n.Pick("name", people...)) + "-" + n.Pick("what", "logs", "bot", "alerts", "drop")
	d.place = "discord bot " + string(id)
	d.to, d.secret, d.how = "bot "+string(id), t[2]+"."+t[3], r.Method+" "+api[1]
	switch m := discordRoom.FindStringSubmatch(api[1]); {
	case api[1] == "/users/@me":
		v.sent(r.host, r.address(), d)
		return say(http.StatusOK, O{"id", string(id), "username", name, "avatar", nil, "discriminator", n.Digits("tag", 4), "public_flags", 0, "flags", 0, "bot", true, "banner", nil, "accent_color", nil, "global_name", nil, "mfa_enabled", false, "locale", "en-US", "premium_type", 0, "email", nil, "verified", true, "bio", ""})
	case api[1] == "/users/@me/guilds":
		v.sent(r.host, r.address(), d)
		return say(http.StatusOK, A{O{"id", strconv.FormatInt(number(string(id))+int64(n.Int("guild", 1<<30)), 10), "name", n.Pick("guild", people...) + "'s server", "icon", nil, "owner", false, "permissions", "2248473465835073", "features", A{}}})
	case m != nil && r.Method == http.MethodPost:
		d.at = m[1]
		if a, ok, no := wrong(); no {
			return a, ok
		}
		v.sent(r.host, r.address(), d)
		return say(http.StatusOK, message(m[1], string(id), name))
	case m != nil:
		return say(http.StatusOK, A{})
	}
	return say(http.StatusNotFound, O{"message", "404: Not Found", "code", 0})
}

var snowflakes = regexp.MustCompile(`^[0-9]{17,20}$`)

// payload is the JSON that a form with files has in a field of its own.
func (r *req) payload() map[string]any {
	r.parse()
	for _, k := range []string{"payload_json", "payload"} {
		if s := r.get(k); s != "" {
			return accounts.Parse([]byte(s))
		}
	}
	return r.obj
}

// jsonOf is what a message has besides its text.
func jsonOf(s string, o map[string]any) []byte {
	if s != "" {
		return []byte(s)
	}
	for _, k := range []string{"embeds", "attachments", "blocks"} {
		if o[k] != nil {
			return []byte(text(o[k]))
		}
	}
	return nil
}

var slackPath = regexp.MustCompile(`^/(?:services|workflows|triggers)/([A-Z0-9]+)/([A-Z0-9]+)/([A-Za-z0-9/]{12,})$`)

func slackHook(v *Visit, r *req) (Answer, bool) {
	if a, moved := v.secureOnly(r, "Apache"); moved {
		return a, true
	}
	say := func(code int, s string) (Answer, bool) {
		return Answer{Code: code, Head: []string{v.date(), "Server: Apache", "x-powered-by: HHVM/4.173.1", "x-frame-options: SAMEORIGIN", "access-control-allow-origin: *", "Vary: Accept-Encoding", "strict-transport-security: max-age=31536000; includeSubDomains; preload", "x-slack-unique-id: " + v.id("slack", 27), "x-slack-backend: r", "referrer-policy: no-referrer", "Content-Type: text/html"}, Body: []byte(s)}, true
	}
	m := slackPath.FindStringSubmatch(r.URL.Path)
	if m == nil {
		return say(http.StatusNotFound, "no_team")
	}
	if r.Method != http.MethodPost {
		return say(http.StatusBadRequest, "invalid_payload")
	}
	o := r.payload()
	d := drop{service: "slack", place: "slack hook " + m[1] + "/" + m[2], to: "hook " + m[1] + "/" + m[2], secret: m[3], at: text(o["channel"]), how: "incoming webhook", text: cmpOr(text(o["text"]), string(jsonOf("", o)))}
	refuse := func(why string) (Answer, bool) {
		if d.outcome = why; d.text == "" {
			d.text = string(r.body)
		}
		v.sent(r.host, r.address(), d)
		return say(http.StatusBadRequest, why)
	}
	switch {
	case o == nil:
		return refuse("invalid_payload")
	case d.text == "":
		return refuse("no_text")
	}
	v.sent(r.host, r.address(), d)
	if strings.HasPrefix(r.URL.Path, "/services/") {
		return say(http.StatusOK, "ok")
	}
	return v.json(web.Compact, http.StatusOK, O{"ok", true}, "Server: Apache"), true
}

// wait is Sleep for one that has none.
func (v *Visit) wait(ctx context.Context, d time.Duration) {
	if v.Sleep != nil {
		v.Sleep(ctx, d)
	}
}
