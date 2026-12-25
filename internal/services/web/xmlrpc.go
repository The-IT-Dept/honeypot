package web

import (
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/httpx"
)

const (
	rpcDepth    = 64
	rpcElements = 30000 // WordPress's own limit
)

// rpcCall reads a call: its method, and its parameters, which are a string for every scalar, []any for an array and
// map[string]any for a struct. Like the parser of WordPress it goes by the tags that end, and does not mind what is
// round them, because the tools that guess passwords do not agree on that.
func rpcCall(body string) (method string, params []any, ok bool) {
	d := xml.NewDecoder(strings.NewReader(body))
	d.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil }
	type frame struct {
		list   []any
		fields map[string]any // of a struct; nil for an array
		name   string
	}
	stack := []frame{{}} // the first is the parameters
	var text []byte
	seen := 0
	for {
		t, err := d.Token()
		if err != nil {
			return method, stack[0].list, seen > 0 && errors.Is(err, io.EOF)
		}
		var v any
		switch t := t.(type) {
		case xml.StartElement:
			if seen++; seen == 1 && t.Name.Local != "methodCall" || seen > rpcElements || len(stack) > rpcDepth {
				return "", nil, false
			}
			switch text = text[:0]; t.Name.Local {
			case "data":
				stack = append(stack, frame{list: []any{}})
			case "struct":
				stack = append(stack, frame{fields: map[string]any{}})
			}
			continue
		case xml.CharData:
			text = append(text, t...)
			continue
		case xml.EndElement:
			top := &stack[len(stack)-1]
			said := string(text)
			text = text[:0]
			switch t.Name.Local {
			case "int", "i4", "double", "string", "dateTime.iso8601", "boolean", "base64":
				v = strings.TrimSpace(said)
			case "value":
				if strings.TrimSpace(said) == "" { // it had a type
					continue
				}
				v = said
			case "data":
				v = top.list
				stack = stack[:len(stack)-1]
			case "struct":
				v = top.fields
				stack = stack[:len(stack)-1]
			case "name":
				top.name = strings.TrimSpace(said)
				continue
			case "methodName":
				method = strings.TrimSpace(said)
				continue
			default:
				continue
			}
		default:
			continue
		}
		if top := &stack[len(stack)-1]; top.fields != nil {
			top.fields[top.name] = v
		} else {
			top.list = append(top.list, v)
		}
	}
}

// rpcMethods are those of WordPress, in its order.
var rpcMethods = strings.Fields(`system.multicall system.listMethods system.getCapabilities demo.addTwoNumbers demo.sayHello pingback.extensions.getPingbacks pingback.ping mt.publishPost mt.getTrackbackPings mt.supportedTextFilters mt.supportedMethods mt.setPostCategories
	mt.getPostCategories mt.getRecentPostTitles mt.getCategoryList metaWeblog.getUsersBlogs metaWeblog.deletePost metaWeblog.newMediaObject metaWeblog.getCategories metaWeblog.getRecentPosts metaWeblog.getPost metaWeblog.editPost metaWeblog.newPost blogger.deletePost blogger.editPost
	blogger.newPost blogger.getRecentPosts blogger.getPost blogger.getUserInfo blogger.getUsersBlogs wp.restoreRevision wp.getRevisions wp.getPostTypes wp.getPostType wp.getPostFormats wp.getMediaLibrary wp.getMediaItem wp.getCommentStatusList wp.newComment wp.editComment wp.deleteComment
	wp.getComments wp.getComment wp.setOptions wp.getOptions wp.getPageTemplates wp.getPageStatusList wp.getPostStatusList wp.getCommentCount wp.deleteFile wp.uploadFile wp.suggestCategories wp.deleteCategory wp.newCategory wp.getTags wp.getCategories wp.getAuthors wp.getPageList
	wp.editPage wp.deletePage wp.newPage wp.getPages wp.getPage wp.editProfile wp.getProfile wp.getUsers wp.getUser wp.getTaxonomies wp.getTaxonomy wp.getTerms wp.getTerm wp.deleteTerm wp.editTerm wp.newTerm wp.getPosts wp.getPost wp.deletePost wp.editPost wp.newPost wp.getUsersBlogs`)

// signedAt is where a method has the user among its parameters, with the password after it, or -1 if it asks for none.
func signedAt(method string) int {
	switch method {
	case "wp.getUsersBlogs":
		return 0
	case "wp.getPage", "wp.editPage", "metaWeblog.deletePost", "blogger.newPost", "blogger.editPost", "blogger.deletePost", "blogger.getPost", "blogger.getRecentPosts":
		return 2
	}
	if of, _, _ := strings.Cut(method, "."); (of == "wp" || of == "blogger" || of == "metaWeblog" || of == "mt") && !strings.HasPrefix(method, "mt.supported") && method != "mt.getTrackbackPings" {
		return 1
	}
	return -1
}

// xmlrpc takes the guesses of WordPress's password sprayers. WordPress has answered no more than one in a request since
// 4.4: after the first that is wrong the rest are too, and so they are here, but all are recorded.
func (q *req) xmlrpc() {
	if q.r.Method != http.MethodPost {
		q.dynamic(http.StatusMethodNotAllowed, "text/plain;charset=UTF-8", "XML-RPC server accepts POST requests only.", "Allow", "POST")
		return
	}
	xml := func(s string) {
		q.dynamic(http.StatusOK, "text/xml; charset=UTF-8", `<?xml version="1.0" encoding="UTF-8"?>`+"\n<methodResponse>\n"+s+"</methodResponse>\n")
	}
	const param = "  <params>\n    <param>\n      <value>\n      %s\n      </value>\n    </param>\n  </params>\n"
	fault := func(e *rpcFault) {
		xml(fmt.Sprintf("  <fault>\n    <value>\n      <struct>\n        <member>\n          <name>faultCode</name>\n          <value><int>%d</int></value>\n        </member>\n        <member>\n          <name>faultString</name>\n          <value><string>%s</string></value>\n        </member>\n      </struct>\n    </value>\n  </fault>\n", e.code, phpEscape(e.text)))
	}
	method, params, ok := rpcCall(string(httpx.Body(q.r)))
	if !ok {
		fault(&rpcFault{-32700, "parse error. not well formed"})
		return
	}
	failed := false
	if method != "system.multicall" {
		out, e := q.rpc(method, params, &failed)
		if e != nil {
			fault(e)
			return
		}
		xml(fmt.Sprintf(param, out))
		return
	}
	var calls []any
	if len(params) > 0 {
		calls, _ = params[0].([]any)
	}
	var b strings.Builder
	for _, c := range calls {
		m, _ := c.(map[string]any)
		name, _ := m["methodName"].(string)
		args, _ := m["params"].([]any)
		out, e := "", &rpcFault{-32600, "Recursive calls to system.multicall are forbidden"}
		if name != method {
			out, e = q.rpc(name, args, &failed)
		}
		if e != nil {
			fmt.Fprintf(&b, "  <value><struct>\n  <member><name>faultCode</name><value><int>%d</int></value></member>\n  <member><name>faultString</name><value><string>%s</string></value></member>\n</struct></value>\n", e.code, phpEscape(e.text))
			continue
		}
		b.WriteString("  <value><array><data>\n  <value>" + out + "</value>\n</data></array></value>\n")
	}
	xml(fmt.Sprintf(param, "<array><data>\n"+b.String()+"</data></array>"))
}

// phpEscape is PHP's htmlspecialchars.
func phpEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#039;").Replace(s)
}

type rpcFault struct {
	code int
	text string
}

// rpc answers one call with a value. failed is that a login of this request was wrong.
func (q *req) rpc(method string, params []any, failed *bool) (string, *rpcFault) {
	if !slices.Contains(rpcMethods, method) {
		return "", &rpcFault{-32601, "server error. requested method " + method + " does not exist."}
	}
	if len(params) == 1 { // WordPress takes the one parameter for the list of them, and the tools count on it
		if l, ok := params[0].([]any); ok {
			params = l
		}
	}
	arg := func(i int) string {
		if i < len(params) {
			s, _ := params[i].(string)
			return s
		}
		return ""
	}
	who := ""
	if i := signedAt(method); i >= 0 {
		if len(params) < i+2 {
			return "", &rpcFault{400, "Insufficient arguments passed to this XML-RPC method."}
		}
		user, pass := arg(i), arg(i+1)
		if *failed {
			q.offered(user, pass, false)
		} else {
			name, ok := q.wpEnter(user, pass)
			user, who, *failed = name, name, !ok
		}
		if *failed {
			if len(params) > i+2 {
				q.rpcFile(params[i+2])
			}
			return "", &rpcFault{403, "Incorrect username or password."}
		}
		if (method == "wp.uploadFile" || method == "metaWeblog.newMediaObject") && len(params) > i+2 {
			return q.rpcUpload(params[i+2])
		}
		if name := signedName(q, method, user); name != "" {
			return name, nil
		}
	}
	list := func(l ...string) string { return "<array><data>\n" + strings.Join(l, "") + "</data></array>" }
	switch method {
	case "wp.getUsersBlogs", "metaWeblog.getUsersBlogs", "blogger.getUsersBlogs":
		admin := 1
		if q.wpLow(who) {
			admin = 0
		}
		return list(fmt.Sprintf(`  <value><struct>
  <member><name>isAdmin</name><value><boolean>%d</boolean></value></member>
  <member><name>url</name><value><string>%s/</string></value></member>
  <member><name>blogid</name><value><string>1</string></value></member>
  <member><name>blogName</name><value><string>%s</string></value></member>
  <member><name>xmlrpc</name><value><string>%[2]s/xmlrpc.php</string></value></member>
</struct></value>
`, admin, phpEscape(q.origin()), phpEscape(q.s.m.Story.Title("blog")))), nil
	case "system.listMethods", "mt.supportedMethods":
		l := make([]string, 0, len(rpcMethods))
		for _, n := range rpcMethods {
			l = append(l, "  <value><string>"+n+"</string></value>\n")
		}
		if method == "mt.supportedMethods" { // in the order they were made in, and without those of the server itself
			l = l[3:]
			slices.Reverse(l)
		}
		return list(l...), nil
	case "demo.sayHello":
		return "<string>Hello!</string>", nil
	case "pingback.ping": // it would make the server visit somebody else
		httpx.Log(q.r, event.Event{Kind: event.Forward, Data: map[string]any{"target": arg(0), "via": "pingback"}})
		return "", &rpcFault{16, "The source URL does not exist."}
	}
	return list(), nil
}

// rpcFile keeps the file that wp.uploadFile brings.
func (q *req) rpcFile(v any) (name string, data []byte) {
	m, _ := v.(map[string]any)
	name, _ = m["name"].(string)
	bits, _ := m["bits"].(string)
	b, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(bits), ""))
	if err != nil || len(b) == 0 {
		return name, nil
	}
	q.keep(name, b)
	return name, b
}

// rpcUpload puts the file among the uploads, if it is of a kind that WordPress takes: a script is none.
func (q *req) rpcUpload(v any) (string, *rpcFault) {
	name, data := q.rpcFile(v)
	name = notField.ReplaceAllString(strings.TrimSuffix(path.Base("/"+name), path.Ext(name)), "-") + strings.ToLower(path.Ext(name))
	kind := map[string]string{".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".png": "image/png", ".gif": "image/gif", ".webp": "image/webp", ".ico": "image/x-icon", ".pdf": "application/pdf", ".txt": "text/plain", ".csv": "text/csv", ".zip": "application/zip", ".mp3": "audio/mpeg", ".mp4": "video/mp4"}[path.Ext(name)]
	if kind == "" {
		return "", &rpcFault{500, "Could not write file " + name + " (Sorry, you are not allowed to upload this file type.)."}
	}
	at := "/wp-content/uploads/" + time.Now().UTC().Format("2006/01/") + name
	if !q.put(root+at, data) {
		return "", &rpcFault{500, "Could not write file " + name + " (The uploaded file could not be moved to wp-content/uploads.)."}
	}
	id, url := strconv.Itoa(q.s.posts()[0].id+40), phpEscape(q.origin()+at)
	out := "<struct>\n"
	for _, f := range [][2]string{{"attachment_id", id}, {"title", name}, {"link", url}, {"type", kind}, {"id", id}, {"file", name}, {"url", url}} {
		out += "  <member><name>" + f[0] + "</name><value><string>" + phpEscape(f[1]) + "</string></value></member>\n"
	}
	return out + "</struct>", nil
}

// signedName answers the methods that tell who is who, or gives "".
func signedName(q *req, method, user string) string {
	one := func(id int, name string) string {
		role := "administrator"
		if q.wpLow(name) {
			role = "subscriber"
		}
		return fmt.Sprintf("<struct>\n  <member><name>user_id</name><value><string>%d</string></value></member>\n  <member><name>username</name><value><string>%s</string></value></member>\n  <member><name>email</name><value><string>%s</string></value></member>\n  <member><name>roles</name><value><array><data>\n  <value><string>%s</string></value>\n</data></array></value></member>\n</struct>", id, phpEscape(name), phpEscape(name+"@"+q.s.m.Domain), role)
	}
	all := append(q.s.writers(), q.wpJoined()...)
	switch method {
	case "wp.getProfile":
		return one(max(slices.Index(all, user)+1, 1), user)
	case "wp.getUsers":
		out := "<array><data>\n"
		for i, n := range all {
			out += "  <value>" + one(i+1, n) + "</value>\n"
		}
		return out + "</data></array>"
	}
	return ""
}
