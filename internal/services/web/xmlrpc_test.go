package web

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/event"
)

// multicall is what the common tools send: the parameters of each call are an array in an array.
func multicall(method string, before []string, guesses ...[2]string) string {
	b := `<?xml version="1.0"?><methodCall><methodName>system.multicall</methodName><params><param><value><array><data>`
	for _, g := range guesses {
		b += `<value><struct><member><name>methodName</name><value><string>` + method + `</string></value></member><member><name>params</name><value><array><data><value><array><data>`
		for _, v := range append(append([]string{}, before...), g[:]...) {
			b += "<value><string>" + v + "</string></value>"
		}
		b += "</data></array></value></data></array></value></member></struct></value>\n"
	}
	return b + "</data></array></value></param></params></methodCall>"
}

func TestMulticall(t *testing.T) {
	for _, c := range []struct {
		method string
		before []string
	}{{"wp.getUsersBlogs", nil}, {"wp.getCategories", []string{"1"}}, {"wp.getPage", []string{"1", "2"}}} {
		b := with(t, "wordpress")
		_, n := b.wpGuess("admin")
		right := fmt.Sprint("guess", n)
		r := b.do("POST", "/xmlrpc.php", multicall(c.method, c.before, [2]string{"admin", right}, [2]string{"admin", "p&amp;2"}, [2]string{"admin", right}))
		var got []string
		for _, e := range r.of(event.Login) {
			got = append(got, fmt.Sprint(e.User, "/", e.Password, " ", e.Data["accepted"]))
		}
		// After one that is wrong WordPress refuses the rest of the request.
		if want := []string{"admin/" + right + " true", "admin/p&2 false", "admin/" + right + " false"}; !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %q", c.method, got)
		}
		if n := strings.Count(r.body, "<int>403</int>"); n != 2 || c.method == "wp.getUsersBlogs" != (strings.Count(r.body, "isAdmin") == 1) {
			t.Errorf("%s: %d faults: %s", c.method, n, r.body)
		}
	}
}

// rpc is a call with parameters that are strings.
func rpc(method string, args ...string) string {
	return "<?xml version=\"1.0\"?><methodCall><methodName>" + method + "</methodName><params><param><value><string>" + strings.Join(args, "</string></value></param><param><value><string>") + "</string></value></param></params></methodCall>"
}

func TestXMLRPC(t *testing.T) {
	b := with(t, "wordpress")
	for body, want := range map[string]string{
		"": "<int>-32700</int>", "<x/>": "<int>-32700</int>", "<methodCall><methodName>a": "<int>-32700</int>",
		"<methodCall><methodName>zq.x</methodName></methodCall>":                                                               "requested method zq.x does not exist.",
		multicall("system.multicall", nil, [2]string{"a", "b"}):                                                                "Recursive calls to system.multicall are forbidden",
		"<methodCall><methodName>wp.getUsersBlogs</methodName><params><param><value>one</value></param></params></methodCall>": "Insufficient arguments",
		"<methodCall><methodName>system.listMethods</methodName></methodCall>":                                                 "<value><string>wp.getUsersBlogs</string></value>\n</data>",
	} {
		if r := b.do("POST", "/xmlrpc.php", body); r.StatusCode != http.StatusOK || !strings.Contains(r.body, want) {
			t.Errorf("%.60q: %d %s", body, r.StatusCode, r.body)
		}
	}
	r := b.do("POST", "/xmlrpc.php", `<methodCall><methodName>wp.uploadFile</methodName><params><param><value><int>1</int></value></param><param><value>admin</value></param><param><value>x</value></param><param><value><struct>
<member><name>name</name><value>a.php</value></member><member><name>bits</name><value><base64>`+base64.StdEncoding.EncodeToString([]byte("<?php phpinfo();"))+`</base64></value></member></struct></value></param></params></methodCall>`)
	if l := r.of(event.FileUpload); len(l) != 1 || l[0].File != "a.php" || l[0].Size != 16 {
		t.Errorf("the file: %+v", r.log)
	}
	// With a password that is right a picture gets in, and a script does not.
	_, n := b.wpGuess("admin")
	send := func(name string) *reply {
		return b.do("POST", "/xmlrpc.php", `<methodCall><methodName>wp.uploadFile</methodName><params><param><value><int>1</int></value></param><param><value>admin</value></param><param><value>guess`+fmt.Sprint(n)+`</value></param><param><value><struct>
<member><name>name</name><value>`+name+`</value></member><member><name>bits</name><value><base64>`+base64.StdEncoding.EncodeToString([]byte("GIF89a"))+`</base64></value></member></struct></value></param></params></methodCall>`)
	}
	b.check(send("../a.php"), 200, "you are not allowed to upload this file type")
	at := b.found(b.check(send("zq 1.gif"), 200), `<name>url</name><value><string>http://[^/]+(/wp-content/uploads/[^<]+)<`)
	b.check(b.get(at), 200, "GIF89a")
	b.check(b.do("POST", "/xmlrpc.php", rpc("wp.getUsers", "1", "admin", fmt.Sprint("guess", n))), 200, newSite(b.d, false).writers()[1]+"</string>")
}

func FuzzRPC(f *testing.F) {
	f.Add(multicall("wp.getUsersBlogs", nil, [2]string{"a", "b"}))
	f.Add("<methodCall><struct><name>a</name></struct><data></data></methodCall>")
	f.Add("<methodCall>" + strings.Repeat("<data>", 100))
	f.Fuzz(func(_ *testing.T, s string) { rpcCall(s) })
}
