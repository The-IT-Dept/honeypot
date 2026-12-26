package catchall

import (
	"crypto/tls"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/net/wire/wiretest"
	"github.com/the-it-dept/honeypot/internal/testkit"
)

func TestMiner(t *testing.T) {
	s := wiretest.Make(t, New)
	c := wiretest.Dial(t, s, "catchall")
	c.Send(`{"id":1,"method":"mining.subscribe","params":["cgminer/4.11"]}` + "\n")
	c.Until(`,4],"error":null}` + "\n")
	c.Ask(`{"id":2,"method":"mining.authorize","params":["bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4.rig7","x"]}`+"\n", `{"id":2,"result":true,"error":null}`+"\n")
	var job struct{ Params []any }
	c.Until(`"mining.set_difficulty","params":[65536]}` + "\n")
	if err := json.Unmarshal([]byte(c.Until("\n")), &job); err != nil || len(job.Params) != 9 || len(job.Params[1].(string)) != 64 {
		t.Errorf("job %v: %v", job, err)
	}
	ev := c.End()
	mined := func(user, password string) func(event.Event) bool {
		return func(e event.Event) bool {
			return e.User == user && e.Password == password && e.Data["accepted"] == true
		}
	}
	if e := wiretest.Find(t, ev, event.Mining, mined("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4.rig7", "x")); e.Data["wallet"] != "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4" || e.Data["worker"] != "rig7" || e.Data["coin"] != "btc" || e.Data["pool"] != nil {
		t.Errorf("%+v", e.Data)
	}
	if e := wiretest.Find(t, ev, event.ConnClose, nil); len(e.Tags) != 1 || e.Tags[0] != "miner" {
		t.Errorf("tags %v", e.Tags)
	}
	c = wiretest.Dial(t, s, "catchall")
	z := "8" + strings.Repeat("z", 93)
	c.Send(`{"id":1,"jsonrpc":"2.0","method":"login","params":{"login":"4` + z + `","pass":"w1","agent":"XMRig/6.24","rigid":"r"}}` + "\n")
	var got struct {
		Result struct {
			Status string
			Job    struct{ Blob string }
		}
	}
	if err := json.Unmarshal([]byte(c.Until("\n")), &got); err != nil || got.Result.Status != "OK" || len(got.Result.Job.Blob) != 152 {
		t.Errorf("%+v %v", got, err)
	}
	if e := wiretest.Find(t, c.End(), event.Mining, mined("4"+z, "w1")); e.Data["agent"] != "XMRig/6.24" {
		t.Errorf("%+v", e.Data)
	}
}

func TestWeb(t *testing.T) {
	s := wiretest.Make(t, New)
	c := wiretest.Dial(t, s, "catchall")
	c.Send("GET /x HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
	const head, tail = "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain; charset=utf-8\r\nX-Content-Type-Options: nosniff\r\nDate: ", " GMT\r\nContent-Length: 19\r\nConnection: close\r\n\r\n404 page not found\n"
	if got := c.All(); !strings.HasPrefix(got, head) || !strings.HasSuffix(got, tail) {
		t.Errorf("%q", got)
	}
	wiretest.Find(t, c.End(), event.HTTPRequest, func(e event.Event) bool { return e.Path == "/x" })
	c = wiretest.Dial(t, s, "catchall")
	tc := tls.Client(c.Conn, &tls.Config{InsecureSkipVerify: true, ServerName: "a.example.test"}) //nolint:gosec // a test
	_, _ = io.WriteString(tc, "GET /y HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
	if b, _ := io.ReadAll(tc); !strings.HasPrefix(string(b), head) || !strings.HasSuffix(string(b), tail) { // the handshake is Go's, and so is the server
		t.Errorf("over TLS: %q", b)
	}
	wiretest.Find(t, c.End(), event.HTTPRequest, func(e event.Event) bool { return e.Path == "/y" })
}

func TestOthers(t *testing.T) {
	s := wiretest.Make(t, New)
	for in, want := range map[string]string{"SSH-2.0-Go\r\n": "ssh", "\x03\x00\x00\x13\x0e\xe0\x00\x00": "rdp", "*1\r\n$4\r\nPING\r\n": "redis", "\x05\x01\x00": "socks5", "\x00\x00\x00\x2f\xffSMB": "smb", "\x01\x02\x03": ""} {
		c := wiretest.Dial(t, s, "catchall")
		c.Send(in)
		wiretest.Find(t, c.End(), event.Payload, func(e event.Event) bool { g, _ := e.Data["looks_like"].(string); return g == want })
	}
	if reply, ev := wiretest.Packet(t, s, []byte("\x00\x01hello")); reply != nil || len(ev) != 1 {
		t.Errorf("%q %v", reply, ev)
	}
	wiretest.Junk(t, s, `{"id":1,"method":"mining.authorize","params":{"a":1}}`+"\n", `{"method":"login","params":[]}`+"\n"+`{"method":"mining.submit","id":{"a":[]}}`, `{"method":"mining.`+strings.Repeat("a", 100000))
}

func FuzzServe(f *testing.F) {
	f.Add([]byte(`{"id":1,"method":"mining.authorize","params":["a.b","x"]}` + "\n" + `{"id":2,"method":"eth_getWork"}` + "\n"))
	f.Add([]byte(`{"id":1,"method":"login","params":{"login":"4","pass":"x"}}` + "\n"))
	f.Add([]byte("GET / HTTP/1.1\r\n\r\n"))
	d, _, stop := testkit.Deps()
	f.Cleanup(stop)
	s, _ := New(d)
	f.Fuzz(func(t *testing.T, b []byte) {
		wiretest.Script(t, s, b)
	})
}
