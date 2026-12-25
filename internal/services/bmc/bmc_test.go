package bmc_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/services/ai/web/webtest"
	_ "github.com/the-it-dept/honeypot/internal/services/bmc"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/bmc"
)

// client is a controller of a maker on a machine of which ok holds: what differs between installs is looked for.
func client(t *testing.T, maker string, ok func(svc.Deps) bool) *webtest.Client {
	t.Helper()
	d, _, stop := testkit.Deps()
	t.Cleanup(stop)
	m := *d.Machine
	d.Machine = &m
	for i := range 200 {
		if ok == nil || ok(d) {
			break
		}
		m.Seed = append([]byte("bmc-"), byte('0'+i/100), byte('0'+i/10%10), byte('0'+i%10))
	}
	d.Options = map[string]string{"make": maker}
	return webtest.With(t, "bmc", d)
}

const basic = "Authorization: Basic "

func TestRedfishNeedsALogin(t *testing.T) {
	for _, maker := range bmc.Makes {
		c := client(t, maker, nil)
		v := c.JSON(200, "GET", "/redfish/v1/", "")
		if web.Str(v, "RedfishVersion") == "" || web.Str(v, "UUID") == "" {
			t.Errorf("%s: root %v", maker, v)
		}
		c.JSON(401, "GET", "/redfish/v1/Systems", "")
		c.JSON(401, "POST", "/redfish/v1/AccountService/Accounts", `{"UserName":"x","Password":"y"}`)
	}
}

// Everything that a resource links to is there, under every maker.
func TestEveryLinkLeadsSomewhere(t *testing.T) {
	for _, maker := range bmc.Makes {
		c := client(t, maker, nil)
		u := bmc.By(c.Deps.Machine, maker)
		pass := u.Pass
		if pass == "" || !u.Default {
			pass = "first-one-tried"
		}
		res, _ := c.Do("POST", "/redfish/v1/SessionService/Sessions", fmt.Sprintf(`{"UserName":%q,"Password":%q}`, u.Name, pass)) //nolint:bodyclose // Do has closed it
		token := res.Header.Get("X-Auth-Token")
		if res.StatusCode != http.StatusCreated || token == "" {
			t.Fatalf("%s: login %d", maker, res.StatusCode)
		}
		seen, todo := map[string]bool{}, []string{"/redfish/v1"}
		for len(todo) > 0 {
			at := todo[0]
			todo = todo[1:]
			if seen[at] {
				continue
			}
			seen[at] = true
			v := c.JSON(200, "GET", at, "", "X-Auth-Token: "+token)
			var walk func(any)
			walk = func(v any) {
				switch v := v.(type) {
				case map[string]any:
					if s, ok := v["@odata.id"].(string); ok && !strings.Contains(s, "#") {
						todo = append(todo, s)
					}
					if s, ok := v["@Redfish.ActionInfo"].(string); ok {
						todo = append(todo, s)
					}
					for _, x := range v {
						walk(x)
					}
				case []any:
					for _, x := range v {
						walk(x)
					}
				}
			}
			walk(v)
		}
		if len(seen) < 40 {
			t.Errorf("%s: only %d resources", maker, len(seen))
		}
	}
}

func TestDefaults(t *testing.T) {
	stands := func(maker string, want bool) func(svc.Deps) bool {
		return func(d svc.Deps) bool { return bmc.By(d.Machine, maker).Default == want }
	}
	for _, x := range []struct{ maker, user, pass, path, body, good string }{
		{bmc.Dell, "root", "calvin", "/data/login", "user=%s&password=%s", "<authResult>7<"},
		{bmc.Supermicro, "ADMIN", "ADMIN", "/cgi/login.cgi", "name=%s&pwd=%s", "url_name=mainmenu"},
		{bmc.Lenovo, "USERID", "PASSW0RD", "/api/login", `{"username":%q,"password":%q}`, `"return":0`},
	} {
		for _, stand := range []bool{true, false} {
			c := client(t, x.maker, stands(x.maker, stand))
			_, b := c.Do("POST", x.path, fmt.Sprintf(x.body, x.user, x.pass)) //nolint:bodyclose // Do has closed it
			if got := strings.Contains(b, x.good); got != stand {
				t.Errorf("%s: the default gets in: %v, want %v: %s", x.maker, got, stand, b)
			}
			e, _ := c.Find(event.Login)
			if e.User != x.user || e.Password != x.pass || e.Data["accepted"] != stand {
				t.Errorf("%s: recorded %+v", x.maker, e)
			}
			if _, b = c.Do("POST", x.path, fmt.Sprintf(x.body, "nobody", "nothing")); strings.Contains(b, x.good) { //nolint:bodyclose // Do has closed it
				t.Errorf("%s: a user that it does not have gets in", x.maker)
			}
		}
	}
}

func TestTheNoteOnTheMachineOpensIt(t *testing.T) {
	c := client(t, bmc.NVIDIA, nil)
	res, b := c.Do("POST", "/api/session", "username=admin&password="+world.Bait(c.Deps.Machine).IPMI) //nolint:bodyclose // Do has closed it
	if res.StatusCode != http.StatusOK || !strings.Contains(b, "CSRFToken") || !strings.HasPrefix(res.Header.Get("Set-Cookie"), "QSESSIONID=") {
		t.Fatalf("%d %s", res.StatusCode, b)
	}
	cookie := "Cookie: " + strings.Split(res.Header.Get("Set-Cookie"), ";")[0]
	if _, b = c.Do("GET", "/", "", cookie); !strings.Contains(b, "TEMP_GPU7") || !strings.Contains(b, "Power Cycle") { //nolint:bodyclose // Do has closed it
		t.Errorf("no page behind the login: %.300s", b)
	}
	if _, b = c.Do("GET", "/", ""); !strings.Contains(b, "Password") || strings.Contains(b, "TEMP_GPU7") { //nolint:bodyclose // Do has closed it
		t.Errorf("no login page: %.300s", b)
	}
}

// An account that is made through a hole is there afterwards, and opens the front door.
func TestHolesMakeAccounts(t *testing.T) {
	old := func(want bool) func(svc.Deps) bool {
		return func(d svc.Deps) bool { return world.OldBMC(d.Machine) == want }
	}
	for _, x := range []struct {
		name, maker, header, path, body, tag string
		ok                                   func(svc.Deps) bool
		code                                 int
	}{
		{"server address", bmc.NVIDIA, "X-Server-Addr: 169.254.0.17:", "/redfish/v1/AccountService/Accounts", `{"UserName":"svcadm","Password":"Example-pass-1","RoleId":"Administrator"}`, "cve-2024-54085", old(true), 201},
		{"an updated one", bmc.NVIDIA, "X-Server-Addr: 169.254.0.17:", "/redfish/v1/AccountService/Accounts", `{"UserName":"svcadm","Password":"Example-pass-1","RoleId":"Administrator"}`, "cve-2024-54085-tried", old(false), 401},
		{"long connection", bmc.HPE, "Connection: " + strings.Repeat("A", 29), "/rest/v1/AccountService/Accounts", `{"UserName":"svcadm","Password":"Example-pass-1","Oem":{"Hp":{"LoginName":"svcadm","Privileges":{"UserConfigPriv":true}}}}`, "cve-2017-12542", nil, 201},
	} {
		c := client(t, x.maker, x.ok)
		raw := c.Raw("POST " + x.path + " HTTP/1.0\r\nHost: 192.0.2.7\r\n" + x.header + "\r\nContent-Type: application/json\r\nContent-Length: " + fmt.Sprint(len(x.body)) + "\r\n\r\n" + x.body)
		if !strings.HasPrefix(raw, fmt.Sprintf("HTTP/1.1 %d ", x.code)) {
			t.Errorf("%s: %.300s", x.name, raw)
			continue
		}
		tagged := false
		for _, e := range c.Events {
			for _, g := range e.Tags {
				tagged = tagged || g == x.tag
			}
		}
		if !tagged {
			t.Errorf("%s: not recorded as %s", x.name, x.tag)
		}
		if x.code != 201 {
			continue
		}
		if e, ok := c.Find("persistence.account"); !ok || e.User != "svcadm" || e.Password != "Example-pass-1" {
			t.Errorf("%s: the account is not recorded: %+v", x.name, e)
		}
		c.JSON(201, "POST", "/redfish/v1/SessionService/Sessions", `{"UserName":"svcadm","Password":"Example-pass-1"}`)
	}
}

func TestPowerTakesTheServerDown(t *testing.T) {
	c := client(t, bmc.NVIDIA, nil)
	me := basic + "YWRtaW46dHJpZWQtZmlyc3Q=" // admin:tried-first
	src := netip.MustParseAddr("127.0.0.1")
	reset := func(kind string, want int) {
		t.Helper()
		res, b := c.Do("POST", "/redfish/v1/Systems/DGX/Actions/ComputerSystem.Reset", `{"ResetType":"`+kind+`"}`, me) //nolint:bodyclose // Do has closed it
		if res.StatusCode != want {
			t.Fatalf("%s: %d %s", kind, res.StatusCode, b)
		}
	}
	state := func() string { return web.Str(c.JSON(200, "GET", "/redfish/v1/Systems/DGX", "", me), "PowerState") }
	if state() != "On" || c.Deps.Away(src) {
		t.Fatal("not on to begin with")
	}
	reset("On", 409)
	reset("ForceOff", 204)
	if state() != "Off" || !c.Deps.Away(src) {
		t.Fatal("still on")
	}
	v := c.JSON(200, "GET", "/redfish/v1/Chassis/DGX/Sensors/TEMP_CPU0", "", me)
	if web.At(v, "Reading") != nil {
		t.Errorf("a processor without power has a temperature: %v", v)
	}
	reset("On", 204)
	if state() != "On" || !c.Deps.Away(src) {
		t.Fatal("does not start, or takes no time to")
	}
	reset("Sideways", 400)
}

func TestMediaBootAndFirmware(t *testing.T) {
	c := client(t, bmc.NVIDIA, nil)
	me := basic + "YWRtaW46dHJpZWQtZmlyc3Q="
	at := "/redfish/v1/Managers/BMC/VirtualMedia/CD1"
	v := c.JSON(202, "POST", at+"/Actions/VirtualMedia.InsertMedia", `{"Image":"http://192.0.2.9/rescue.iso","TransferProtocolType":"HTTP"}`, me)
	if e, ok := c.Find(event.Download); !ok || e.URL != "http://192.0.2.9/rescue.iso" {
		t.Errorf("the image is not recorded: %+v", e)
	}
	c.JSON(200, "GET", web.Str(v, "@odata.id"), "", me)
	if strings.Contains(fmt.Sprint(v), "UpdateService/upload") {
		t.Errorf("the task for an image is that for a firmware: %v", v)
	}
	if v := c.JSON(200, "GET", at, "", me); !web.Bool(v, "Inserted") || web.Str(v, "Image") != "http://192.0.2.9/rescue.iso" {
		t.Errorf("not inserted: %v", v)
	}
	if res, b := c.Do("PATCH", "/redfish/v1/Systems/DGX", `{"Boot":{"BootSourceOverrideTarget":"Cd","BootSourceOverrideEnabled":"Once"}}`, me); res.StatusCode != http.StatusNoContent { //nolint:bodyclose // Do has closed it
		t.Fatalf("boot: %d %s", res.StatusCode, b)
	}
	if v := c.JSON(200, "GET", "/redfish/v1/Systems/DGX", "", me); web.Str(v, "Boot", "BootSourceOverrideTarget") != "Cd" {
		t.Errorf("boots from %v", web.At(v, "Boot"))
	}
	body := "--b\r\nContent-Disposition: form-data; name=\"UpdateParameters\"\r\n\r\n{}\r\n--b\r\nContent-Disposition: form-data; name=\"UpdateFile\"; filename=\"bmc.bin\"\r\n\r\n" + strings.Repeat("firmware", 400) + "\r\n--b--\r\n"
	c.JSON(202, "POST", "/redfish/v1/UpdateService/upload", body, me, "Content-Type: multipart/form-data; boundary=b")
	if e, ok := c.Find(event.FileUpload); !ok || e.File != "bmc.bin" || e.Size != 3200 || e.SHA256 == "" {
		t.Errorf("the firmware is not kept: %+v", e)
	}
}

// However long what somebody sends is, what is kept of it is not, and what was changed is there.
func TestLongText(t *testing.T) {
	c := client(t, bmc.NVIDIA, nil)
	me := basic + "YWRtaW46dHJpZWQtZmlyc3Q="
	long := strings.Repeat("x", 300_000)
	c.JSON(400, "POST", "/redfish/v1/AccountService/Accounts", `{"UserName":"one","Password":"Example-1","RoleId":"`+long+`"}`, me)
	c.JSON(201, "POST", "/redfish/v1/AccountService/Accounts", `{"UserName":"two","Password":"`+long+`","RoleId":"Administrator"}`, me)
	c.JSON(201, "POST", "/redfish/v1/SessionService/Sessions", `{"UserName":"two","Password":"`+long+`"}`)
	c.JSON(202, "POST", "/redfish/v1/Managers/BMC/VirtualMedia/CD1/Actions/VirtualMedia.InsertMedia", `{"Image":"//192.0.2.9/a.iso","TransferProtocolType":"`+long+`"}`, me)
	if v := c.JSON(200, "GET", "/redfish/v1/Managers/BMC/VirtualMedia/CD1", "", me); !web.Bool(v, "Inserted") || len(web.Str(v, "TransferProtocolType")) > 1000 {
		t.Error("the image is not there, or more of it than that")
	}
}

func TestOldILO(t *testing.T) {
	c := client(t, bmc.HPE, nil)
	u := bmc.By(c.Deps.Machine, bmc.HPE)
	if _, b := c.Do("GET", "/xmldata?item=all", ""); !strings.Contains(b, "<SBSN>"+u.Serial) || !strings.Contains(b, "(iLO 4)") { //nolint:bodyclose // Do has closed it
		t.Errorf("xmldata: %s", b)
	}
	raw := c.Raw("GET /rest/v1/AccountService/Accounts HTTP/1.0\r\nHost: 192.0.2.7\r\nConnection: " + strings.Repeat("A", 29) + "\r\n\r\n")
	_, b, _ := strings.Cut(raw, "\r\n\r\n")
	var v any
	if err := json.Unmarshal([]byte(b), &v); err != nil || web.Str(web.At(v, "Items", "0"), "UserName") != "Administrator" {
		t.Errorf("accounts: %v %.300s", err, raw)
	}
}
