package bmc

import (
	"fmt"
	"html"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/world/bmc"
)

// look is what a maker's pages look like, as far as one needs to know them again.
type look struct {
	title, heading, colour string
	// send is the script that logs in, with the name and the password in u and p. It leads to next.
	send, next string
}

var looks = map[string]look{
	bmc.NVIDIA:     {"MegaRAC SP-X", "", "#76b900", `fetch("/api/session",{method:"POST",headers:{"Content-Type":"application/x-www-form-urlencoded"},body:"username="+encodeURIComponent(u)+"&password="+encodeURIComponent(p)}).then(r=>r.ok)`, "/"},
	bmc.Dell:       {"Integrated Dell Remote Access Controller 8", "Integrated Remote Access Controller 8", "#0085c3", `fetch("/data/login",{method:"POST",headers:{"Content-Type":"application/x-www-form-urlencoded"},body:"user="+encodeURIComponent(u)+"&password="+encodeURIComponent(p)}).then(r=>r.text()).then(t=>/<authResult>[07]</.test(t))`, "/index.html"},
	bmc.HPE:        {"iLO 4", "Integrated Lights-Out", "#01a982", `fetch("/json/login_session",{method:"POST",body:JSON.stringify({method:"login",user_login:u,password:p})}).then(r=>r.ok)`, "/index.html"},
	bmc.Lenovo:     {"XClarity Controller", "XClarity Controller", "#e2231a", `fetch("/api/login",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({username:u,password:p})}).then(r=>r.ok)`, "/"},
	bmc.Supermicro: {"Supermicro BMC Login", "", "#1a4f9c", "", ""},
}

// lateLook is that of an iDRAC 9.
var lateLook = look{"iDRAC9", "Integrated Dell Remote Access Controller 9", "#0076ce", `fetch("/sysmgmt/2015/bmc/session",{method:"POST",headers:{user:'"'+u+'"',password:'"'+p+'"'}}).then(r=>r.ok)`, "/restgui/index.html"}

// front is the page for people: the login, or what there is to see and do behind it. The real ones are megabytes of
// script that are not ours to pass on, and these are named anew on every install, so that they are no mark of one.
func (r *request) front() {
	k := looks[r.h.u.Make]
	if r.h.u.Late() {
		k = lateLook
	}
	class := func(s string) string {
		return "abcdefghij"[len(s)%10:len(s)%10+1] + r.M.Seed.Hex(r.h.u.Site("css/"+s), 6)
	}
	px := func(s string, from, n int) int { return from + r.M.Seed.Int(r.h.u.Site("px/"+s), n) }
	style := fmt.Sprintf(`body{margin:0;font:%dpx Arial,sans-serif;color:#333;background:#f%df%df%d}.%s{background:%s;color:#fff;padding:%dpx %dpx}.%s{width:%dpx;margin:%dpx auto;padding:%dpx;background:#fff;border:1px solid #ccc}.%s{padding:%dpx %dpx}table{border-collapse:collapse}td,th{border-bottom:1px solid #ddd;padding:%dpx %dpx;text-align:left}`,
		px("font", 12, 3), px("a", 3, 6), px("b", 3, 6), px("c", 3, 6), class("bar"), k.colour, px("bar", 8, 9), px("bar2", 14, 12), class("box"), px("box", 280, 90), px("top", 90, 70), px("pad", 18, 16), class("main"), px("main", 12, 12), px("main2", 14, 14), px("cell", 4, 4), px("cell2", 8, 7))
	style += fmt.Sprintf(`.%s input{box-sizing:border-box;width:100%%;margin-top:%dpx;padding:%dpx;font:inherit;border:1px solid #bbb;border-radius:%dpx}.%[1]s input[type=submit]{background:%[5]s;border:0;color:#fff;cursor:pointer}`,
		class("box"), px("in", 3, 4), px("in2", 6, 5), px("round", 0, 5), k.colour)
	page := func(title, body string) {
		r.HTML(200, "<!DOCTYPE html>\n<html>\n<head>\n<meta charset=\"utf-8\">\n<title>"+html.EscapeString(title)+"</title>\n<style>"+style+"</style>\n</head>\n<body>\n"+body+"\n</body>\n</html>\n")
	}
	heading := k.heading
	if heading == "" {
		heading = r.h.u.Model
	}
	bar := `<div class="` + class("bar") + `">` + html.EscapeString(heading) + "</div>"
	if !r.knows() {
		form := `<form class="` + class("box") + `" id="` + class("form") + `" onsubmit="` + class("go") + `(event)"><p>Username<br><input name="name" autocomplete="username"></p><p>Password<br><input name="pwd" type="password"></p><p><input type="submit" value="Sign me in"></p><p id="` + class("bad") + `"></p></form>`
		script := fmt.Sprintf("\n<script>\nfunction %s(e){e.preventDefault();var f=e.target,u=f.name.value,p=f.pwd.value;%s.then(ok=>{if(ok)location=%q;else document.getElementById(%q).textContent=\"Invalid username or password\"})}\n</script>", class("go"), k.send, k.next, class("bad"))
		if k.send == "" { // a form as in the old days; the page reads its values by the names that it has in the markup
			form = `<form class="` + class("box") + `" name="form1" action="/cgi/login.cgi" method="post"><p>Username<br><input name="name" maxlength="64"></p><p>Password<br><input name="pwd" type="password" maxlength="64"></p><p><input type="submit" value="login"></p></form>`
			script = ""
		} else {
			script = strings.NewReplacer("f.name.value", `f.elements.name.value`).Replace(script)
		}
		page(k.title, bar+form+script)
		return
	}
	var b strings.Builder
	b.WriteString(bar + `<div class="` + class("main") + `">`)
	table := func(title string, heads []string, rows [][]string) {
		b.WriteString("<h3>" + title + "</h3><table><tr>")
		for _, h := range heads {
			b.WriteString("<th>" + h + "</th>")
		}
		b.WriteString("</tr>")
		for _, l := range rows {
			b.WriteString("<tr>")
			for _, c := range l {
				b.WriteString("<td>" + html.EscapeString(c) + "</td>")
			}
			b.WriteString("</tr>")
		}
		b.WriteString("</table>")
	}
	u, d := r.h.u, r.h.dia
	power := map[bool]string{true: "On", false: "Off"}[r.c.Powered()]
	table("System", nil, [][]string{{"Host name", u.Host}, {"Model", u.Model}, {"Serial number", u.Serial}, {"UUID", u.UUID}, {"BIOS version", u.BIOS}, {"BMC firmware", u.Firmware}, {"BMC address", u.Addr.String()}, {"Host address", u.Server.String()}, {"Power", power}})
	call := class("do")
	button := func(label, path, body string) {
		fmt.Fprintf(&b, `<button onclick='%s("POST","%s",%s)'>%s</button> `, call, root+path, html.EscapeString(body), label)
	}
	b.WriteString("<h3>Power Control</h3>")
	for _, x := range [][2]string{{"Power On", "On"}, {"Power Off", "ForceOff"}, {"Power Cycle", "PowerCycle"}, {"Hard Reset", "ForceRestart"}, {"ACPI Shutdown", "GracefulShutdown"}} {
		button(x[0], "/Systems/"+d.system+"/Actions/ComputerSystem.Reset", `{"ResetType":"`+x[1]+`"}`)
	}
	var rows [][]string
	for _, s := range r.c.Sensors(r.Now) {
		v := fmt.Sprintf("%.0f %s", s.Value, s.Unit())
		if s.Dead {
			v = "NA"
		}
		rows = append(rows, []string{s.Name, v, "Normal"})
	}
	table("Sensor", []string{"Name", "Reading", "Status"}, rows)
	rows = nil
	for _, x := range r.c.State().Users {
		rows = append(rows, []string{fmt.Sprint(x.ID), x.Name, x.Role, map[bool]string{true: "Disabled", false: "Enabled"}[x.Off]})
	}
	table("User Management", []string{"ID", "User Name", "Privilege", "Access"}, rows)
	form := func(title, path, fixed string, fields ...string) {
		id := class(title)
		b.WriteString("<h3>" + title + `</h3><form id="` + id + `" onsubmit='event.preventDefault();` + call + `("POST","` + root + path + `",Object.assign(` + fixed + `,Object.fromEntries(new FormData(this))))'>`)
		for _, f := range fields {
			kind := "text"
			if f == "Password" {
				kind = "password"
			}
			b.WriteString(f + ` <input name="` + f + `" type="` + kind + `"> `)
		}
		b.WriteString(`<input type="submit" value="Save"></form>`)
	}
	form("Add User", "/AccountService/Accounts", `{"RoleId":"Administrator","Enabled":true}`, "UserName", "Password")
	slot := r.h.slots()[len(r.h.slots())-1]
	form("Virtual Media", "/Managers/"+d.manager+"/VirtualMedia/"+slot+"/Actions/VirtualMedia.InsertMedia", `{"Inserted":true}`, "Image", "UserName", "Password")
	rows = nil
	for k, m := range r.c.State().Media {
		rows = append(rows, []string{k, m.Image, "Connected"})
	}
	if rows != nil {
		table("Mounted Images", []string{"Device", "Image", "Status"}, rows)
	}
	fmt.Fprintf(&b, `<h3>Firmware Update</h3><input type="file" onchange='fetch("%s/UpdateService/upload",{method:"POST",body:(f=>{f.append("UpdateFile",this.files[0]);return f})(new FormData())}).then(r=>r.json()).then(j=>alert(j.TaskState||"Error"))'>`, root)
	rows = nil
	for _, e := range r.c.Log() {
		rows = append(rows, []string{fmt.Sprint(e.ID), time.Unix(e.At, 0).UTC().Format("01/02/2006 15:04:05"), e.Sensor, e.Text})
	}
	table("System Event Log", []string{"ID", "Time Stamp", "Sensor Name", "Description"}, rows)
	fmt.Fprintf(&b, "</div>\n<script>\nfunction %s(m,p,b){fetch(p,{method:m,headers:{\"Content-Type\":\"application/json\"},body:JSON.stringify(b)}).then(r=>{if(!r.ok)return r.json().then(j=>alert(j.error.message));setTimeout(()=>location.reload(),900)})}\n</script>", call)
	page(k.title, b.String())
}
