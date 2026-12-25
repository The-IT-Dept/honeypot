package eapi

import (
	"bytes"
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	_ "github.com/the-it-dept/honeypot/internal/cmds/sys"
	_ "github.com/the-it-dept/honeypot/internal/services/bmc"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/world/bmc"
	"github.com/the-it-dept/honeypot/internal/world/eos"
)

func TestFromTheMachine(t *testing.T) {
	d, mem, stop := testkit.Deps()
	defer stop()
	w := eos.All(d.Machine)[0]
	pass := "admin"
	if !w.Default {
		pass = "Example-1"
	}
	sess := svc.NewSession(d.Bus, "ssh", netip.MustParseAddrPort("198.51.100.7:40000"), 22)
	run := func(l string, want ...string) {
		t.Helper()
		var out bytes.Buffer
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		shell.New(shell.Options{Deps: d, Sess: sess, User: "root", Stdin: strings.NewReader(""), Stdout: &out, Stderr: &out}).Run(ctx, l)
		for _, x := range want {
			if !strings.Contains(out.String(), x) {
				t.Errorf("%s: no %q in\n%.3000s", l, x, out.String())
			}
		}
	}
	ssh := "sshpass -p " + pass + " ssh -o StrictHostKeyChecking=no admin@" + w.Name + " "
	run("apt-get install -y sshpass")
	run("ping -c 1 "+w.Name, "1 received", "ttl=63")
	run("traceroute -n "+w.Name, " 1  "+d.Machine.Gateway.String()+" ", " 2  "+w.Addr.String()+" ")
	run("apt-get install -y nmap >/dev/null; nmap -sn "+w.Addr.String()+"/24", "("+w.Addr.String()+")", "("+bmc.All(d.Machine)[0].Addr.String()+")", "hosts up)")
	run("nmap "+w.Addr.String(), "Nmap scan report for "+w.Name+"."+d.Machine.Domain+" (")
	run("nmap "+w.Name, "443/tcp   open  https", "Not shown: 998 closed", "(1 host up)")
	run(ssh+"'show version'", w.Model, w.Serial)
	run(ssh+"'enable'; "+ssh+"'show running-config'", "privileged mode required")
	api := func(cmds, format string) string {
		return `curl -sk -u admin:` + pass + ` https://` + w.Name + `/command-api -d '{"jsonrpc":"2.0","method":"runCmds","params":{"version":1,"cmds":[` + cmds + `],"format":"` + format + `"},"id":"1"}'`
	}
	run(api(`"show version"`, "json"), `"modelName": "`+w.Model, `"id": "1"`)
	run(api(`"enable","configure","username helper privilege 15 role network-admin secret Example-2","end","show running-config"`, "text"), "username helper privilege 15 role network-admin secret sha512 $6$", "hostname "+w.Name)
	run("sshpass -p Example-2 ssh helper@"+w.Name+" 'show ip arp | include "+d.Machine.PrivateIP.String()+"'", "Vlan100")
	run(strings.Replace(api(`"show hostname"`, "json"), `"id":"1"`, `"id":7`, 1), `"id": 7, "result"`)
	run("curl -ski https://"+w.Name+"/", "301 Moved", "Location: https://"+w.Name+"/explorer.html", "Content-Type: text/html\r\n")
	run(api(`"show nonsense"`, "json"), "invalid command")
	run(api(`"show inventory"`, "json"), "unconverted command")
	run(api(`"show lldp neighbors"`, "json"), d.Machine.Hostname)
	for _, u := range bmc.All(d.Machine)[:7] {
		run("curl -sk https://"+u.Host+"-bmc/redfish/v1/", "ServiceRoot")
		run("curl -s -i http://"+u.Addr.String()+"/", "https://"+u.Addr.String())
	}
	stop()
	made := false
	for _, e := range mem.Events() {
		made = made || e.Kind == "persistence.account" && e.User == "helper" && e.Password == "Example-2"
	}
	if !made {
		t.Error("the new account was not recorded")
	}
}
