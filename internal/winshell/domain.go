package winshell

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
)

// The Windows machine is a member of a domain, and attackers who find that nobody answers for it lose interest. So there
// is a small one: a controller, a few people, and the groups that every domain has. It only exists in what these
// commands print.

func init() {
	maps.Copy(programs, map[string]program{"nltest": nlTest})
}

// controller is the domain's: its name, and an address that nothing else on the network has.
func controller(m *identity.Machine) (name string, a netip.Addr) {
	b := m.WinIP.As4()
	b[3] = byte(200 + m.Seed.Int("win/dc/ip", 50)) //nolint:gosec // below 250
	return m.Seed.Pick("win/dc", "DC01", "DC1", "DC-01", "AD01", "ADDC01", m.WinDomain+"-DC01", m.WinDomain+"DC1"), netip.AddrFrom4(b)
}

func isController(m *identity.Machine, name string) bool {
	dc, _ := controller(m)
	return strings.EqualFold(name, dc) || strings.EqualFold(name, dc+"."+Domain(m)) || strings.EqualFold(name, Domain(m))
}

// domainUsers are the accounts, whose people are the ones that the other machine knows.
func domainUsers(m *identity.Machine) []account {
	at := installed(m).Add(-400 * 24 * time.Hour)
	l := []account{{name: "Administrator", rid: 500, comment: "Built-in account for administering the computer/domain", set: at}, {name: "Guest", rid: 501, comment: "Built-in account for guest access to the computer/domain", disabled: true},
		{name: "krbtgt", rid: 502, comment: "Key Distribution Center Service Account", disabled: true, set: at}}
	for i, p := range m.Story.People[:min(len(m.Story.People), 11)] {
		l = append(l, account{name: p.Login, full: p.Name(), rid: 1104 + 3*i, set: at.Add(time.Duration(m.Seed.Int("win/dom/"+p.Login, 380*24)) * time.Hour)})
	}
	return append(l, account{name: m.Seed.Pick("win/dom/backup", "svc_backup", "svc-backup", "backupsvc"), full: "Backup Service", rid: 1160, set: at}, account{name: m.Seed.Pick("win/dom/sql", "svc_sql", "svc-sql", "sqlsvc"), full: "SQL Service", rid: 1161, set: at})
}

// domainGroup is a group of the domain with its members.
type domainGroup struct {
	name, comment string
	members       []string
}

func groupsOf(m *identity.Machine) []domainGroup {
	u := domainUsers(m)
	names := func(l []account) (out []string) {
		for _, a := range l {
			if !strings.EqualFold(a.name, "Guest") {
				out = append(out, a.name)
			}
		}
		return out
	}
	dc, _ := controller(m)
	backup := u[len(u)-2].name
	return []domainGroup{{"Cloneable Domain Controllers", "Members of this group that are domain controllers may be cloned.", nil}, {"DnsUpdateProxy", "DNS clients who are permitted to perform dynamic updates on behalf of some other clients (such as DHCP servers).", nil},
		{"Domain Admins", "Designated administrators of the domain", []string{"Administrator", u[3].name, backup}}, {"Domain Computers", "All workstations and servers joined to the domain", []string{m.WinHostname + "$"}},
		{"Domain Controllers", "All domain controllers in the domain", []string{dc + "$"}}, {"Domain Guests", "All domain guests", []string{"Guest"}}, {"Domain Users", "All domain users", names(u)},
		{"Enterprise Admins", "Designated administrators of the enterprise", []string{"Administrator"}}, {"Enterprise Key Admins", "Members of this group can perform administrative actions on key objects within the forest.", nil},
		{"Enterprise Read-only Domain Controllers", "Members of this group are Read-Only Domain Controllers in the enterprise", nil}, {"Group Policy Creator Owners", "Members in this group can modify group policy for the domain", []string{"Administrator"}},
		{"Key Admins", "Members of this group can perform administrative actions on key objects within the domain.", nil}, {"Protected Users", "Members of this group are afforded additional protections against authentication security threats.", nil},
		{"Read-only Domain Controllers", "Members of this group are Read-Only Domain Controllers in the domain", nil}, {"Schema Admins", "Designated administrators of the schema", []string{"Administrator"}}}
}

// columns prints names three to a line.
func (c *call) columns(l []string) {
	for i, n := range l {
		c.print(fmt.Sprintf("%-25s", n))
		if i%3 == 2 || i == len(l)-1 {
			c.print("\n")
		}
	}
}

const netRule = "-------------------------------------------------------------------------------\n"

// atController says who will answer, as every "net … /domain" does first.
func (c *call) atController() {
	c.print("The request will be processed at a domain controller for domain " + Domain(c.m) + ".\n\n")
	c.b.sleep(120 * time.Millisecond)
	c.sess.Tag("domain-discovery")
}

// netDomainGroup is "net group … /domain".
func (c *call) netDomainGroup(a []string, change bool) int {
	c.atController()
	groups := groupsOf(c.m)
	if len(a) == 0 {
		dc, _ := controller(c.m)
		c.print("\nGroup Accounts for \\\\" + dc + "." + Domain(c.m) + "\n\n" + netRule)
		for _, g := range groups {
			c.print("*" + g.name + "\n")
		}
		c.print(netDone)
		return 0
	}
	i := slices.IndexFunc(groups, func(g domainGroup) bool { return strings.EqualFold(g.name, a[0]) })
	switch {
	case i < 0:
		return c.netError2(2220, "The group name could not be found.")
	case change:
		c.log(event.Event{Kind: "group.member", Command: strings.TrimSpace(c.raw), Data: map[string]any{"group": groups[i].name, "domain": true}})
		return c.netError(5, "Access is denied.")
	}
	c.print("Group name     " + groups[i].name + "\nComment        " + groups[i].comment + "\n\nMembers\n\n" + netRule)
	c.columns(groups[i].members)
	c.print(netDone)
	return 0
}

// netDomainUser is "net user … /domain".
func (c *call) netDomainUser(a []string, change bool) int {
	c.atController()
	users := domainUsers(c.m)
	if len(a) == 0 {
		dc, _ := controller(c.m)
		c.print("\nUser accounts for \\\\" + dc + "." + Domain(c.m) + "\n\n" + netRule)
		var names []string
		for _, u := range users {
			names = append(names, u.name)
		}
		slices.SortFunc(names, func(a, b string) int { return strings.Compare(strings.ToLower(a), strings.ToLower(b)) })
		c.columns(names)
		c.print(netDone)
		return 0
	}
	i := slices.IndexFunc(users, func(u account) bool { return strings.EqualFold(u.name, a[0]) })
	switch {
	case change || len(a) > 1:
		c.log(event.Event{Kind: "account.password", User: a[0], Password: strings.Join(a[1:], " "), Data: map[string]any{"domain": true}})
		return c.netError(5, "Access is denied.")
	case i < 0:
		return c.netError2(2221, "The user name could not be found.")
	}
	var groups []string
	for _, g := range groupsOf(c.m) {
		if slices.Contains(g.members, users[i].name) {
			groups = append(groups, "*"+g.name)
		}
	}
	c.userCard(&users[i], nil, groups)
	c.print(netDone)
	return 0
}

// netView is the machines that "net view" finds.
func (c *call) netView() int {
	dc, _ := controller(c.m)
	l := []string{dc, strings.ToUpper(c.m.WinHostname)}
	slices.Sort(l)
	c.b.sleep(900 * time.Millisecond)
	c.sess.Tag("domain-discovery")
	c.print("Server Name            Remark\n\n" + netRule)
	for _, n := range l {
		c.print(fmt.Sprintf("%-22s\n", `\\`+n))
	}
	c.print(netDone)
	return 0
}

func nlTest(c *call) int {
	sw, _ := flags(c.args)
	dom, short := Domain(c.m), c.m.WinDomain
	dc, ip := controller(c.m)
	full := dc + "." + dom
	const done = "The command completed successfully\n"
	c.b.sleep(150 * time.Millisecond)
	c.sess.Tag("domain-discovery")
	ours := func(k string) (known, ok bool) {
		v, ok := sw[k]
		return v == "" || strings.EqualFold(v, dom) || strings.EqualFold(v, short), ok
	}
	for _, k := range []string{"dclist", "dsgetdc", "sc_query", "sc_verify", "dsgetsite", "domain_trusts", "trusted_domains", "parentdomain", "dnsgetdc"} {
		known, asked := ours(k)
		if !asked {
			continue
		}
		if !known && k == "dclist" {
			return c.fail("Cannot find DC to get DC list from.Status = 1355 0x54b ERROR_NO_SUCH_DOMAIN\n" + done)
		}
		if !known && k != "domain_trusts" {
			return c.fail("Getting DC name failed: Status = 1355 0x54b ERROR_NO_SUCH_DOMAIN\n")
		}
		switch k {
		case "dclist":
			c.print("Get list of DCs in domain '" + dom + "' from '\\\\" + full + "'.\n    " + full + " [PDC]  [DS] Site: Default-First-Site-Name\n")
		case "dsgetdc", "dnsgetdc":
			c.print("           DC: \\\\" + full + "\n      Address: \\\\" + ip.String() + "\n     Dom Guid: " + c.m.Seed.UUID("win/domain/guid") + "\n     Dom Name: " + dom + "\n  Forest Name: " + dom + "\n Dc Site Name: Default-First-Site-Name\nOur Site Name: Default-First-Site-Name\n" +
				"        Flags: PDC GC DS LDAP KDC TIMESERV GTIMESERV WRITABLE DNS_DC DNS_DOMAIN DNS_FOREST CLOSE_SITE FULL_SECRET WS DS_8 DS_9 DS_10\n")
		case "sc_query", "sc_verify":
			c.print("Flags: 30 HAS_IP  HAS_TIMESERV \nTrusted DC Name \\\\" + full + " \nTrusted DC Connection Status Status = 0 0x0 NERR_Success\n")
		case "dsgetsite":
			c.print("Default-First-Site-Name\n")
		case "domain_trusts", "trusted_domains":
			c.print("List of domain trusts:\n    0: " + short + " " + dom + " (NT 5) (Forest Tree Root) (Primary Domain) (Native)\n")
		case "parentdomain":
			return c.fail("Getting parent domain failed: Status = 1355 0x54b ERROR_NO_SUCH_DOMAIN\n")
		}
		c.print(done)
		return 0
	}
	return c.fail("Usage: nltest [/OPTIONS]\n\n\n    /SERVER:<ServerName> - Specify <ServerName>\n\n    /QUERY - Query <ServerName> netlogon service\n    /DCLIST:<DomainName> - Get list of DC's for <DomainName>\n    /DSGETDC:<DomainName> - Call DsGetDcName\n    /DOMAIN_TRUSTS - Query domain trusts on <ServerName>\n")
}
