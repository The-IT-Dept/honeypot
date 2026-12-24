package config

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestNamesAndLogins(t *testing.T) {
	c, err := Parse([]byte("hostname: box-7\ndomain: example.lan\nwindows_domain: CORP\nbait: all\nlogins: {policy: any, reject_first: 2}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if n, a := c.Names(), c.Access(); n.Hostname != "box-7" || n.Domain != "example.lan" || n.WinDomain != "CORP" || !n.AllBait || !a.Any || a.RejectFirst != 2 {
		t.Errorf("%+v %+v", n, a)
	}
	if c, err := Parse(nil); err != nil || c.Access().Any || c.Names().AllBait {
		t.Errorf("%+v %v", c, err)
	}
	for _, bad := range []string{"hostname: a.b", "hostname: 'a b'", "hostname: -a", "domain: a..b", "windows_hostname: more-than-fifteen", "windows_domain: 'a\\b'", "bait: some", "logins: {policy: none}", "logins: {reject_first: -1}", "organisation: \"a\\nb\""} {
		field, _, _ := strings.Cut(bad, ":")
		if _, err := Parse([]byte(bad)); err == nil || !strings.Contains(err.Error(), field) {
			t.Errorf("%s: %v", bad, err)
		}
	}
}

func TestAgesAndAddresses(t *testing.T) {
	c, err := Parse([]byte("log: {max_age: 90d}\nignore: [198.51.100.7, 203.0.113.9/24]\npublic_ip: 203.0.113.10\npublic_ipv6: 2001:db8::1\n"))
	if err != nil {
		t.Fatal(err)
	}
	if time.Duration(c.Log.MaxAge) != 90*24*time.Hour || fmt.Sprint(c.Ignored) != "[198.51.100.7/32 203.0.113.0/24]" {
		t.Errorf("%v %v", c.Log.MaxAge, c.Ignored)
	}
	for _, bad := range []string{"log: {max_age: 5m}", "log: {max_age: -3d}", "log: {max_age: soon}", "log: {max_age: 99999999999999999999d}", "ignore: [example.com]", "public_ip: '2001:db8::1'", "public_ipv6: 203.0.113.10"} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("%s was taken", bad)
		}
	}
	if c, err := Parse([]byte("log: {max_age: 0}")); err != nil || c.Log.MaxAge != 0 {
		t.Errorf("%v %v", c, err)
	}
}

func FuzzAge(f *testing.F) {
	f.Add("90d")
	f.Add("36h")
	f.Fuzz(func(t *testing.T, s string) {
		var a Age
		if a.UnmarshalText([]byte(s)) == nil && a != 0 && a < Age(24*time.Hour) {
			t.Errorf("%q is %d", s, a)
		}
	})
}
