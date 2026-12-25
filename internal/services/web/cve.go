package web

import (
	"slices"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/httpx"
)

// numbers are the CVEs of the exploits that have one, by their name. Who reads the log looks for the one or the other,
// so that a request and the commands that came with it are tagged with both.
var numbers = map[string][]string{
	"phpunit": {"CVE-2017-9841"}, "thinkphp": {"CVE-2018-20062"}, "laravel-ignition": {"CVE-2021-3129"}, "wp-file-manager": {"CVE-2020-25213"},
	"wp2shell": {"CVE-2026-63030", "CVE-2026-60137"}, "wp-template-include": {"CVE-2026-87902"}, "essential-addons": {"CVE-2023-32243"}, "ninja-forms-uploads": {"CVE-2026-0740"}, "suretriggers": {"CVE-2025-3102"}, "user-registration": {"CVE-2026-1492"}, "sneeit": {"CVE-2025-6389"}, "post-smtp": {"CVE-2025-11833"},
	"rank-math": {"CVE-2020-11514"}, "rank-math-redirection": {"CVE-2020-11515"}, "bricks": {"CVE-2024-25600"}, "really-simple-security": {"CVE-2024-10924"}, "king-addons": {"CVE-2025-8489"},
	"react2shell": {"CVE-2025-55182"}, "next-middleware": {"CVE-2025-29927"}, "vite": {"CVE-2025-30208"}, "vite-external": {"CVE-2026-140097"},
	"spring-gateway": {"CVE-2022-22947"}, "spring4shell": {"CVE-2022-22965"}, "spring-function": {"CVE-2022-22963"}, "nacos": {"CVE-2021-29441"}, "solr": {"CVE-2019-17558"},
	"geoserver": {"CVE-2024-36401"}, "geoserver-xxe": {"CVE-2025-58360", "CVE-2026-120705"}, "geoserver-bypass": {"CVE-2026-129243"}, "f5-icontrol": {"CVE-2022-1388"}, "f5-tmui": {"CVE-2020-5902"}, "tomcat-put": {"CVE-2025-24813"}, "skywalking": {"CVE-2020-9483"}, "fortios": {"CVE-2022-40684"},
	"proxyshell": {"CVE-2021-34473", "CVE-2021-34523", "CVE-2021-31207"}, "proxylogon": {"CVE-2021-26855"}, "grafana-traversal": {"CVE-2021-43798"}, "tbk-dvr": {"CVE-2024-3721"}, "tp-link": {"CVE-2023-1389"},
	"gpon": {"CVE-2018-10561"}, "sap-netweaver": {"CVE-2025-31324"}, "sharepoint-toolpane": {"CVE-2025-53770"}, "cisco-ios-xe": {"CVE-2023-20198"}, "huawei-hg532": {"CVE-2017-17215"},
	"hikvision": {"CVE-2021-36260"}, "realtek-upnp": {"CVE-2014-8361"}, "zeroshell": {"CVE-2019-12725"}, "openfire": {"CVE-2023-32315"}, "screenconnect": {"CVE-2024-1709"}, "cacti": {"CVE-2022-46169"},
	"craft-cms": {"CVE-2025-32432", "CVE-2023-41892"}, "drupal": {"CVE-2018-7600"}, "drupal-jsonapi": {"CVE-2026-9082"}, "joomla": {"CVE-2023-23752"}, "joomla-jce": {"CVE-2026-48907"}, "livewire": {"CVE-2025-54068"},
	"ofbiz": {"CVE-2024-38856", "CVE-2023-51467"}, "teamcity": {"CVE-2024-27198", "CVE-2023-42793"}, "metabase": {"CVE-2023-38646"}, "metabase-token": {"CVE-2026-72898"}, "struts2": {"CVE-2017-5638"},
	"moveit": {"CVE-2023-34362"}, "php-cgi": {"CVE-2024-4577"}, "php2shell": {"CVE-2026-109618", "CVE-2026-109619"}, "weblogic": {"CVE-2017-10271"}, "dlink-hnap": {"CVE-2015-2051"}, "dlink-nas": {"CVE-2024-3273"}, "netgear-setup": {"CVE-2024-12847"}, "mvpower-jaws": {"CVE-2016-20016"},
	"confluence-ognl": {"CVE-2022-26134", "CVE-2023-22527"}, "apache-cgi": {"CVE-2021-41773"}, "telerik": {"CVE-2019-18935"}, "jboss": {"CVE-2017-12149"}, "four-faith": {"CVE-2024-12856"},
}

// tagged is a name with its numbers.
func tagged(name string) []string { return append([]string{name}, numbers[name]...) }

// known records that a request is the exploit of that name, for a program that sees it only once it has taken the
// request apart: it was not to be read in the text that came.
func (q *req) known(name string) {
	if slices.Contains(q.marks, name) {
		return
	}
	q.marks = append(q.marks, tagged(name)...)
	sess := httpx.Conn(q.r).Sess
	for _, t := range tagged(name) {
		sess.Tag(t)
	}
	sess.Log(event.Event{Kind: attack, Method: q.r.Method, Host: q.r.Host, Path: q.r.RequestURI, UserAgent: q.r.UserAgent(), Tags: tagged(name)})
}
