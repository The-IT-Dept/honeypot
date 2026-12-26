package story

import (
	"fmt"
	"slices"
	"strings"
)

// Release is a version that was really published, with the commit of its tag in the project's repository.
type Release struct{ Version, Commit string }

// releases are versions an install may run, by product. Where the product is bait for a known hole, all of them have it:
// Grafana 8 reads files (CVE-2021-43798), and so does Jenkins up to 2.441, and 2.426.2 of the long-term line
// (CVE-2024-23897). The commits were read from the tags on GitHub. Every service that names a version takes it from
// here, so that a product says the same on all its ports.
var releases = map[string][]Release{
	"grafana": {{"8.0.3", "cae5c5e46b272d41a709a7bee00f56acf95fd0cb"}, {"8.0.6", "68fe9e343142d3340ef3fc99d789974671c7d3be"}, {"8.1.2", "103f8fa094100e3d21a2275f3cb0a7e0ee1263da"}, {"8.1.5", "c725a4259a9aef4f989cc24677514cb222b8a83d"},
		{"8.2.0", "d7f71e9eaec57995d4537f758e300b31650d23ee"}, {"8.2.2", "6232fe07c089b86b9485b3b08282a0237ddb367d"}, {"8.2.5", "b57a137acd75de86455dbbec89c00ae86a8bde08"}, {"8.2.6", "c3cc4da7a5ddcca6858a86d6976504c3d9d5818f"}, {"8.3.0", "914fcedb72c5e1bd6752f8f311b14df9cc7f7281"}},
	// These have one version each: others name it with files or formats that belong to it.
	"kibana": {{"8.19.4", "57608cbf53423b24acae7c1e589faf57a6bacaf2"}}, "ray": {{"2.44.1", "daca7b2b1a950dc7f731e34e74c76ae383794ffe"}, {"2.49.2", "479fa716904109d9df4b56b98ca3c3350e1ec13c"}, {"2.51.1", "eeb38c79c1af96df29cbacab7b8a823d489237f3"}}, "qdrant": {{"1.21.0", "59dc45d1027ff33546093a6448b28a53d719544b"}},
	"nvidia-container-toolkit": {{"1.20.0", "5505e2f94d9aaa08561490db974ba3cd676af209"}},
	"containerd":               {{"2.2.5", "e53c7c1516c3b2bff98eb76f1f4117477e6f4e66"}},
	"runc":                     {{"1.3.6", "491b69bab9fa206b984fb26ba07d3110d62e671f"}},
	"node_exporter":            {{"1.10.2", "654f19dee6a0c41de78a8d6d870e8c742cdb43b9"}},
	"gitlab":                   {{"18.8.7", "2b70d8b68bc"}, {"18.9.4", "7bc61fbd54e"}, {"18.10.3", "78b4b5987e9"}, {"18.11.4", "7d2a580ba06"}, {"18.11.11", "a89df187353"}},
	"jenkins":                  {{"2.387.3", ""}, {"2.401.3", ""}, {"2.414.3", ""}, {"2.426.1", ""}, {"2.426.2", ""}, {"2.430", ""}, {"2.435", ""}, {"2.437", ""}, {"2.439", ""}, {"2.440", ""}, {"2.441", ""}},
	"ollama": {{"0.13.0", "604e43b28d12677c96675ba368eee20a2bed2c24"}, {"0.13.1", "5317202c38437867bc6c9ed21ffc5c949ab6794c"}, {"0.13.2", "0c787231741eaa2e6d5b145e8565a62364a852b3"}, {"0.13.3", "709f842457f40550c88da80f84bc8d7ba29371b9"}, {"0.13.4", "89eb795293f353d575ab52eb9252f73e0269819c"},
		{"0.13.5", "7325791599409de52534429897481918717a9e85"}},
	// Flowise 2.2 has no accounts and 3.0 has; all of these run what an MCP server's settings say (CVE-2025-59528).
	"flowise": {{"2.2.7-patch.1", ""}, {"2.2.8", ""}, {"3.0.4", ""}, {"3.0.5", ""}},
	"marimo":  {{"0.20.2", ""}, {"0.20.3", ""}, {"0.20.4", ""}}, // whose terminal is open to all (CVE-2026-39987)
	"prometheus": {{"3.6.0", "491734606591ef8c188f5489c70380805bc868c0"}, {"3.7.0", "09814effe6c3b4fb4c8e98b578f7205d0228f04d"}, {"3.7.1", "0aeb4fddc93b64e4e95104d5e8ea8b55ad36fb61"}, {"3.7.2", "7f2e7c86f800230ce13ce022cddaeba7cd2a9cc1"}, {"3.7.3", "0a41f0000705c69ab8e0f9a723fc73e39ed62b07"},
		{"3.8.0", "e44ed351cdf0181f9fde56ba096f4d949f9e295d"}, {"3.8.1", "ed753444ffec98097399d0cfa9073c70a840b812"}},
	"etcd": {{"3.5.18", "5bca08ec10d2ffcc658a5002381a3e5600d7132f"}, {"3.5.19", "815eaba08570ab0a123d65c12ef419e5b3f8e250"}, {"3.5.20", "ac31c34d0784b6a50a59bc125ccfcbf0ccbe5540"}, {"3.5.21", "a17edfd59754d1aed29c2db33520ab9d401326a5"}, {"3.5.22", "7862c85b61fc9dfb54659dea0269ed647b7c4539"},
		{"3.5.23", "1cf4bc40111fd95d1e14a90a09a146357b15eb13"}, {"3.5.24", "e72f3c2a400c21a0b82ab2f34197292f07e2c154"}, {"3.5.25", "e2eff772e17232b6c2decdd1bc68de8b11761b98"}},
	"consul": {{"1.20.6", "a343c51a1b97edc50cf5d49fc659764a099c2a6d"}, {"1.21.0", "4e96098f98228a6b91691abefced6493128d57ea"}, {"1.21.1", "48a6c3e4434e7eae0d7451a8398edca34559b66b"}, {"1.21.2", "136b9cb8f4a457e9933c144be9aac48e2e5b16c8"}, {"1.21.3", "24bf2b62ed4258c995c0a0e03bb00da4680731af"},
		{"1.21.4", "59b8b905d5abc3f955b81d76c138bf5eab2ca01a"}, {"1.21.5", "3261d11abc0ae8fa92ac15acff71192ee026abf4"}, {"1.22.0", "7926532a57aad0a4286a78e0afecf2c11402240c"}},
	"vault": {{"1.19.3", "a2de3bb7bcf4a073cbb8724863a5a88d3c2f83da"}, {"1.19.5", "7010adf2c67686681908f04ec8e9357f19066f4f"}, {"1.20.0", "6fdd6b59e97d97a9e19b0fb5304bf879c190295e"}, {"1.20.1", "b403b1a27c8db6038ffefb296d7be0962e08039d"}, {"1.20.2", "824d12909d5b596ddd3f34d9c8f169b4f9701a0c"},
		{"1.20.3", "7665ff29d77e5cb3ea9ddbeaed49ee312e53c6b8"}, {"1.20.4", "55bd8f18c6c84aa89fdede4850a622c57f03bd7e"}},
	"geth": {{"1.17.8", "a579077007b98217c3e253a66e4b452ca0c32b96"}, {"1.17.9", "9dffe6e976cbbb87a84c5fd395448f0950290def"}, {"1.17.10", "1df30b18d9ed35ee9d28ffd4648442c2204554ad"}, {"1.17.11", "8f1cb1550562e2066276b9b815af025758e03926"}, {"1.17.12", "d3ba1c855165511672968a391c4b51dbfc8db3a0"}},
	"nomad": {{"1.9.5", "0b7bb8b60758981dae2a78a0946742e09f8316f5"}, {"1.9.7", "f8695974efdbaa9f80ace06f0eec5bd4d2501035"}, {"1.10.0", "e26a2bd2acac2dcdcb623f4d293bac096beef478"}, {"1.10.1", "3431f13e8036b4716aac0e3b8c5854ddca212e5c"}, {"1.10.2", "df4c764f6703e99e4df6f4d6c46c916d97ef8f84"},
		{"1.10.3", "fde0bf26a7db35fc63ceb50b5b694478034392c6"}, {"1.10.4", "62b195aaa535b2159d215eaf89e6f4a455d6f686"}, {"1.10.5", "a3b86c697f38ab032e1acaae8503ed10815bc4a2"}},
}

// Release is the version of a product that this install runs. It panics for one that is not listed: add it, with
// versions that exist.
func (s *Story) Release(product string) Release {
	l := releases[product]
	if l == nil {
		panic("story: no releases of " + product)
	}
	r := func() string { r := l[s.seed.Int("story/release/"+product, len(l))]; return r.Version + " " + r.Commit }
	version, commit, _ := strings.Cut(s.kept.Word("release/"+product, r), " ")
	return Release{version, commit}
}

// GethBuilds are the Go that each release of geth was built with, and the day of its commit.
var GethBuilds = map[string][2]string{"1.17.8": {"go1.27.1", "20261008"}, "1.17.9": {"go1.27.2", "20261021"}, "1.17.10": {"go1.27.3", "20261023"}, "1.17.11": {"go1.27.4", "20261203"}, "1.17.12": {"go1.27.5", "20261223"}}

// The products a web root can pose as, in families whose members are found together.
var (
	phpProducts    = strings.Fields("wordpress phpmyadmin laravel thinkphp phpunit phpcgi drupal joomla craft")
	scriptProducts = strings.Fields("nextjs vite graphql")
	javaProducts   = strings.Fields("spring nacos druid solr geoserver tomcat weblogic jenkins skywalking casbin ofbiz teamcity metabase struts")
	edgeProducts   = strings.Fields("fortigate owa apache-status grafana f5")
	deviceProducts = strings.Fields("hnap netgear tbk vacron jaws dlink-nas luci boa gpon")
)

// WebProducts lists what Has knows about.
func WebProducts() []string {
	return slices.Concat(phpProducts, scriptProducts, javaProducts, edgeProducts, deviceProducts)
}

// products picks a few for each of three places: the front of the web server, the second port and the other TLS port. A
// few is what a server has; the rest are asked for in vain, and that is recorded too.
func (s *Story) products() {
	take := func(label string, n int, l []string) []string { return s.shuffled("products/"+label, l)[:n] }
	front, second := phpProducts, javaProducts
	switch s.n("products/kind", 3) {
	case 0:
		front, second = scriptProducts, slices.Concat(javaProducts, edgeProducts[2:])
	case 1:
		front, second = javaProducts, phpProducts
	}
	s.places = [3][]string{take("front", 1+s.n("products/front/n", 2), front), take("second", 1+s.n("products/second/n", 2), second),
		take("edge", 1, slices.Concat(edgeProducts, deviceProducts))}
	for i, l := range s.places { // one root is made with one of them
		first := slices.IndexFunc(l, OwnsSite)
		s.places[i] = slices.DeleteFunc(slices.Clone(l), func(p string) bool { return OwnsSite(p) && p != l[max(first, 0)] })
	}
}

// OwnsSite reports whether a product is what a whole site is made with, so that the front page is its own.
func OwnsSite(product string) bool {
	return slices.Contains([]string{"wordpress", "drupal", "joomla", "craft"}, product)
}

// place is which of the three a port belongs to.
func place(port uint16) int {
	switch port {
	case 80, 443:
		return 0
	case 8443:
		return 2
	case 8080:
		return 1
	}
	return int(port % 3)
}

// Has reports whether this install runs a web product at all. HasOn says whether it is on a port.
func (s *Story) Has(product string) bool {
	return s.HasOn(product, 80) || s.HasOn(product, 8080) || s.HasOn(product, 8443)
}

// HasOn reports whether the web server on port answers as product. With the option bait: all, every one does.
func (s *Story) HasOn(product string, port uint16) bool {
	return s.all || slices.Contains(s.places[place(port)], product)
}

// Only is the story of a server of the same organisation that runs nothing but product, on every port.
func (s *Story) Only(product string) *Story {
	one := *s
	one.all, one.places = false, [3][]string{{product}, {product}, {product}}
	return &one
}

// AllBait reports whether the operator wants the web root to answer as everything.
func (s *Story) AllBait() bool { return s.all }

// Asking reports whether notes ask automated assistants who they are.
func (s *Story) Asking() bool { return !s.quiet }

// Products lists what the web server on port runs, for links between pages.
func (s *Story) Products(port uint16) []string {
	if s.all {
		return WebProducts()
	}
	return slices.Clone(s.places[place(port)])
}

// String is for the operator's eyes: what this install says it is.
func (s *Story) String() string {
	return fmt.Sprintf("%s in %s: %s.%s, %s", s.Organisation, s.Site.City, s.Hostname, s.Domain, s.WinHostname)
}
