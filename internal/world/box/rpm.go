package box

import (
	"regexp"
	"strings"
)

// redhatText is what an image of a distribution with rpm has, in the parts of its file: os, release, users, groups, bin,
// sbin and rpm, the packages with their versions, architectures and sizes.
type redhatText map[string]string

// newest are the releases that the files are of, with the name that each gives itself.
var newest = map[string][2]string{
	"almalinux": {"9.9", "Chartreuse Bobcat"}, "amazonlinux": {"2023", ""}, "centos": {"7", "Core"}, "fedora": {"45", "Forty Five"}, "oraclelinux": {"9.9", "Plow"}, "rockylinux": {"9.9", "Blue Onyx"},
}

// others are releases that differ from their file in little but the number.
var others = map[string][2]string{
	"almalinux 8": {"8.10", "Cerulean Leopard"}, "almalinux 10": {"10.3", "Lavender Lion"}, "rockylinux 8": {"8.10", "Green Obsidian"}, "rockylinux 10": {"10.3", "Red Quartz"}, "oraclelinux 8": {"8.10", "Ootpa"},
	"fedora 41": {"41", "Forty One"}, "fedora 42": {"42", "Forty Two"}, "fedora 43": {"43", "Forty Three"}, "fedora 44": {"44", "Forty Four"},
}

// renamed are those that call themselves something else: the file each is made from, its version, os-release and
// redhat-release.
var renamed = map[string][4]string{
	"centos 8":       {"rockylinux", "8", "NAME=\"CentOS Linux\"\nVERSION=\"8\"\nID=\"centos\"\nID_LIKE=\"rhel fedora\"\nVERSION_ID=\"8\"\nPLATFORM_ID=\"platform:el8\"\nPRETTY_NAME=\"CentOS Linux 8\"\nANSI_COLOR=\"0;31\"\nCPE_NAME=\"cpe:/o:centos:centos:8\"\nHOME_URL=\"https://centos.org/\"\nBUG_REPORT_URL=\"https://bugs.centos.org/\"\nCENTOS_MANTISBT_PROJECT=\"CentOS-8\"\nCENTOS_MANTISBT_PROJECT_VERSION=\"8\"\n", "CentOS Linux release 8.4.2105"},
	"centos stream9": {"rockylinux", "9", "NAME=\"CentOS Stream\"\nVERSION=\"9\"\nID=\"centos\"\nID_LIKE=\"rhel fedora\"\nVERSION_ID=\"9\"\nPLATFORM_ID=\"platform:el9\"\nPRETTY_NAME=\"CentOS Stream 9\"\nANSI_COLOR=\"0;31\"\nLOGO=\"fedora-logo-icon\"\nCPE_NAME=\"cpe:/o:centos:centos:9\"\nHOME_URL=\"https://centos.org/\"\nBUG_REPORT_URL=\"https://issues.redhat.com/\"\nREDHAT_SUPPORT_PRODUCT=\"Red Hat Enterprise Linux 9\"\nREDHAT_SUPPORT_PRODUCT_VERSION=\"CentOS Stream\"\n", "CentOS Stream release 9"},
	"amazonlinux 2":  {"centos", "7", "NAME=\"Amazon Linux\"\nVERSION=\"2\"\nID=\"amzn\"\nID_LIKE=\"centos rhel fedora\"\nVERSION_ID=\"2\"\nPRETTY_NAME=\"Amazon Linux 2\"\nANSI_COLOR=\"0;33\"\nCPE_NAME=\"cpe:2.3:o:amazon:amazon_linux:2\"\nHOME_URL=\"https://amazonlinux.com/\"\nSUPPORT_END=\"2026-06-30\"\n", "Amazon Linux release 2 (Karoo)"},
}

var (
	redhatName = regexp.MustCompile(`centos|rocky|alma|fedora|amazon|oracle|rhel|ubi`)
	redhatTag  = regexp.MustCompile(`stream ?-?9|\d+`)
	fullName   = map[string]string{"rocky": "rockylinux", "alma": "almalinux", "amazon": "amazonlinux", "oracle": "oraclelinux", "rhel": "almalinux", "ubi": "almalinux"}
)

// redhat is the text of the image that name and tag speak of.
func redhat(name, tag string) redhatText {
	id := redhatName.FindString(name + " " + tag)
	if id == "" {
		id = "rockylinux"
	}
	if n := fullName[id]; n != "" {
		id = n
	}
	release := strings.ReplaceAll(strings.ReplaceAll(redhatTag.FindString(name+" "+tag), "-", ""), " ", "")
	if id == "centos" && release == "" { // the last that was called latest
		release = "8"
	}
	file, t := id, redhatText{}
	other, is := renamed[id+" "+release]
	if is {
		file = other[0]
	}
	text := imageFile("rpm-" + file + ".txt")
	was, to := newest[file], others[id+" "+release]
	major := func(s string) string { s, _, _ = strings.Cut(s, "."); return s }
	if is {
		to = [2]string{other[1], was[1]}
	}
	if to[0] != "" {
		text = strings.NewReplacer("Linux "+was[0]+" ("+was[1]+")", "Linux "+to[0]+" ("+to[1]+")", was[0]+" ("+was[1]+")", to[0]+" ("+to[1]+")", "el"+major(was[0]), "el"+major(to[0]), "fc"+was[0], "fc"+to[0], "f"+was[0], "f"+to[0], `"`+was[0]+`"`, `"`+to[0]+`"`, "="+was[0], "="+to[0],
			"Linux "+was[0], "Linux "+to[0], ":"+major(was[0])+":", ":"+major(to[0])+":", "-"+major(was[0])+`"`, "-"+major(to[0])+`"`, "linux:"+major(was[0]), "linux:"+major(to[0]), "fedora:"+was[0], "fedora:"+to[0]).Replace(text)
	}
	part := ""
	for l := range strings.Lines(text) {
		if l[0] == '@' {
			part = strings.TrimSpace(l[1:])
			continue
		}
		t[part] += l
	}
	if is {
		t["os"], t["release"] = other[2], other[3]+"\n"
	}
	return t
}

// Packages is where rpm keeps its database. What stands in it here is read by nobody but the rpm of this machine.
func Packages(release string) (file, magic string) {
	if strings.Contains(release, "release 7") || strings.Contains(release, "release 2 ") {
		return "/var/lib/rpm/Packages", "\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x61\x15\x06\x00\x09\x00\x00\x00\x00\x10\x00\x00\n"
	}
	return "/var/lib/rpm/rpmdb.sqlite", "SQLite format 3\x00\x10\x00\x02\x02\x00\x40\x20\x20\n"
}

// redhat puts the files of such an image in place, and gives its accounts.
func (t builder) redhat(x redhatText) (users, groups string) {
	text := func(p, s string) { t.File(p, 0o644, t.at, s) }
	for _, l := range []string{"bin", "sbin", "lib", "lib64"} {
		t.Link("/"+l, "usr/"+l, t.at)
	}
	t.put("/usr/bin", strings.Fields(x["bin"])...)
	t.put("/usr/sbin", strings.Fields(x["sbin"])...)
	text("/usr/lib/os-release", x["os"])
	t.Link("/etc/os-release", "../usr/lib/os-release", t.at)
	name := "redhat"
	switch {
	case strings.Contains(x["os"], `ID="amzn"`):
		name = "system"
	case strings.Contains(x["os"], `ID="centos"`):
		name = "centos"
	case strings.Contains(x["os"], `ID="rocky"`):
		name = "rocky"
	}
	text("/etc/"+name+"-release", x["release"])
	for _, n := range []string{"redhat", "system"} {
		if n != name && (n == "system" || name != "system") {
			t.Link("/etc/"+n+"-release", name+"-release", t.at)
		}
	}
	text("/etc/issue", "\\S\nKernel \\r on \\m\n\n")
	text("/etc/profile", "# /etc/profile\n\n# System wide environment and startup programs, for login setup\nexport PATH=\"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\"\n[ -z \"$BASH_VERSION\" ] || . /etc/bashrc\n")
	text("/etc/bashrc", "# /etc/bashrc\n\n# System wide functions and aliases\nif [ \"$PS1\" ]; then\n  case $TERM in\n  xterm*)\n    PROMPT_COMMAND='printf \"\\033]0;%s@%s:%s\\007\" \"${USER}\" \"${HOSTNAME%%.*}\" \"${PWD/#$HOME/\\~}\"'\n    ;;\n  esac\n  shopt -s checkwinsize\n  PS1=\"[\\u@\\h \\W]\\\\$ \"\nfi\n")
	if name == "rocky" || name == "centos" || strings.Contains(x["os"], "alma") || strings.Contains(x["os"], "fedora") {
		text("/root/.bashrc", "# .bashrc\n\n# Source global definitions\nif [ -f /etc/bashrc ]; then\n\t. /etc/bashrc\nfi\n\n# User specific aliases and functions\n\nalias rm='rm -i'\nalias cp='cp -i'\nalias mv='mv -i'\n")
		text("/root/.bash_profile", "# .bash_profile\n\n# Get the aliases and functions\nif [ -f ~/.bashrc ]; then\n\t. ~/.bashrc\nfi\n")
	}
	db, magic := Packages(x["release"])
	text(db, magic+x["rpm"])
	t.redhatRepos(x)
	return x["users"], x["groups"]
}

// repos are the repositories of a distribution: file, id, name, and where they are, a list of mirrors or an address.
var repos = map[string][][4]string{
	"centos":    {{"CentOS-Base", "base", "CentOS-$releasever - Base", "mirrorlist=http://mirrorlist.centos.org/?release=$releasever&arch=$basearch&repo=os&infra=$infra\n#baseurl=http://mirror.centos.org/centos/$releasever/os/$basearch/"}, {"CentOS-Base", "updates", "CentOS-$releasever - Updates", "mirrorlist=http://mirrorlist.centos.org/?release=$releasever&arch=$basearch&repo=updates&infra=$infra\n#baseurl=http://mirror.centos.org/centos/$releasever/updates/$basearch/"}, {"CentOS-Base", "extras", "CentOS-$releasever - Extras", "mirrorlist=http://mirrorlist.centos.org/?release=$releasever&arch=$basearch&repo=extras&infra=$infra\n#baseurl=http://mirror.centos.org/centos/$releasever/extras/$basearch/"}},
	"centos8":   {{"CentOS-Linux-AppStream", "appstream", "CentOS Linux $releasever - AppStream", "mirrorlist=http://mirrorlist.centos.org/?release=$releasever&arch=$basearch&repo=AppStream&infra=$infra\n#baseurl=http://mirror.centos.org/$contentdir/$releasever/AppStream/$basearch/os/"}, {"CentOS-Linux-BaseOS", "baseos", "CentOS Linux $releasever - BaseOS", "mirrorlist=http://mirrorlist.centos.org/?release=$releasever&arch=$basearch&repo=BaseOS&infra=$infra\n#baseurl=http://mirror.centos.org/$contentdir/$releasever/BaseOS/$basearch/os/"}, {"CentOS-Linux-Extras", "extras", "CentOS Linux $releasever - Extras", "mirrorlist=http://mirrorlist.centos.org/?release=$releasever&arch=$basearch&repo=extras&infra=$infra\n#baseurl=http://mirror.centos.org/$contentdir/$releasever/extras/$basearch/os/"}},
	"stream":    {{"centos", "baseos", "CentOS Stream $releasever - BaseOS", "metalink=https://mirrors.centos.org/metalink?repo=centos-baseos-$stream&arch=$basearch&protocol=https,http"}, {"centos", "appstream", "CentOS Stream $releasever - AppStream", "metalink=https://mirrors.centos.org/metalink?repo=centos-appstream-$stream&arch=$basearch&protocol=https,http"}, {"centos-addons", "extras-common", "CentOS Stream $releasever - Extras packages", "metalink=https://mirrors.centos.org/metalink?repo=centos-extras-sig-extras-common-$stream&arch=$basearch&protocol=https,http"}},
	"rocky":     {{"rocky", "baseos", "Rocky Linux $releasever - BaseOS", "mirrorlist=https://mirrors.rockylinux.org/mirrorlist?arch=$basearch&repo=BaseOS-$releasever$rltype\n#baseurl=http://dl.rockylinux.org/$contentdir/$releasever/BaseOS/$basearch/os/"}, {"rocky", "appstream", "Rocky Linux $releasever - AppStream", "mirrorlist=https://mirrors.rockylinux.org/mirrorlist?arch=$basearch&repo=AppStream-$releasever$rltype\n#baseurl=http://dl.rockylinux.org/$contentdir/$releasever/AppStream/$basearch/os/"}, {"rocky-extras", "extras", "Rocky Linux $releasever - Extras", "mirrorlist=https://mirrors.rockylinux.org/mirrorlist?arch=$basearch&repo=extras-$releasever$rltype\n#baseurl=http://dl.rockylinux.org/$contentdir/$releasever/extras/$basearch/os/"}},
	"almalinux": {{"almalinux-appstream", "appstream", "AlmaLinux $releasever - AppStream", "mirrorlist=https://mirrors.almalinux.org/mirrorlist/$releasever/appstream"}, {"almalinux-baseos", "baseos", "AlmaLinux $releasever - BaseOS", "mirrorlist=https://mirrors.almalinux.org/mirrorlist/$releasever/baseos"}, {"almalinux-extras", "extras", "AlmaLinux $releasever - Extras", "mirrorlist=https://mirrors.almalinux.org/mirrorlist/$releasever/extras"}},
	"fedora":    {{"fedora", "fedora", "Fedora $releasever - $basearch", "metalink=https://mirrors.fedoraproject.org/metalink?repo=fedora-$releasever&arch=$basearch"}, {"fedora-cisco-openh264", "fedora-cisco-openh264", "Fedora $releasever openh264 (From Cisco) - $basearch", "metalink=https://mirrors.fedoraproject.org/metalink?repo=fedora-cisco-openh264-$releasever&arch=$basearch"}, {"fedora-updates", "updates", "Fedora $releasever - $basearch - Updates", "metalink=https://mirrors.fedoraproject.org/metalink?repo=updates-released-f$releasever&arch=$basearch"}},
	"amzn":      {{"amazonlinux", "amazonlinux", "Amazon Linux 2023 repository", "mirrorlist=https://cdn.amazonlinux.com/al2023/core/mirrors/$releasever/$basearch/mirror.list"}},
	"amzn2":     {{"amzn2-core", "amzn2-core", "Amazon Linux 2 core repository", "mirrorlist=$awsproto://$amazonlinux.$awsregion.$awsdomain/$releasever/$product/$target/$basearch/mirror.list"}},
	"ol":        {{"oracle-linux-ol9", "ol9_baseos_latest", "Oracle Linux 9 BaseOS Latest ($basearch)", "baseurl=https://yum$ociregion.$ocidomain/repo/OracleLinux/OL9/baseos/latest/$basearch/"}, {"oracle-linux-ol9", "ol9_appstream", "Oracle Linux 9 Application Stream Packages ($basearch)", "baseurl=https://yum$ociregion.$ocidomain/repo/OracleLinux/OL9/appstream/$basearch/"}},
}

// redhatRepos writes the files that say where yum gets its packages.
func (t builder) redhatRepos(x redhatText) {
	id := regexp.MustCompile(`(?m)^ID="?(\w+)`).FindStringSubmatch(x["os"])[1]
	switch {
	case strings.HasPrefix(x["release"], "CentOS Linux release 8"):
		id = "centos8"
	case strings.HasPrefix(x["release"], "CentOS Stream"):
		id = "stream"
	case strings.HasPrefix(x["release"], "Amazon Linux release 2 "):
		id = "amzn2"
	}
	files := map[string]string{}
	for _, r := range repos[id] {
		files[r[0]] += "[" + r[1] + "]\nname=" + r[2] + "\n" + r[3] + "\ngpgcheck=1\nenabled=1\n\n"
	}
	for f, s := range files {
		t.File("/etc/yum.repos.d/"+f+".repo", 0o644, t.at, "# "+f+".repo\n\n"+s)
	}
}
