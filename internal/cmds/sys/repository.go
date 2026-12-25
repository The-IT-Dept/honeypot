package sys

import (
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

// repository is where apt has its packages from: the machine's, or that of the distribution in a container.
type repository struct {
	id, code, url string // debian or ubuntu, the release's code name, and the mirror
	version       string // of apt
	held          int    // packages that could be upgraded
	files         int    // that dpkg knows of
	boxed, empty  bool   // in a container, and there without an update so far
}

// newer are the versions of what people install most, in releases other than Ubuntu's noble. For the rest what Ubuntu
// adds to Debian's number is left out.
var newer = map[string]map[string]string{
	"trixie":   {"curl": "8.14.1-2+deb13u2", "wget": "1.25.0-2", "git": "1:2.47.3-0+deb13u1", "cron": "3.0pl1-197", "ca-certificates": "20250419", "python3": "3.13.5-1", "procps": "2:4.0.4-9", "openssh-client": "1:10.0p1-7+deb13u1", "iproute2": "6.15.0-1", "jq": "1.7.1-6+deb13u1", "nmap": "7.95+dfsg-3"},
	"bookworm": {"curl": "7.88.1-10+deb12u14", "wget": "1.21.3-1+deb12u1", "git": "1:2.39.5-0+deb12u2", "cron": "3.0pl1-162", "ca-certificates": "20230311+deb12u1", "python3": "3.11.2-1+b1", "procps": "2:4.0.2-3", "openssh-client": "1:9.2p1-2+deb12u7", "iproute2": "6.1.0-3", "jq": "1.6-2.1+deb12u1", "nmap": "7.93+dfsg1-1"},
	"bullseye": {"curl": "7.74.0-1.3+deb11u15", "wget": "1.21-1+deb11u2", "git": "1:2.30.2-1+deb11u4", "cron": "3.0pl1-137", "ca-certificates": "20210119", "python3": "3.9.2-3", "procps": "2:3.3.17-5", "openssh-client": "1:8.4p1-5+deb11u5", "iproute2": "5.10.0-4", "jq": "1.6-2.1", "nmap": "7.91+dfsg1+really7.80+dfsg1-2"},
	"jammy":    {"curl": "7.81.0-1ubuntu1.21", "wget": "1.21.2-2ubuntu1.1", "git": "1:2.34.1-1ubuntu1.15", "cron": "3.0pl1-137ubuntu3", "ca-certificates": "20240203~22.04.1", "python3": "3.10.6-1~22.04.1", "procps": "2:3.3.17-6ubuntu2.1", "openssh-client": "1:8.9p1-3ubuntu0.13", "iproute2": "5.15.0-1ubuntu2", "jq": "1.6-2.1ubuntu3.1", "nmap": "7.91+dfsg1+really7.80+dfsg1-2ubuntu0.1"},
	"focal":    {"curl": "7.68.0-1ubuntu2.25", "wget": "1.20.3-1ubuntu2.1", "git": "1:2.25.1-1ubuntu3.14", "cron": "3.0pl1-136ubuntu1", "ca-certificates": "20240203~20.04.1", "python3": "3.8.2-0ubuntu2", "procps": "2:3.3.16-1ubuntu2.4", "openssh-client": "1:8.2p1-4ubuntu0.13", "iproute2": "5.5.0-1ubuntu1", "jq": "1.6-1ubuntu0.20.04.1", "nmap": "7.80+dfsg1-2build1"},
}

// What an image does not come with and the machine does, with the programs that this shell knows. The versions have a colon
// in them.
func init() {
	archive["procps"] = [3]string{"2:4.0.4-4ubuntu3.3", "708", "free,pgrep,pidwait,pkill,pmap,ps,pwdx,skill,slabtop,snice,sysctl,tload,top,uptime,vmstat,w,watch"}
	archive["openssh-client"] = [3]string{"1:9.6p1-3ubuntu13.20", "906", "ssh,scp,sftp,ssh-copy-id,ssh-keygen"}
	archive["iproute2"] = [3]string{"6.1.0-1ubuntu6.2", "1120", "ip,ss"}
	archive["kmod"] = [3]string{"31+20240202-2ubuntu7.1", "101", "lsmod,modprobe,insmod,rmmod,modinfo,depmod"}
	archive["perl"] = [3]string{"5.38.2-3.2ubuntu0.7", "231", "perl"}
}

func repositoryOf(p *shell.Proc) repository {
	r := repository{id: "ubuntu", code: "noble", url: ubuntuURL, version: "2.8.3", held: 7, files: 214530 + p.Deps.Machine.Seed.Int("apt/files", 900)}
	if box.Of(p.Deps) == nil {
		return r
	}
	b, _ := rootFS(p).ReadFile("/etc/os-release")
	for l := range strings.Lines(string(b)) {
		k, v, _ := strings.Cut(strings.TrimSpace(l), "=")
		switch v = strings.Trim(v, `"`); k {
		case "ID":
			r.id = v
		case "VERSION_CODENAME":
			r.code = v
		}
	}
	r.boxed, r.held, r.files = true, 0, 4353
	if r.id == "debian" {
		r.url, r.files = "http://deb.debian.org/debian", 4933
	}
	r.version = map[string]string{"trixie": "3.0.4", "bookworm": "2.6.1", "bullseye": "2.2.4", "jammy": "2.4.14", "focal": "2.0.11"}[r.code]
	if r.version == "" {
		r.version = "2.8.4"
	}
	l, _ := rootFS(p).ReadDir("/var/lib/apt/lists")
	r.empty = !slices.ContainsFunc(l, func(e vfs.Info) bool { return strings.HasSuffix(e.Name, "Packages.lz4") })
	return r
}

// find is a package as this release has it: its version, its size and its programs.
func (r repository) find(name string) ([3]string, bool) {
	a, ok := archive[name]
	if !ok || r.empty {
		return a, false
	}
	if v := newer[r.code][name]; v != "" {
		a[0] = v
	} else if r.id == "debian" {
		a[0], _, _ = strings.Cut(a[0], "ubuntu")
		a[0], _, _ = strings.Cut(a[0], "build")
		a[0] = strings.Replace(a[0], "-0", "-1", 1)
	}
	return a, true
}

// plain reports whether this is the apt whose messages have been the same for twenty years. The new one has others, but
// not as apt-get.
func (r repository) plain(name string) bool {
	return name != "apt" || !strings.HasPrefix(r.version, "3.")
}

// size writes kilobytes as apt does. On the machine the language has a sign for thousands, in a container it has none.
func (r repository) size(kb int) string {
	if !r.boxed {
		return commas(kb) + " kB"
	}
	v, unit := float64(kb), "kB"
	if v >= 10000 {
		v, unit = v/1000, "MB"
	}
	if v < 100 {
		return fmt.Sprintf("%.1f %s", v, unit)
	}
	return fmt.Sprintf("%.0f %s", v, unit)
}

// update are the lists that apt gets in a container: what it says of each, and the files they become.
func (r repository) update() (lines []string, kb int, files []string) {
	add := func(url, suite, part string, size int) {
		n := len(lines) + 1
		word := pick(part == "", "InRelease", "amd64 Packages")
		lines = append(lines, fmt.Sprintf("Get:%d %s %s%s %s [%s]", n, url, suite, pick(part == "", "", "/"+part), word, r.size(size)))
		kb += size
		files = append(files, strings.ReplaceAll(strings.TrimPrefix(url, "http://"), "/", "_")+"_dists_"+suite+"_"+pick(part == "", "InRelease", part+"_binary-amd64_Packages.lz4"))
	}
	if r.id == "debian" {
		sizes := map[string][6]int{"trixie": {140, 47, 43, 9671, 5, 105}, "bookworm": {151, 55, 48, 8792, 7, 292}, "bullseye": {75, 44, 27, 8066, 19, 412}}[r.code]
		if sizes[0] == 0 {
			sizes = [6]int{151, 52, 48, 9100, 6, 180}
		}
		security := r.url + "-security"
		add(r.url, r.code, "", sizes[0])
		add(r.url, r.code+"-updates", "", sizes[1])
		add(security, r.code+"-security", "", sizes[2])
		add(r.url, r.code, "main", sizes[3])
		add(r.url, r.code+"-updates", "main", sizes[4])
		add(security, r.code+"-security", "main", sizes[5])
		return lines, kb, files
	}
	const security = "http://security.ubuntu.com/ubuntu"
	add(r.url, r.code, "", 256)
	add(security, r.code+"-security", "", 126)
	add(r.url, r.code+"-updates", "", 126)
	add(r.url, r.code+"-backports", "", 126)
	for i, part := range []string{"restricted", "main", "universe", "multiverse"} {
		add(r.url, r.code, part, []int{117, 1808, 19300, 331}[i])
	}
	for i, part := range []string{"restricted", "universe", "main", "multiverse"} {
		add(security, r.code+"-security", part, []int{3310, 1420, 1790, 35}[i])
	}
	for i, part := range []string{"universe", "main", "restricted", "multiverse"} {
		add(r.url, r.code+"-updates", part, []int{2010, 2170, 3480, 39}[i])
	}
	add(r.url, r.code+"-backports", "universe", 35)
	add(r.url, r.code+"-backports", "main", 49)
	return lines, kb, files
}

// keep puts the lists on the disk, without which there is nothing to install.
func (r repository) keep(p *shell.Proc, files []string) {
	f := rootFS(p)
	_ = f.MkdirAll("/var/lib/apt/lists/partial", 0o755)
	for _, n := range append(files, "lock") {
		_ = f.WriteFile(path.Join("/var/lib/apt/lists", n), nil, 0o644)
	}
}

// stage is a line such as "Reading package lists... Done", of which only a terminal sees the end.
func stage(p *shell.Proc, what ...string) (s string) {
	for _, w := range what {
		s += w + pick(p.IsTTY(1), "... Done\n", "...\n")
	}
	return s
}

// reading is how dpkg counts its files, over and over on one line.
func (r repository) reading() string {
	s := "(Reading database ... "
	for n := 5; n <= 100; n += 5 {
		s += fmt.Sprintf("\r(Reading database ... %d%%", n)
	}
	return s + fmt.Sprintf("\r(Reading database ... %d files and directories currently installed.)\n", r.files)
}

func (r repository) maintainer() string {
	return pick(r.id == "debian", "Debian Developers <debian-devel@lists.debian.org>", "Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>")
}
