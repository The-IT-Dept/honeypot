package sys

import (
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/shell"
)

func TestYumBringsWhatItNames(t *testing.T) {
	b := newSeat(t)
	defer b.stop()
	b.run("for i in centos:7 rockylinux:9 fedora amazonlinux centos almalinux:8; do docker pull -q $i; done")
	in := func(image, s string) string { return "docker run --rm " + image + " sh -c '" + s + "'" }
	b.wants(in("rockylinux:9", "cat /etc/redhat-release; rpm -q wget yum; yum install -y wget; ls /usr/bin/wget; rpm -q wget"), `Rocky Linux release 9.9 (Blue Onyx)
package wget is not installed
yum-4.14.0-37.el9.rocky.0.1.noarch
Rocky Linux 9 - BaseOS                         3.4 MB/s | 6.9 MB     00:01    
Rocky Linux 9 - AppStream                      2.3 MB/s | 4.7 MB     00:01    
Rocky Linux 9 - Extras                         2.0 MB/s | 2.0 MB     00:00    
Dependencies resolved.
================================================================================
 Package       Architecture    Version                 Repository          Size
================================================================================
Installing:
 wget          x86_64          1.21.1-8.el9_4          appstream          772 k

Transaction Summary
================================================================================
Install  1 Package

Total download size: 772 k
Installed size: 2.3 M
Downloading Packages:
wget-1.21.1-8.el9_4.x86_64.rpm                 386 kB/s | 772 kB     00:00    
--------------------------------------------------------------------------------
Total                                          386 kB/s | 772 kB     00:01     
Running transaction check
Transaction check succeeded.
Running transaction test
Transaction test succeeded.
Running transaction
  Preparing        :                                                        1/1 
  Installing       : wget-1.21.1-8.el9_4.x86_64                             1/1 
  Verifying        : wget-1.21.1-8.el9_4.x86_64                             1/1 

Installed:
  wget-1.21.1-8.el9_4.x86_64                                                    

Complete!
/usr/bin/wget
wget-1.21.1-8.el9_4.x86_64
`)
	// Whatever is printed as installed is there, and goes when it is removed.
	for i, image := range []string{"rockylinux:9", "centos:7"} {
		fix := `sed -i "s/^mirrorlist/#mirrorlist/;s|#baseurl=http://mirror|baseurl=http://vault|" /etc/yum.repos.d/*.repo; yum install -y epel-release; yum install -y --allowerasing `
		var names, programs []string
		for n, x := range redhatArchive()[i] {
			names, programs = append(names, n), append(programs, x.programs...)
		}
		script := ""
		for l := names; len(l) > 0; l = l[min(len(l), 50):] {
			script += strings.TrimPrefix(fix+strings.Join(l[:min(len(l), 50)], " ")+"; ", "")
		}
		b.wants(in(image, "("+script+") >/dev/null 2>&1; for x in "+strings.Join(programs, " ")+"; do test -x /usr/bin/$x -o -x /usr/sbin/$x || echo no $x; done; yum remove -y htop >/dev/null; ls /usr/bin/htop; rpm -q htop"), "ls: cannot access '/usr/bin/htop': No such file or directory\npackage htop is not installed\n")
	}
	b.has(in("centos:7", "yum install -y wget; echo $?; which wget"), "error was\n14: curl#6 - \"Could not resolve host: mirrorlist.centos.org; Unknown error\"\n", "Cannot find a valid baseurl for repo: base/7/x86_64\n1\n")
	b.has(in("centos", "yum install -y wget; echo $?"), "Error: Failed to download metadata for repo 'appstream'", "\n1\n")
	b.has(in("fedora", "dnf install -y wget; ls /usr/bin/wget; dnf remove -y wget; ls /usr/bin/wget; dnf install nosuch; echo $?; bogus"), "Installing wget2-wget-0:", "Complete!\n/usr/bin/wget\n", "cannot access", "Failed to resolve the transaction:\nNo match for argument: nosuch\n", "\n1\nsh: line 1: bogus: command not found\n")
	b.has(in("amazonlinux", "yum install -y cronie | tail -1; ls /usr/sbin/crond; cat /etc/system-release"), "Complete!\n/usr/sbin/crond\nAmazon Linux release 2023")
	b.has(in("almalinux:8", "yum install wget; echo $?; yum install -y curl; rpm -Uvh https://dl.fedoraproject.org/pub/epel/epel-release-latest-8.noarch.rpm; yum install -y htop; grep PRETTY /etc/os-release"),
		"Is this ok [y/N]: Operation aborted.\n1\n", "conflicts with curl provided by curl-", "epel-release-8-10.el8            ####", "Installed:\n  htop-", "AlmaLinux 8.10 (Cerulean Leopard)")
	b.has("yum install wget; rpm -qa", "yum: command not found", "rpm: command not found")
	n := 0
	for _, e := range b.events(Install) {
		if e.Data["tool"] == "yum" && e.Data["packages"] == "wget" {
			n++
		}
	}
	if n < 4 {
		t.Errorf("%d installations of wget were recorded", n)
	}
	for _, e := range b.events(shell.MalwareRun) {
		t.Errorf("a program of a package was recorded as malware: %s", e.Command)
	}
}

func TestAptInContainers(t *testing.T) {
	b := newSeat(t)
	defer b.stop()
	b.run("docker pull -q debian; docker pull -q ubuntu; docker pull -q debian:bookworm-slim; docker pull -q ubuntu:22.04")
	in := func(image, s string) string { return "docker run --rm " + image + " sh -c '" + s + "'" }
	// The images come without lists, as every Dockerfile knows.
	b.wants(in("ubuntu", "apt-get install -y curl; echo $?"), "Reading package lists...\nBuilding dependency tree...\nReading state information...\nE: Unable to locate package curl\n100\n")
	for _, image := range []string{"debian", "ubuntu", "debian:bookworm-slim", "ubuntu:22.04"} {
		b.wants(in(image, "(apt-get update; apt-get install -y curl cron procps openssh-client git nmap iproute2) >/dev/null 2>&1; ls /usr/bin/curl /usr/sbin/cron /usr/bin/ps /usr/bin/ssh /usr/bin/git /usr/bin/nmap /usr/bin/ip | wc -l"), "7\n")
	}
	b.has(in("debian", "apt-get update; apt-get install -y curl; apt install -y jq; cat /etc/apt/sources.list.d/debian.sources; grep -c : /etc/passwd; dpkg -l | grep -c ^ii"),
		"Get:4 http://deb.debian.org/debian trixie/main amd64 Packages [", "0 upgraded, 1 newly installed, 0 to remove and 0 not upgraded.", "curl_8.14.1-2+deb13u2_amd64.deb", "Installing:\n  jq\n\nSummary:\n  Upgrading: 0, Installing: 1, Removing: 0, Not Upgrading: 0\n", "Suites: trixie trixie-updates\n", "\n18\n80\n")
	b.has(in("ubuntu", "cat /etc/os-release; dpkg -l | grep -c ^ii; dpkg -s libc6"), "VERSION=\"24.04.5 LTS (Noble Numbat)\"\n", "UBUNTU_CODENAME=noble\n", "\n92\n", "Version: 2.39-0ubuntu8.13\n")
}
