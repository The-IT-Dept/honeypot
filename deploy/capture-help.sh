#!/bin/sh
# Records what the real programs of an Ubuntu 24.04 machine print for --help and --version, for the honeypot to repeat.
# These texts belong to the programs' authors, many under the GPL, and that is why the project does not carry them.
#
# Usage: capture-help.sh DIRECTORY [TOOL...]
# In a container, with nothing left behind but the directory:
#   docker run --rm --network none -v "$PWD/help:/help" -v "$PWD/deploy:/d:ro" ubuntu:24.04 sh /d/capture-help.sh /help
# The more packages the machine has, the more it records; tools that are not there are left out. Some name the processor,
# so on an ARM machine add --platform linux/amd64.
set -eu
[ $# -gt 0 ] || { echo "Usage: $0 DIRECTORY [TOOL...]" >&2; exit 2; }
mkdir -p "$1"
to=$(cd "$1" && pwd)
shift
export LC_ALL=C.UTF-8 COLUMNS=80 TERM=xterm-256color
unset LANGUAGE POSIXLY_CORRECT || true

tools="$*"
[ $# -gt 0 ] || tools="
addgroup adduser apt apt-cache apt-get arch at atq atrm awk b2sum base32 base64 basename basenc bash bc blkid
bunzip2 busybox bzcat bzcmp bzdiff bzgrep bzip2 bzless bzmore cat chage chattr chcon chfn chgpasswd chgrp chmod
chown chpasswd chroot chsh cksum clear cmp col colcrt colrm column comm cp crontab csplit curl cut dash date dd
delgroup deluser df diff diff3 dig dir dircolors dirname dmesg dpkg dpkg-query du echo ed egrep env expand expr
factor fallocate false fdisk fgrep file find findmnt flock fmt fold free funzip fuser gawk gcc getconf getent git
gpasswd gpg grep groupadd groupdel groupmod groups grpck gunzip gzip hardlink head hexdump host hostid hostname
hostnamectl htop iconv id ifconfig install ionice ip iptables join journalctl jq kill killall killall5 last lastb
ldd less link ln locale logger logname look losetup ls lsattr lsblk lscpu lsmod lsof lspci lzcat lzma make mawk
md5sum mesg mkdir mkfifo mkfs mknod mkswap mktemp modinfo modprobe more mount mountpoint mv namei nano nc netstat
newgrp newusers nice nl nohup nproc nslookup nsenter numfmt od openssl paste passwd patch pathchk perl pgrep php
pidof ping pinky pip3 pkill pmap pr printenv printf ps pstree ptx pwck pwd pwdx python3 rbash readlink realpath
rename.ul renice reset rev rm rmdir rsync ruby run-parts runcon runuser scp screen script sdiff sed seq service
setpriv setsid sg sh sha1sum sha224sum sha256sum sha384sum sha512sum shasum shred shuf slabtop sleep socat sort
split ss ssh ssh-keygen stat stdbuf strace strings stty su sudo sum swapon sync sysctl systemctl tac tail tar
taskset tee telnet tempfile test timedatectl timeout tload tmux top touch tput tr traceroute true truncate tset
tsort tty ul umount uname unexpand uniq unlink unlzma unshare unxz unzip update-rc.d uptime useradd userdel usermod
users vdir vi vim vmstat w wall watch wc wget whereis which who whoami write xargs xxd xz xzcat xzcmp xzdiff xzgrep
xzless yes zcat zcmp zdiff bzegrep bzfgrep editor hd lzcmp lzdiff lzegrep lzfgrep lzgrep lzless
lzmore nawk pager sudoedit xzegrep xzfgrep xzmore zegrep zfgrep zgrep zip zipinfo zless zmore"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
n=0

# keep NAME COMMAND... runs a command with no input and no terminal, and saves what it says.
keep() {
	name=$1
	shift
	status=0
	timeout 10 "$@" </dev/null >"$work/out" 2>"$work/err" || status=$?
	# 124 is a program that waited, 126 and 127 one that did not start.
	case $status in 124 | 126 | 127) return ;; esac
	[ -s "$work/out" ] || [ -s "$work/err" ] || return 0
	cp "$work/out" "$to/$name"
	rm -f "$to/$name.err" "$to/$name.status"
	[ ! -s "$work/err" ] || cp "$work/err" "$to/$name.err"
	[ "$status" = 0 ] || echo "$status" >"$to/$name.status"
	n=$((n + 1))
}

for t in $tools; do
	command -v "$t" >/dev/null 2>&1 || continue
	case $t in
	# These take the flag for something to do, or for the name of something.
	yes | echo | printf | test | true | false | pwd | kill | reset | clear)
		p=$(PATH=/usr/bin:/bin:/usr/sbin:/sbin command -v "/usr/bin/$t" || true)
		[ -n "$p" ] || continue
		keep "$t.help" env -- "$t" --help
		keep "$t.version" env -- "$t" --version
		;;
	*)
		keep "$t.help" "$t" --help
		keep "$t.version" "$t" --version
		;;
	esac
done

if [ $# -eq 0 ] && command -v busybox >/dev/null 2>&1; then
	for t in $(busybox --list); do
		keep "busybox.$t.help" busybox "$t" --help
	done
fi
echo "$n answers in $to" >&2
