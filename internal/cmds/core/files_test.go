package core

import (
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/testkit"
)

func TestListing(t *testing.T) {
	b := newBox(t)
	defer b.stop()
	b.want(`mkdir -p /tmp/l/sub; cd /tmp/l; printf 12345 > file; echo x > 'a b'; printf '#!/bin/sh\n' > run; chmod 755 run; ln -s file link; ln -s gone broken; touch .hid; mkfifo p 2>/dev/null
		touch -h -d '2026-12-01 10:20' * .hid . sub; chmod 4755 run; chmod 1777 sub`, "")
	b.want(`cd /tmp/l; ls`, "a b\nbroken\nfile\nlink\nrun\nsub\n")
	b.want(`cd /tmp/l; ls -A | head -1; ls -d .; ls -m; ls -p | tail -1; ls -F`, ".hid\n.\na b, broken, file, link, run, sub\nsub/\na b\nbroken@\nfile\nlink@\nrun*\nsub/\n")
	b.want(`cd /tmp/l; ls -l | sed 's/\(^l.*\) 4 .* \(.* ->\)/\1 4 \2/'`, "total 16\n-rw-r--r-- 1 root root    2 Dec  1 10:20 a b\nlrwxrwxrwx 1 root root    4 broken -> gone\n"+
		"-rw-r--r-- 1 root root    5 Dec  1 10:20 file\nlrwxrwxrwx 1 root root    4 link -> file\n"+
		"-rwsr-xr-x 1 root root   10 Dec  1 10:20 run\ndrwxrwxrwt 2 root root 4096 Dec  1 10:20 sub\n")
	b.want(`cd /tmp/l; ls -lhn file; ls -gG file; ls -s file; ls -Q file; touch -d 2020-02-03 file; ls -l file`,
		"-rw-r--r-- 1 0 0 5 Dec  1 10:20 file\n-rw-r--r-- 1 5 Dec  1 10:20 file\n4 file\n\"file\"\n-rw-r--r-- 1 root root 5 Feb  3  2020 file\n")
	b.want(`cd /tmp/l; ls -t | tail -1; ls -S | head -1; ls -r | head -1; ls nope file; echo $?`,
		"file\nsub\nsub\nls: cannot access 'nope': No such file or directory\nfile\n2\n")
	if out := b.typed("ls --color=auto /tmp/l; ls -l /tmp/l/a*", ""); !strings.Contains(out, "'a b'") || !strings.Contains(out, "\x1b[30;42msub\x1b[0m") || !strings.Contains(out, "\x1b[37;41mrun\x1b[0m") {
		t.Errorf("on a terminal: %q", out)
	}
}

func TestStatAndFile(t *testing.T) {
	b := newBox(t)
	defer b.stop()
	b.want(`cd /tmp; echo hello > f; chmod 640 f; touch -d '2026-01-02 03:04:05' f; stat -c '%n %s %a %A %U:%G %u:%g %F %Y %h' f; stat -c %F /tmp /dev/null /bin`,
		"f 6 640 -rw-r----- root:root 0:0 regular file 1767323045 1\ndirectory\ncharacter special file\nsymbolic link\n")
	b.want(`cd /tmp; stat f | grep -v Device; stat none; echo $?`, "  File: f\n  Size: 6         \tBlocks: 8          IO Block: 4096   regular file\n"+
		"Access: (0640/-rw-r-----)  Uid: (    0/    root)   Gid: (    0/    root)\nAccess: 2026-01-02 03:04:05.000000000 +0000\n"+
		"Modify: 2026-01-02 03:04:05.000000000 +0000\nChange: 2026-01-02 03:04:05.000000000 +0000\n Birth: 2026-01-02 03:04:05.000000000 +0000\n"+
		"stat: cannot statx 'none': No such file or directory\n1\n")
	b.want(`cd /tmp; printf '#!/bin/bash\necho\n' > s; printf '\x1f\x8b\x08\0' > g; : > e; file s f e none; file -b s; file - < f; file -bi f`,
		"s:    Bourne-Again shell script, ASCII text executable\nf:    ASCII text\ne:    empty\nnone: cannot open `none' (No such file or directory)\n"+
			"Bourne-Again shell script, ASCII text executable\n/dev/stdin: ASCII text\ntext/plain; charset=us-ascii\n")
	b.want(`file -b /bin/ls | cut -d, -f1-3`, "ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV)\n")
}

func TestMovingThingsAbout(t *testing.T) {
	b := newBox(t)
	defer b.stop()
	b.want(`cd /tmp; mkdir a; echo 1 > a/x; cp a b; cp -r a b; cp a/x a/y; mv -v a/y b/z; ls b; cat b/z; cp none c; mv none c; cp a/x a/x`,
		"cp: -r not specified; omitting directory 'a'\nrenamed 'a/y' -> 'b/z'\nx\nz\n1\ncp: cannot stat 'none': No such file or directory\n"+
			"mv: cannot stat 'none': No such file or directory\ncp: 'a/x' and 'a/x' are the same file\n")
	b.want(`cd /tmp; mkdir a; mkdir n/o; mkdir -pv n/o; rmdir a; rm a; rm -v a/x; rmdir a b; rm; rm -rf b n none; rm none; ls -d a b n`,
		"mkdir: cannot create directory ‘a’: File exists\nmkdir: cannot create directory ‘n/o’: No such file or directory\nmkdir: created directory 'n'\nmkdir: created directory 'n/o'\n"+
			"rmdir: failed to remove 'a': Directory not empty\nrm: cannot remove 'a': Is a directory\nremoved 'a/x'\nrmdir: failed to remove 'b': Directory not empty\n"+
			"rm: missing operand\nTry 'rm --help' for more information.\nrm: cannot remove 'none': No such file or directory\n"+
			"ls: cannot access 'a': No such file or directory\nls: cannot access 'b': No such file or directory\nls: cannot access 'n': No such file or directory\n")
	b.want(`cd /tmp; rm -rf /; rm -rf .; echo x > q; chmod 7777 q; stat -c %a q; chmod u=rw,go= q; stat -c %a q; chmod -v +x q; chmod zz q; chown nobody:nogroup q; stat -c %U:%G q; chown nosuch q`,
		"rm: it is dangerous to operate recursively on '/'\nrm: use --no-preserve-root to override this failsafe\nrm: refusing to remove '.' or '..' directory: skipping '.'\n"+
			"7777\n600\nmode of 'q' changed from 0600 (rw-------) to 0711 (rwx--x--x)\nchmod: invalid mode: ‘zz’\nTry 'chmod --help' for more information.\nnobody:nogroup\nchown: invalid user: ‘nosuch’\n")
	b.want(`cd /tmp; ln -s q s; readlink s; readlink -f s; readlink q; echo $?; ln -s q s; realpath s ../etc/./passwd; basename /a/b.sh .sh; dirname a /a/b/; mktemp -u /tmp/zXXXX | wc -c`,
		"q\n/tmp/q\n1\nln: failed to create symbolic link 's': File exists\n/tmp/q\n/etc/passwd\nb\n.\n/a\n11\n")
	if out, _ := b.as("mallory", "echo x > /etc/x; rm /etc/passwd; mkdir /root/x; touch /etc/passwd; cp /etc/shadow .; kill 1; cd /tmp; rm q"); strings.Count(out, "Permission denied") < 5 {
		t.Errorf("another user got\n%s", out)
	}
}

// chattr +i is how attackers keep their files from each other, and they check that it worked.
func TestAttributesHold(t *testing.T) {
	b := newBox(t)
	defer b.stop()
	out, _ := b.as("root", `cd /tmp; echo 1 > f; mkdir d; chattr +i f d; lsattr f; rm -f f; mv f g; echo 2 | tee f; sed -i s/1/2/ f; touch d/x; cp /etc/hostname f; cat f; chattr -i f; echo 3 | tee f; rm f; ls f`)
	for _, want := range []string{"----i---------e------- f\nrm: cannot remove 'f': Operation not permitted\nmv: cannot move 'f' to 'g': Operation not permitted\ntee: f: Operation not permitted\n2\nsed: cannot rename ./sed",
		"touch: cannot touch 'd/x': Operation not permitted\ncp: cannot create regular file 'f': Operation not permitted\n1\n3\nls: cannot access 'f': No such file or directory\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in\n%s", want, out)
		}
	}
	b.want(`chattr -R -ia /tmp; chattr +a /tmp/none; lsattr -d /etc`, "chattr: No such file or directory while trying to stat /tmp/none\n--------------e------- /etc\n")
	b.want(`cd /tmp; echo 1 > g; chattr +a g; echo 2 | tee -a g; echo 3 | tee g; rm g; cat g`, "2\ntee: g: Operation not permitted\n3\nrm: cannot remove 'g': Operation not permitted\n1\n2\n")
	if !Protected(b.sys(), "/tmp/g", false) || Protected(b.sys(), "/tmp/g", true) || Protected(b.sys(), "/etc/passwd", false) {
		t.Error("Protected disagrees with chattr")
	}
}

func TestFindAndXargs(t *testing.T) {
	b := newBox(t)
	defer b.stop()
	b.want(`mkdir -p /tmp/t/a/b /tmp/t/c; cd /tmp/t; echo 1 > a/one.txt; echo 22 > a/b/two.TXT; : > c/empty; chmod 755 c/empty; touch -d '10 days ago' a/one.txt; ln -s a l`, "")
	for _, c := range [][2]string{
		{"", ".\n./a\n./a/b\n./a/b/two.TXT\n./a/one.txt\n./c\n./c/empty\n./l\n"},
		{"-name '*.txt'", "./a/one.txt\n"},
		{"-iname '*.txt' -type f", "./a/b/two.TXT\n./a/one.txt\n"},
		{"-type d -maxdepth 1 2>/dev/null", ".\n./a\n./c\n"},
		{"-mindepth 2 -type d", "./a/b\n"},
		{"-mtime +7", "./a/one.txt\n"},
		{"-size +2c -type f", "./a/b/two.TXT\n"},
		{"-empty -type f", "./c/empty\n"},
		{"-perm -111 -type f", "./c/empty\n"},
		{"-perm /222 -name one.txt -o -name l", "./a/one.txt\n./l\n"},
		{`\( -name a -o -name c \) -prune -o -print`, ".\n./l\n"},
		{"! -type d ! -type f", "./l\n"},
		{"-name one.txt -exec cat {} \\; -exec echo got {} +", "1\ngot ./a/one.txt\n"},
		{"-type f -print0 | xargs -0 wc -l | tail -1", "2 total\n"},
		{"-name one.txt -printf '%p %s %m %f\\n'", "./a/one.txt 2 644 one.txt\n"},
		{"-user nobody", ""},
		{"-path './a/*' -name '*o*'", "./a/b/two.TXT\n./a/one.txt\n"},
		{"-name two.TXT -delete; ls a/b", ""},
		{"-nope", "find: unknown predicate `-nope'\n"},
		{"none 2>&1", "find: ‘none’: No such file or directory\n"},
	} {
		if strings.HasPrefix(c[0], "none") {
			b.want("cd /tmp/t; find "+c[0], c[1])
			continue
		}
		b.want("cd /tmp/t; find . "+c[0], c[1])
	}
	b.want(`echo a b c | xargs -n2 echo x; printf 'a b\nc\n' | xargs -I{} echo '<{}>'; echo | xargs echo none; echo | xargs -r echo none; echo 1 2 | xargs -t rm 2>&1 | head -1; echo x | xargs nosuch; echo $?`,
		"x a b\nx c\n<a b>\n<c>\nnone\nrm 1 2\nxargs: nosuch: No such file or directory\n127\n")
}

func TestCopyingBlocks(t *testing.T) {
	b := newBox(t)
	defer b.stop()
	out, _ := b.as("root", `cd /tmp; dd if=/bin/busybox bs=22 count=1 2>e | od -An -tx1; cat e; dd if=/dev/zero of=z bs=1k count=4 2>/dev/null; stat -c %s z; printf ab | dd of=z conv=notrunc seek=1 bs=1 2>/dev/null; head -c 4 z | od -An -c; dd if=none; dd bs=x`)
	for _, want := range []string{" 7f 45 4c 46 02 01 01 00 00 00 00 00 00 00 00 00\n 03 00 3e 00 01 00\n", "1+0 records in\n1+0 records out\n22 bytes copied, ", "\n4096\n", "  \\0   a   b  \\0\n",
		"dd: failed to open 'none': No such file or directory\n", "dd: invalid number: ‘x’\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in\n%s", want, out)
		}
	}
	// A huge speed test ends soon and says what was asked of it.
	out, _ = b.as("root", `dd if=/dev/zero of=/tmp/test bs=1G count=1 oflag=dsync; dd if=/dev/zero of=/dev/null bs=1M count=10`)
	if !strings.Contains(out, "1073741824 bytes (1.1 GB, 1.0 GiB) copied, ") || !strings.Contains(out, "10485760 bytes (10 MB, 10 MiB) copied, ") {
		t.Errorf("got %s", out)
	}
}

func TestWatchingAFile(t *testing.T) {
	b := newBox(t)
	defer b.stop()
	b.want(`cd /tmp; echo a > f; (sleep 0.3; echo b >> f) & timeout 1.5 tail -f f`, "a\nb\n")
}

func FuzzSmallLanguages(f *testing.F) {
	f.Add("-name '*' -o -size +3k ( -perm 777 )", 0)
	f.Add("u+rwx,g-s,o=t 17777 a=X", 1)
	f.Add("%a %b %c %-5.3s%%", 2)
	d, _, stop := testkit.Deps()
	f.Cleanup(stop)
	f.Fuzz(func(t *testing.T, s string, which int) {
		if len(s) > 200 {
			return
		}
		w := strings.Fields(s)
		switch which {
		case 0:
			testkit.RunWith(d, "root", "find", "", append([]string{"/tmp"}, w...)...)
		case 1:
			testkit.RunWith(d, "root", "chmod", "", append(w, "/tmp")...)
		case 2:
			testkit.RunWith(d, "root", "stat", "", "-c", s, "/tmp")
			testkit.RunWith(d, "root", "date", "", "+"+s)
			testkit.RunWith(d, "root", "find", "", "/tmp", "-printf", s)
		case 3:
			testkit.RunWith(d, "root", "tr", s, append(w, "a")...)
			testkit.RunWith(d, "root", "cut", s, "-f", s)
			testkit.RunWith(d, "root", "hexdump", s, "-e", s)
			testkit.RunWith(d, "root", "sort", s, "-k", s)
			testkit.RunWith(d, "root", "xargs", s)
			testkit.RunWith(d, "root", "xxd", s, "-r")
			testkit.RunWith(d, "root", "od", s, "-t", s)
		}
	})
}

func TestSplit(t *testing.T) {
	b := newBox(t)
	defer b.stop()
	b.want("cd /tmp; mkdir s; cd s; printf 'a\\nb\\nc\\n' | split -l 2; head x*; printf 1234567 | split -d -n 3 - p.; head -c 9 p.0*; echo; split -n x </dev/null; split -n 0 </dev/null",
		"==> xaa <==\na\nb\n\n==> xab <==\nc\n==> p.00 <==\n123\n==> p.01 <==\n45\n==> p.02 <==\n67\n"+
			"split: invalid number of chunks: \u2018x\u2019\nsplit: invalid number of chunks: \u20180\u2019\n")
	// Names grow rather than wrapping round to the first file.
	b.want("rm *; seq 700 | split -l 1; ls | wc -l; cat xaa xyz xzaaa; rm *; seq 11 | split -d -a 1 -l 1; echo $?", "700\n1\n650\n651\nsplit: output file suffixes exhausted\n1\n")
	b.want("rm *; seq 5000 | split -l 1; ls | wc -l; split -n 99999999999999999999 /etc/passwd y; ls y* | wc -l", "split: xzbzy: No space left on device\n2000\nsplit: yaaaaacyy: No space left on device\n2000\n")
}
