package core

import (
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/testkit/raced"
)

// readers are commands that take hostile bytes on standard input, and formats those that take hostile text where @ is.
var (
	readers = []string{"file -k -", "file -i -z -", "gunzip -c", "gzip -l", "bzcat", "xzcat", "zcat -t", "tar tvf -", "tar xf - -C /tmp/fz", "tar --delete -f /tmp/fz/f a", "unzip -l /tmp/fz/f", "unzip -t /tmp/fz/f",
		"unzip -o /tmp/fz/f -d /tmp/fz", "zip -d /tmp/fz/f a", "zip -F /tmp/fz/f", "xxd -r", "xxd -r -p", "xxd -i", "hexdump -C", "strings -n 2 -t x", "od -t x1z", "cksum", "sum", "wc", "column -t", "csplit -s - 2", "numfmt --field=2 --from=auto",
		"date -f -", "sort -V", "sort -h -k 2", "uniq -c", "fmt -w 20", "fold -s -w 9", "pr -2", "nl -b a", "expand", "unexpand -a", "cut -d , -f 2-", "paste -s -d ,", "tac -s a", "ptx", "tsort", "join - /tmp/fz/f",
		"patch -p1", "openssl x509 -noout -text", "openssl rsa -check -noout", "openssl pkey -text -noout", "openssl req -noout -text", "openssl enc -d -aes-256-cbc -k a", "openssl enc -d -base64", "crontab -", "chpasswd -c SHA512", "newusers",
		"jq .", "dc", "iconv -f UTF-8 -t LATIN1", "uudecode -o /dev/null", "base32 -d", "base64 -di", "shuf", "rev", "look a /tmp/fz/f", "dircolors -", "sdiff - /tmp/fz/f", "diff3 - /tmp/fz/f /tmp/fz/f", "cmp - /tmp/fz/f", "comm - /tmp/fz/f"}
	formats = []string{"date -d @", "date +@", "stat -c @ /tmp", "stat --printf @ /tmp", "find /tmp/fz -printf @", "find /tmp/fz -name @", "find /tmp/fz -newermt @", "find /tmp/fz -size @", "find /tmp/fz -regex @", "touch -d @ /tmp/fz/t", "touch -t @ /tmp/fz/t",
		"seq -f @ 3", "seq @", "seq 1 @ 3", "numfmt @", "numfmt --format=@ 1", "head -c @", "tail -n @", "split -n @", "split -b @", "csplit - @", "tr @ a", "tr -d @", "cut -c @", "sort -k @", "sort -t @", "xargs -I @ echo a", "xargs -n @", "hexdump -e @", "od -t @",
		"od -A @", "dd bs=@ count=1", "dd conv=@", "truncate -s @ /tmp/fz/t", "mktemp /tmp/fz/@", "chmod @ /tmp/fz", "chown @ /tmp/fz", "install -m @ /dev/null /tmp/fz/i", "tar cf /dev/null --transform @ /tmp/fz", "tar cf /dev/null --exclude @ /tmp/fz", "tar cf /dev/null --mtime @ /tmp/fz",
		"tar @", "zip - @", "unzip @", "ls --time-style=@ -l /tmp", "ls -I @ /tmp", "ls -w @ /tmp", "du --exclude=@ /tmp/fz", "du -B @ /tmp/fz", "df -B @", "grep -E @", "grep -P @", "grep -F -x @", "expr @ : @", "expr a : @", "printf @ a 1", "basename a @", "nl -s @ -b @", "pr -h @",
		"fold -w @", "fmt -w @", "column -s @ -t", "column -t -N @", "timeout @ true", "openssl @", "openssl passwd -6 -salt @ a", "openssl rand @", "base64 -w @", "xxd -s @ -l 9", "xxd -c @", "shuf -i @", "dirname @", "readlink -f @", "realpath @", "ln -s @ /tmp/fz/l", "mkdir -m @ /tmp/fz/d",
		"chage -E @ root", "usermod -c @ root", "chfn -f @ root", "factor @", "getopt @ -- @", "logger @", "TZ=@ date", "busybox @", "chattr @ /tmp/fz", "mknod @", "tee --output-error=@", "wc --total=@"}
)

func FuzzTools(f *testing.F) {
	for i := range len(readers) + len(formats) {
		f.Add("a b 12\n%-5.3s\\n\x00\x1f\x8b\x08", i)
	}
	for _, s := range []string{"next tuesday -3 days 12:30 +0100", "%-10.3s%b%Y%5Lf%%", `16/1 "%02x " "\n"`, "s/a\\(b*\\)/\\U&\\1/g;s,x,y,", "[[:alpha:]*3]a-z\\101", "-1,3-5,7-", "+0-1", "1k,2M", "a+r,u=x,g-s", "2024-02-30T25:61:00Z", "([a-z]+)*\\1{2,3}", "/x/+1 {3}", "99999999999999999999999K", "", "s///x", "[=", "[[:]"} {
		for k := range formats {
			f.Add(s, len(readers)+k)
		}
	}
	d, _, stop := testkit.Deps()
	f.Cleanup(stop)
	f.Fuzz(func(t *testing.T, s string, which int) {
		if which < 0 || len(s) > 4<<10 {
			return
		}
		var argv []string
		in := s
		if which %= len(readers) + len(formats); which < len(readers) {
			argv = strings.Fields(readers[which])
			testkit.RunWith(d, "root", "mkdir", "", "-p", "/tmp/fz")
			testkit.RunWith(d, "root", "tee", s, "/tmp/fz/f")
		} else {
			argv = strings.Fields(formats[which-len(readers)])
			for i, a := range argv {
				argv[i] = strings.ReplaceAll(a, "@", strings.ReplaceAll(s, "\x00", ""))
			}
			if z, ok := strings.CutPrefix(argv[0], "TZ="); ok {
				argv = []string{"env", "TZ=" + z, "date", "-d", "2024-07-01 12:00"}
			}
			in = "a b c\n1 2 3\n"
		}
		start := time.Now()
		testkit.RunWith(d, "root", argv[0], in, argv[1:]...)
		if d := time.Since(start); d > raced.Limit(5*time.Second) {
			t.Errorf("%q with %q took %v", argv, in, d)
		}
	})
}
