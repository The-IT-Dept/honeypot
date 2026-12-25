package core

import (
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/textdiff"
)

// complaint is a command that must fail, saying exactly this.
type complaint struct {
	name   string
	stdin  string
	args   []string
	want   string
	status int
}

func complain(t *testing.T, tests []complaint) {
	t.Helper()
	d, _, stop := testkit.Deps()
	defer stop()
	for _, c := range tests {
		_, errs, st := testkit.RunWith(d, "root", c.name, c.stdin, c.args...)
		if errs != c.want || st != c.status {
			t.Errorf("%s %q\n got %q, status %d\nwant %q, status %d", c.name, c.args, errs, st, c.want, c.status)
		}
	}
}

func TestTextTools(t *testing.T) {
	const abc = "a\nb\nc\nd\n"
	check(t, []cmdTest{
		{"cat", "a\n\n\n\nb\tc\x01\xff", a("-A"), "a$\n$\n$\n$\nb^Ic^AM-^?"},
		{"cat", "a\n\n\n\nb\n", a("-sn"), "     1\ta\n     2\t\n     3\tb\n"},
		{"cat", "a\n\nb\n", a("-b"), "     1\ta\n\n     2\tb\n"},
		{"tac", "a\nb\nc", nil, "cb\na\n"},
		{"nl", "a\n\nb\n", nil, "     1\ta\n       \n     2\tb\n"},
		{"nl", "a\n\nb\n", a("-ba", "-w2", "-s:"), " 1:a\n 2:\n 3:b\n"},
		{"head", abc, a("-n2"), "a\nb\n"},
		{"head", abc, a("-1"), "a\n"},
		{"head", abc, a("-n", "-1"), "a\nb\nc\n"},
		{"head", abc, a("-c", "3"), "a\nb"},
		{"tail", abc, a("-n", "2"), "c\nd\n"},
		{"tail", abc, a("-n", "+3"), "c\nd\n"},
		{"tail", abc, a("-1"), "d\n"},
		{"tail", abc, a("-c3"), "\nd\n"},
		{"wc", "a b\nc\n", nil, "      2       3       6\n"},
		{"wc", "a b\nc\n", a("-l"), "2\n"},
		{"wc", "h\xc3\xa9\n", a("-m"), "3\n"},
		{"wc", "a\tb\nccc\n", a("-L"), "9\n"},
		{"sort", "b\na\nC\n10\n9\n", nil, "10\n9\nC\na\nb\n"},
		{"sort", "10\n9\n-1\n1.5\n", a("-n"), "-1\n1.5\n9\n10\n"},
		{"sort", "1K\n2M\n3\n", a("-rh"), "2M\n1K\n3\n"},
		{"sort", "a 2\nb 1\na 1\n", a("-k2,2n", "-k1,1r"), "b 1\na 1\na 2\n"},
		{"sort", "x:3\ny:1\n", a("-t:", "-k2"), "y:1\nx:3\n"},
		{"sort", "b\na\nb\n", a("-u"), "a\nb\n"},
		{"sort", "v1.10\nv1.9\n", a("-V"), "v1.9\nv1.10\n"},
		{"uniq", "a\na\nb\n", a("-c"), "      2 a\n      1 b\n"},
		{"uniq", "a\na\nb\n", a("-d"), "a\n"},
		{"uniq", "a\na\nb\n", a("-u"), "b\n"},
		{"cut", "a:b:c\nplain\n", a("-d:", "-f2-"), "b:c\nplain\n"},
		{"cut", "a:b:c\nplain\n", a("-d", ":", "-f", "1,3", "-s"), "a:c\n"},
		{"cut", "abcdef\n", a("-c1-2,5"), "abe\n"},
		{"cut", "a:b:c\n", a("-d:", "-f1,3", "--output-delimiter=/"), "a/c\n"},
		{"cut", "a b c\n", a("--complement", "-d ", "-f2"), "a c\n"},
		{"tr", "hello", a("a-y", "b-z"), "ifmmp"},
		{"tr", "a  b   c", a("-s", " "), "a b c"},
		{"tr", "a1b2", a("-d", "0-9"), "ab"},
		{"tr", "a1b2\n", a("-dc", "[:digit:]\\n"), "12\n"},
		{"tr", "abc", a("[:lower:]", "[:upper:]"), "ABC"},
		{"tr", "abc", a("a-c", "x"), "xxx"},
		{"rev", "abc\nx\n", nil, "cba\nx\n"},
		{"fold", "abcdef\n", a("-w4"), "abcd\nef\n"},
		{"fold", "ab cd ef\n", a("-sw6"), "ab cd \nef\n"},
		{"fmt", "a b\nc d\n\ne\n", nil, "a b c d\n\ne\n"},
		{"expand", "a\tb\n", a("-t4"), "a   b\n"},
		{"column", "a b\nccc d\n", a("-t"), "a    b\nccc  d\n"},
		{"paste", "1\n2\n3\n", a("-sd,"), "1,2,3\n"},
		{"paste", "1\n2\n3\n4\n", a("-", "-"), "1\t2\n3\t4\n"},
		{"tee", "x\n", a("/tmp/t"), "x\n"},
		{"seq", "", a("3"), "1\n2\n3\n"},
		{"seq", "", a("-s", " ", "0", "0.25", "1"), "0.00 0.25 0.50 0.75 1.00\n"},
		{"seq", "", a("-f", "%03g", "9", "10"), "009\n010\n"},
		{"seq", "", a("-w", "-1", "1"), "-1\n00\n01\n"},
		{"factor", "", a("360", "18446744073709551557"), "360: 2 2 2 3 3 5\n18446744073709551557: 18446744073709551557\n"},
	})
	complain(t, []complaint{
		{"cat", "", a("/nope", "/etc"), "cat: /nope: No such file or directory\ncat: /etc: Is a directory\n", 1},
		{"head", "", a("/nope"), "head: cannot open '/nope' for reading: No such file or directory\n", 1},
		{"head", "", a("-n", "x"), "head: invalid number of lines: ‘x’\n", 1},
		{"cut", "x", nil, "cut: you must specify a list of bytes, characters, or fields\nTry 'cut --help' for more information.\n", 1},
		{"tr", "x", a("a"), "tr: missing operand after ‘a’\nTwo strings must be given when translating.\nTry 'tr --help' for more information.\n", 1},
		{"sort", "", a("/nope"), "sort: cannot read: /nope: No such file or directory\n", 2},
		{"ls", "", a("-y"), "ls: invalid option -- 'y'\nTry 'ls --help' for more information.\n", 2},
		{"cat", "", a("--nope"), "cat: unrecognized option '--nope'\nTry 'cat --help' for more information.\n", 1},
	})
}

func TestGrepWords(t *testing.T) {
	b := newBox(t)
	b.want("printf '[16] .text\\na16] x\\n[16]b\\n' | grep -w '16]\\|30]'; echo '/dev/sda1 on /raid type' | grep -ow /raid; echo '/raid2 /raid' | grep -bow /raid; echo 'aa=b' | grep -w =b; echo $?; echo foofoo foo_ foo | grep -bow foo", "[16] .text\n/raid\n7:/raid\n1\n12:foo\n")
}

func TestGrep(t *testing.T) {
	const in = "root:x:0\nbin:x:1\nRoot beer\n"
	check(t, []cmdTest{
		{"grep", in, a("root"), "root:x:0\n"},
		{"grep", in, a("-i", "^root"), "root:x:0\nRoot beer\n"},
		{"grep", in, a("-c", "x"), "2\n"},
		{"grep", in, a("-vn", "x"), "3:Root beer\n"},
		{"grep", in, a("-o", "[0-9]"), "0\n1\n"},
		{"grep", in, a("-E", "-m1", "(root|bin):"), "root:x:0\n"},
		{"grep", "a.b\naxb\n", a("-F", "a.b"), "a.b\n"},
		{"grep", in, a("-e", "bin", "-e", "beer"), "bin:x:1\nRoot beer\n"},
		{"grep", "a\nb\nc\nd\ne\n", a("-A1", "-B1", "c"), "b\nc\nd\n"},
		{"grep", "a\nb\nc\nd\ne\n", a("-n", "-C1", "-e", "a", "-e", "e"), "1:a\n2-b\n--\n4-d\n5:e\n"},
		{"grep", in, a("-q", "bin"), ""},
		{"grep", "foo\\|bar\nbar\n", a(`foo\|bar`), "foo\\|bar\nbar\n"},
		{"grep", "a1\n", a("-P", `a\d$`), "a1\n"},
	})
	out, errs, st := testkit.Run("grep", "\x00root\n", "root")
	if out != "grep: (standard input): binary file matches\n" && errs != "grep: (standard input): binary file matches\n" || st != 0 {
		t.Errorf("binary input: %q %q %d", out, errs, st)
	}
	if _, errs, st = testkit.Run("grep", "", "x", "/nope"); errs != "grep: /nope: No such file or directory\n" || st != 2 {
		t.Errorf("%q %d", errs, st)
	}
	if _, _, st = testkit.Run("grep", "a\n", "b"); st != 1 {
		t.Errorf("no match gives %d", st)
	}
	if out, errs, _ = testkit.Run("egrep", in, "^(root|bin):x:[0-9]+$"); out != "root:x:0\nbin:x:1\n" || errs != "" {
		t.Errorf("egrep: %q %q", out, errs)
	}
	if out, _, _ = testkit.Run("grep", "", "-H", "^root", "/etc/passwd"); out != "/etc/passwd:root:x:0:0:root:/root:/bin/bash\n" {
		t.Errorf("got %q", out)
	}
}

func TestDumpsAndDigests(t *testing.T) {
	const hello = "hello world 12345\n"
	check(t, []cmdTest{
		{"xxd", hello, nil, "00000000: 6865 6c6c 6f20 776f 726c 6420 3132 3334  hello world 1234\n00000010: 350a                                     5.\n"},
		{"xxd", "hi", a("-p"), "6869\n"},
		{"xxd", "68 69\n", a("-r", "-p"), "hi"},
		{"xxd", "00000000: 6869                                     hi\n", a("-r"), "hi"},
		{"xxd", hello, a("-s", "6", "-l", "5"), "00000006: 776f 726c 64                             world\n"},
		{"xxd", "\x05", a("-b"), "00000000: 00000101                                               .\n"},
		{"hexdump", hello, a("-C"), "00000000  68 65 6c 6c 6f 20 77 6f  72 6c 64 20 31 32 33 34  |hello world 1234|\n00000010  35 0a                                             |5.|\n00000012\n"},
		{"od", hello, a("-c"), "0000000   h   e   l   l   o       w   o   r   l   d       1   2   3   4\n0000020   5  \\n\n0000022\n"},
		{"od", "\x01\x02\x03\x04", a("-An", "-tx4"), " 04030201\n"},
		{"od", "hi", a("-A", "x", "-t", "x1"), "000000 68 69\n000002\n"},
		{"strings", "\x00\x01abcd\x00abc\x00hello there\xff", nil, "abcd\nhello there\n"},
		{"md5sum", "", nil, "d41d8cd98f00b204e9800998ecf8427e  -\n"},
		{"sha1sum", "abc", nil, "a9993e364706816aba3e25717850c26c9cd0d89d  -\n"},
		{"sha256sum", "abc", nil, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  -\n"},
		{"cksum", "123456789", nil, "930766865 9\n"},
		{"base64", "hello\n", nil, "aGVsbG8K\n"},
		{"base64", "aGVs\nbG8K\n", a("-d"), "hello\n"},
		{"base64", strings.Repeat("a", 60), nil, "YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFh\nYWFh\n"},
		{"base64", strings.Repeat("a", 60), a("-w0"), strings.Repeat("YWFh", 20)},
		{"base32", "hello", nil, "NBSWY3DP\n"},
	})
	complain(t, []complaint{{"base64", "!!!", a("-d"), "base64: invalid input\n", 1}})
}

func TestSums(t *testing.T) {
	check(t, []cmdTest{
		{"expr", "", a("7", "%", "4", "+", "2", "*", "3"), "9\n"},
		{"expr", "", a("(", "1", "+", "2", ")", "*", "3"), "9\n"},
		{"expr", "", a("99999999999999999999", "+", "1"), "100000000000000000000\n"},
		{"expr", "", a("foo.tar.gz", ":", `.*\.\(.*\)`), "gz\n"},
		{"expr", "", a("match", "abc", "ab"), "2\n"},
		{"expr", "", a("index", "abc", "xc"), "3\n"},
		{"bc", "scale=3\n22/7\n2^10; 7%3\n", nil, "3.142\n1024\n.001\n"},
		{"bc", "x=3\nx+=2\nx\nx++\n-5/2\n", nil, "5\n5\n-2\n"},
		{"bc", "1.10+1.1; .5; 1/3\n", nil, "2.20\n.5\n0\n"},
		{"bc", "2^64 /* a comment */ - 1 # another\n", nil, "18446744073709551615\n"},
		{"bc", "4*a(1)\ne(1)\nl(2)\ns(1)\n", a("-l"), "3.14159265358979323844\n2.71828182845904523536\n.69314718055994530941\n.84147098480789650665\n"},
	})
	complain(t, []complaint{
		{"expr", "", a("1", "/", "0"), "expr: division by zero\n", 2},
		{"expr", "", a("a", "+", "1"), "expr: non-integer argument\n", 2},
		{"expr", "", a("0"), "", 1},
		{"expr", "", a("1", "2"), "expr: syntax error: unexpected argument ‘2’\n", 2},
		{"bc", "9^9^9\n1 +\n", nil, "Runtime error (func=(main), adr=0): exponent too large in raise\n(standard_in) 2: syntax error\n", 0},
	})
}

// What people make to see how fast a disk and a processor are is read at once, and not a trickle.
func TestLargeFilesAreFast(t *testing.T) {
	b := newBox(t)
	b.want("dd if=/dev/zero of=/tmp/z bs=1M count=256 2>/dev/null; sha256sum /tmp/z", "a6d72ac7690f53be6ae46ba88506bd97302a093f7108472bd9efc3cefda06484  /tmp/z\n")
	b.want("dd if=/tmp/z of=/dev/null bs=1M 2>&1 | head -2", "256+0 records in\n256+0 records out\n")
	b.want("cat /tmp/z | wc -c", "268435456\n")
}

func TestDiffAndCmp(t *testing.T) {
	b := newBox(t)
	defer b.stop()
	b.want(`cd /tmp; printf 'a\nb\nc\nd\n' > 1; printf 'a\nX\nc\nd\ne' > 2; diff 1 2; echo $?`,
		"2c2\n< b\n---\n> X\n4a5\n> e\n\\ No newline at end of file\n1\n")
	b.want(`cd /tmp; touch -d '2026-01-02 03:04:05' 1 2; diff -u 1 2`, "--- 1\t2026-01-02 03:04:05.000000000 +0000\n+++ 2\t2026-01-02 03:04:05.000000000 +0000\n"+
		"@@ -1,4 +1,5 @@\n a\n-b\n+X\n c\n d\n+e\n\\ No newline at end of file\n")
	b.want(`cd /tmp; diff 1 1; echo $?; diff -q 1 2; cmp 1 2; cmp -s 1 2; echo $?; diff 1 none; echo $?`,
		"0\nFiles 1 and 2 differ\n1 2 differ: byte 3, line 2\n1\ndiff: none: No such file or directory\n2\n")
	b.want(`cd /tmp; mkdir -p x y; echo 1 > x/a; echo 2 > y/a; echo 3 > y/b; diff -r x y`, "diff -r x/a y/a\n1c1\n< 1\n---\n> 2\nOnly in y: b\n")
	b.want(`cd /tmp; seq 1 40000 > big; (echo z; seq 2 40000) > new; diff big new; (seq 2 2 40000; echo z) > even; diff big even | tail -1`, "1c1\n< 1\n---\n> z\n> z\n")
}

// Whatever two files hold, applying the differences to the first has to give the second.
func FuzzDiff(f *testing.F) {
	f.Add("a\nb\nc\n", "a\nc\nd\n")
	f.Add("", "x")
	f.Add("a\na\na\nb\n", "b\na\na\n")
	f.Fuzz(func(t *testing.T, x, y string) {
		if len(x)+len(y) > 2000 {
			return
		}
		la, lb := strings.SplitAfter(x, "\n"), strings.SplitAfter(y, "\n")
		var got []string
		at := 0
		for _, e := range textdiff.Compare(nil, la, lb) {
			got = append(append(got, la[at:e.A1]...), lb[e.B1:e.B2]...)
			at = e.A2
		}
		if got = append(got, la[at:]...); strings.Join(got, "") != y {
			t.Errorf("%q to %q gave %q", x, y, got)
		}
	})
}

func FuzzCalculators(f *testing.F) {
	f.Add("scale=5;l(2)^3%7\n-x++;obase=2;.7")
	f.Add("s(9999999);e(4999);99^99^9;sqrt(-1)")
	f.Add("(((1)))/0&&!2||3")
	d, _, stop := testkit.Deps()
	f.Cleanup(stop)
	f.Fuzz(func(t *testing.T, src string) {
		if len(src) < 500 {
			testkit.RunWith(d, "root", "bc", src, "-l")
			testkit.RunWith(d, "root", "expr", "", strings.Fields(src)...)
			testkit.RunWith(d, "root", "date", "", "-d", src)
			testkit.RunWith(d, "root", "seq", "", append(strings.Fields(src), "1")...)
		}
	})
}
