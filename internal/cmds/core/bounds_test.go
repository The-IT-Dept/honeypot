package core_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net/netip"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/testkit/bomb"
	"github.com/the-it-dept/honeypot/internal/testkit/raced"
)

// sweep has the generator write programs for a language that a command runs.
func sweep(t *testing.T, l bomb.Lang, n int, command func(src string) string) {
	t.Helper()
	d, _, stop := testkit.Deps()
	defer stop()
	l.Run = func(ctx context.Context, src string) {
		s := svc.NewSession(d.Bus, "ssh", netip.MustParseAddrPort("198.51.100.7:4000"), 22)
		shell.New(shell.Options{Deps: d, Sess: s, User: "root", Stdin: strings.NewReader(""), Stdout: io.Discard, Stderr: io.Discard}).Run(ctx, command(src))
	}
	l.Sweep(t, n)
}

func quoted(program string) func(string) string {
	return func(src string) string { return program + " '" + strings.ReplaceAll(src, "'", `'\''`) + "'" }
}

func calls(f string, a []string) string { return f + "(" + strings.Join(a, ",") + ")" }

func TestPythonIsBounded(t *testing.T) {
	names := strings.Fields("abs all any ascii bin bool bytearray bytes chr dict divmod enumerate eval filter float format frozenset getattr hash hex int len list map max min oct ord pow print repr reversed round set setattr sorted str sum tuple type vars zip slice re.sub re.findall re.split re.match re.compile json.dumps json.loads base64.b64encode base64.b64decode hashlib.sha256 os.path.join struct.pack struct.unpack itertools.product itertools.repeat textwrap.fill textwrap.wrap collections.Counter urllib.parse.quote zlib.compress zlib.decompress binascii.hexlify random.choice string.Template pprint.pformat shlex.split")
	for _, m := range strings.Fields("upper lower title strip split rsplit splitlines join replace find rfind count startswith encode hex format isdigit center ljust zfill partition removeprefix expandtabs translate") {
		names = append(names, "s."+m, "b."+m)
	}
	for _, m := range strings.Fields("extend insert index count sort copy append") {
		names = append(names, "l."+m)
	}
	for _, m := range strings.Fields("add sub mul mod pow lshift floordiv getitem contains eq lt") {
		names = append(names, "operator."+m)
	}
	sweep(t, bomb.Lang{
		Values: []string{"s", "s", "b", "'a'", "''", "b''", "','", "l", "w", "d", "o", "h", "1", "0", "-1", "10**9", "10**4000", "2.5e300", "None", "'%99999999s'", "'{:>99999999}'", "'%s'*1000", "'{0}{0}{0}{0}'", "(s,)*1000", "range(10**9)", "lambda *a:s", "lambda *a:l", "'(a|b)*a{900}'", "'(.)*'", "'>99999999'", "s*2", "l*1000", "[s]*1000", "iter(l)", "str", "s.encode()", "'[1,'*20000"},
		Funcs:  names, Call: calls,
		Whole: func(e string) string {
			return "import re,json,base64,hashlib,os,struct,itertools,textwrap,collections,urllib.parse,zlib,binascii,random,string,pprint,shlex,operator\ns='ab,'*2000000\nb=s.encode()\nl=list(range(50000))\nw=[s[:1000]]*3000\nd=[]\nfor i in range(80): d=[d,d]\no=[]\nfor i in range(60): o=[o,o]\nh={s:s,1:l}\nwhile 1:\n  try: x=" + e + "\n  except Exception: pass\n  try: y=str(x); z=x+x\n  except Exception: pass\n"
		},
	}, 1, quoted("python3 -c"))
}

func TestPerlIsBounded(t *testing.T) {
	sweep(t, bomb.Lang{
		Values: []string{"$s", "$s", "'a'", "''", "','", "@l", "@w", "%h", "$d", "1", "0", "-1", "1e9", "'%99999999s'", "'%s'x1000", "$s x 1000", "(@l) x 1000", "1..1e9", "'A*'", "'N*'", "'H*'", "(\\$s)", "[@l]", "{%h}", "undef", "reverse(@l)", "'(a|b)*a{900}'"},
		Funcs:  strings.Fields("length substr index rindex uc lc ucfirst lcfirst reverse join sprintf pack unpack sort keys values scalar push unshift splice split ord chr hex oct int abs sqrt sprintf print ref defined lc quotemeta crypt map_ grep_ sub_ tr_ rep_ cat_"),
		Call: func(f string, a []string) string {
			x := strings.Join(a, ",")
			switch f {
			case "map_":
				return "map({($_,$_)} " + x + ")"
			case "grep_":
				return "grep({$_ =~ /b+a/} " + x + ")"
			case "sub_":
				return "do{my $t=join('," + "'," + x + "); $t=~s/a/$s/g; $t}"
			case "tr_":
				return "do{my $t=join(''," + x + "); $t=~tr/a-c/d-f/; $t}"
			case "rep_":
				return "(join(''," + x + ") x 100000)"
			case "cat_":
				return "do{my $t=''; $t.=$_ for (" + x + "); $t.$t}"
			}
			return f + "(" + x + ")"
		},
		Whole: func(e string) string {
			return "$s='ab,'x2000000; @l=(1..50000); @w=(substr($s,0,1000))x3000; %h=map{($_,$s)}1..100; $d=[]; $d=[$d,$d] for 1..60; while(1){ eval{ my @x=(" + e + "); my $y=\"@x\"; } }"
		},
	}, 1, quoted("perl -e"))
}

func TestAwkIsBounded(t *testing.T) {
	sweep(t, bomb.Lang{
		Values: []string{"s", "s", `"a"`, `""`, `","`, "1", "0", "-1", "1e9", `"%99999999s"`, `"%*d"`, "p", "s s", `"(a|b)*a"`, "2^1000"},
		Funcs:  strings.Fields("length substr index split_ sub_ gsub_ match sprintf tolower toupper int cat_ join_ field_"),
		Call: func(f string, a []string) string {
			at := func(i int) string { return a[i%len(a)] }
			switch f {
			case "split_":
				return "split(" + at(0) + ",arr," + at(1) + ")"
			case "sub_", "gsub_":
				return strings.TrimSuffix(f, "_") + "(" + at(0) + "," + at(1) + ",t)"
			case "cat_":
				return "(" + strings.Join(a, " ") + ")"
			case "join_":
				return "(t=t " + at(0) + ")"
			case "field_":
				return "($(1000000)=" + at(0) + ")"
			case "length", "tolower", "toupper", "int":
				return f + "(" + at(0) + ")"
			case "index", "match":
				return f + "(" + at(0) + "," + at(1) + ")"
			case "substr":
				return "substr(" + at(0) + "," + at(1) + "," + at(2) + ")"
			}
			return f + "(" + strings.Join(a, ",") + ")"
		},
		Whole: func(e string) string {
			return `BEGIN{s="ab,"; for(i=0;i<18;i++) s=s s; for(i=0;i<1000;i++) p=p "%s"; while(1){ t=s; x=` + e + `; y=x x }}`
		},
	}, 2, quoted("awk"))
}

// Each command gets large files, numbers and patterns as its arguments, whether they make sense to it or not.
func TestCommandsAreBounded(t *testing.T) {
	names := strings.Fields(`sort uniq tr cut paste join fold fmt pr nl expand unexpand column rev tac head tail wc od xxd hexdump strings base64 base32 md5sum sha256sum split csplit comm diff cmp patch sed grep egrep xargs seq printf echo tee cat dd shuf factor bc dc expr awk find stat ls tar gzip gunzip zcat bzip2 xz zip unzip cpio ar look tsort numfmt date env test ed vi perl python3 iconv file du df touch cp mv ln basename dirname realpath readlink yes timeout watch script column cksum sum uuencode dos2unix gawk mawk nano less more ptx`)
	d, _, stop := testkit.Deps()
	defer stop()
	run := func(ctx context.Context, src string) {
		s := svc.NewSession(d.Bus, "ssh", netip.MustParseAddrPort("198.51.100.7:4000"), 22)
		shell.New(shell.Options{Deps: d, Sess: s, User: "root", Stdin: strings.NewReader(""), Stdout: io.Discard, Stderr: io.Discard}).Run(ctx, src)
	}
	run(t.Context(), `cd /tmp; yes 'ab, 1' | head -c 6000000 > l; tr -d '\n' < l > w; yes | tr -d '\n' | head -c 100000 > k; seq 1 200000 > n; printf '[%.0s' $(seq 1 5000) > j; printf '{"a":[%s1]}' "$(yes 1, | head -c 90000 | tr -d '\n')" > o; tar czf a.tgz l w n; gzip -c l > g`)
	bomb.Lang{
		Values: []string{"/tmp/l", "/tmp/l", "/tmp/w", "/tmp/w", "/tmp/k", "/tmp/n", "/tmp/j", "/tmp/o", "/tmp/a.tgz", "/tmp/g", "-n", "-c", "-w", "-s", "-t", "-d", "-e", "-f", "-r", "-i", "-o", "-l", "-k1", "-x", "-u", "-z", "99999999", "999999999999", "1", "0", "-1", "%99999999s", "%099999999d", ",", "''", "a", `"$(cat /tmp/k)"`, "'s/a/&&&&&&&&&&&&&&&&/g'", "'s/.*/&&&&/;s/.*/&&&&/;s/.*/&&&&/'", "'(a|b)*a{900}'", "$(seq 1 3000)", "'x^(9^9^9)'", "'2^99999999'", ".", "'[.[]|.]'", "'[limit(1e9;repeat(1))]'", "'\"a\"*1e9'", "{1..100000}", "/", "-exec", "'{}'", "+", `\;`, "1,99999999p", ":a;N;$!ba;s/a/bb/g", "<(cat /tmp/l)"},
		Funcs:  names,
		Call: func(f string, a []string) string {
			for i, x := range a { // one inside another is a pipeline or a substitution
				if strings.HasPrefix(x, "cat /tmp/") {
					a[i] = `"$(` + x + `)"`
				}
			}
			return "cat /tmp/l | " + f + " " + strings.Join(a, " ")
		},
		Whole: func(e string) string { return "while :; do " + e + "; done" },
		Run:   run,
	}.Sweep(t, 1)

	for _, src := range []string{
		`sort l l l`, `sort -z w`, `sort /dev/zero`, `sed ':a;N;$!ba;s/a/&&&&/g' l`, `sed 's/./&&&&&&&&/g;s/./&&&&&&&&/g;s/./&&&&&&&&/g' w`, `sed 'G;G;G;h;p;p;p' l`, `sed ':a;s/^/xxxxxxxx/;h;G;ta' k`, `awk '{s=s $0} END{print s s s s}' l`, `awk '{a[$0 NR]=$0 $0}' l`,
		`xargs -n1 echo <n`, `xargs echo <l`, `xargs -I{} echo {}{}{}{}{}{}{} <k`, `printf '%*d' 2000000000 1`, `printf '%.*f' 2000000000 1`, `printf '%s' $(seq 1 100000)`, `printf '%99999999s%1$s'`, `paste l l l l l l l l`, `paste -s l`, `paste -d "$(cat k)" n n`, `fold -w1 w`, `fmt -w1 l`, `column -t l`, `column -t w`, `column n`, `pr -m l l l`, `pr -w 99999999 -m l l`, `tac w`, `rev w`, `xxd w`, `xxd -c 99999999 w`, `od -An -w99999999 w`, `od -c w`,
		`head -c 1000000 /dev/zero | tr '\0' a | sed "s/.*/$(printf '&%.0s' $(seq 1 20000))/"`, `sed -z "s/.*/$(printf '&%.0s' $(seq 1 20000))/w x" w`, `head -c 1000000 w | awk "{gsub(/.*/,\"$(printf '&%.0s' $(seq 1 20000))\")}"`, `x=$(head -c 900000 w); y=$(printf '&%.0s' $(seq 1 20000)); echo ${x/*/$y}`,
		`python3 -c "import re; re.sub('(?s).*', r'\g<0>'*20000, 'a'*1000000)"`, `perl -e '$_="a"x1000000; $t=q($&)x20000; eval "s/.*/$t/"'`, `x=$(printf '\\w%.0s' $(seq 1 90000)); mkdir -p $(seq -s/ 1 700); cd $(seq -s/ 1 700); echo ${x@P}`, `find / -printf "$(printf '%%p%.0s' $(seq 1 60000))"`,
		`base64 -w1 w`, `split -l1 n`, `split -b1 w`, `csplit n '/1/' '{*}'`, `bc <<<'2^99999999'`, `bc <<<'x=2;while(1)x=x*x'`, `bc <<<'scale=9999999;1/3'`, `dc -e '2 99999999^p'`, `dc -e '[d*lxx]sx2lxx'`, `expr 99999999999999999999 '*' 99999999999999999999`, `factor 170141183460469231731687303715884105727`, `seq 1 0.000000001 1e12`, `seq -f %99999999g 1 9`, `seq -s "$(cat k)" 1 100000`, `seq -w 1 1e15`, `yes "$(cat k)"`, `diff l n`, `diff n <(seq 200000 -1 1)`, `join <(yes 1) <(yes 1)`, `comm l n`, `head -c 1T /dev/zero | gzip | gunzip | md5sum`, `head -c 1T /dev/zero | xz -9`, `cat /dev/zero | tr '\0' a | rev`, `cat /dev/zero | cut -c1`,
		`dd if=/dev/zero of=x bs=4G count=1000`, `dd if=/dev/zero bs=1000G count=1`, `truncate -s 1T y; md5sum y; sort y; rev y`, `truncate -s 1T y; gzip -k y`, `tar cf - y y y | wc -c`, `shuf -i 1-1000000000000`, `shuf -r l`, `shuf -n 99999999 -r -e a b`, `numfmt --padding=99999999 1`, `numfmt --format=%099999999f 1`, `tsort n`, `look a w`, `date +%99999999Y`, `date "+$(printf %%%%c%.0s $(seq 1 9999))"`, `stat -c "$(printf %%n%.0s $(seq 1 9999))" l l l l`, `stat --printf %99999999n l`, `find / -printf %99999999p`, `find / / / / / / / / -name '*a*b*c*d*' -exec echo "$(cat k)" {} \;`, `ls -laR / / / / / / / /`, `grep -E '(a|b|ab)*c{500}(x?){500}' w`, `grep -o . w`, `grep -b -n -o '' w`, `grep -f n n`, `grep -c -P '(a+)+$' w`, `tr a "$(cat k)" <w`,
		`echo {1..100000000}`, `echo {a..z}{a..z}{a..z}{a..z}{a..z}{a..z}`, `x=$(cat k); y=${x//y/$x}; echo ${y//y/$x}`, `x=aaaa; while :; do x=$x$x; done`, `a=(); while :; do a+=("$(cat k)"); done`, `declare -A m; i=0; while :; do m[$i$(cat k)]=$i; ((i++)); done`, `printf -v x %99999999s; echo ${x// /ab}`, `x=$(cat w); [[ $x =~ ^(a|,|b)*z{900}$ ]]`, `x=$(cat w); [[ $x == *a*b*a*b*a*b*a*b*z ]]`, `x=$(cat w); echo ${x^^}${x,,}${x@Q}${x:1:9}`, `x=$(cat w); echo ${x##*a*b*a*b*z}`, `f(){ f|f& }; f`, `f(){ f "$@" "$@"; }; f a`, `set -- $(cat n); set -- "$@" "$@"; set -- "$@" "$@"; echo "$*"`, `eval "$(cat l)"`, `IFS=a; set -- $(cat w); echo "$#"`, `mapfile -t a <l; echo "${a[@]}" "${a[*]/a/bbbbbbbb}"`, `mapfile -d a -t a <w; printf '%s' "${a[@]@Q}"`, `read -r x </dev/zero`, `read -N 9999999999 x </dev/zero`, `cat <<<"$(cat w)$(cat w)"`, `((x=2**62)); while ((x)); do ((x*=3)); done`, `trap 'kill -USR1 $$' USR1; kill -USR1 $$`, `while :; do (:) & done`, `tee $(seq 1 3000) <l`, `echo "$(cat w)" > z; cat z z z z > zz; cat zz zz zz > z`, `mkfifo p; cat p & while :; do cat l; done > p`, `ulimit -v 1; cat l l l | sort | uniq -c | sort -rn`, `watch -n0 cat l`, `script -c 'cat l' /dev/null`, `ed -s l <<<',s/a/&&&&&&&&/g'`, `vi -es -c '%s/a/&&&&&&&&/g' l`, `patch l <<<"$(diff l n)"`, `cat l | iconv -t UTF-32`, `uniq -c l l2; uniq -D l`, `nl -w 99999999 n`, `expand -t 99999999 <<<$'\ta\ta'`, `unexpand -a w`, `cut -d, -f1-99999999 --output-delimiter="$(cat k)" l`, `cut -c$(seq -s, 1 9999) w`, `ptx w`, `strings -n1 w`, `test "$(cat w)" = "$(cat w)"`, `history -s "$(cat k)"; history`, `alias a="$(cat k)"; alias`, `export X="$(cat k)"; env; env; export -p`, `perl -pe 's/a/a x 1000/ge' l`, `python3 -c 'print("a"*10**10)'`, `zcat g g g g | sort`, `tar xzf a.tgz -O | rev`, `hexdump -e '"%99999999d"' w`, `hexdump -e '99999999/1 "%02x"' w`,
	} {
		bomb.Run(t, src, func(ctx context.Context) { run(ctx, "cd /tmp; while :; do "+src+"; done") })
	}
}

// manySymbols is a program with a hundred thousand symbols that all have the same name of five megabytes.
func manySymbols() []byte {
	le := binary.LittleEndian
	names, table := append([]byte{0}, bytes.Repeat([]byte("a"), 5<<20)...), bytes.Repeat(append([]byte{1}, make([]byte, 23)...), 100_000)
	b := append([]byte("\x7fELF\x02\x01\x01"), make([]byte, 57)...)
	b[16], b[18], b[20], b[52], b[58], b[60], b[62] = 1, 62, 1, 64, 64, 5, 1 // a relocatable file with five sections, whose names are in the first
	le.PutUint64(b[40:], uint64(len(b)+2+len(names)+2*len(table)))
	l := make([]byte, 64)
	for i, x := range [][]byte{{0, 0}, names, table, table} {
		h := make([]byte, 64)
		le.PutUint32(h[4:], []uint32{3, 3, 2, 11}[i])
		le.PutUint64(h[24:], uint64(len(b)))
		le.PutUint64(h[32:], uint64(len(x)))
		h[40] = 2
		l, b = append(l, h...), append(b, x...)
	}
	return append(b, l...)
}

func TestProgramsAreBounded(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	if err := d.Homes.For("198.51.100.7").As(0, 0).WriteFile("/tmp/e", manySymbols(), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, src := range []string{`file e`, `file -i e`, `readelf -a e`, `readelf -sW e`, `readelf --dyn-syms e`, `readelf -h e`, `nm e`, `nm -D e`, `objdump -x e`, `objdump -T e`, `ld e -o x`, `strip e`, `ar r x.a e; nm x.a`, `ldd ./e`, `strings e`, `./e`} {
		bomb.Run(t, src, func(ctx context.Context) {
			s := svc.NewSession(d.Bus, "ssh", netip.MustParseAddrPort("198.51.100.7:4000"), 22)
			shell.New(shell.Options{Deps: d, Sess: s, User: "root", Stdin: strings.NewReader(""), Stdout: io.Discard, Stderr: io.Discard}).Run(ctx, "cd /tmp; while :; do "+src+"; done")
		})
	}
}

// What somebody left on a server may wait and fetch without them, but not keep the processor busy for nobody.
func TestNobodyReckonsForLong(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	for _, src := range []string{`while :; do seq 1 900000 | sort -r | md5sum; done`, `while :; do seq 1 900000 | sort -r | md5sum; done >/dev/null 2>&1 &`} {
		ctx, cancel := context.WithCancel(t.Context())
		s := svc.NewSession(d.Bus, "ssh", netip.MustParseAddrPort("198.51.100.7:4000"), 22)
		time.AfterFunc(200*time.Millisecond, cancel)
		shell.New(shell.Options{Deps: d, Sess: s, User: "root", Stdin: strings.NewReader(""), Stdout: io.Discard, Stderr: io.Discard, Stays: true}).Run(ctx, src)
		cancel()
		time.Sleep(raced.Limit(3 * time.Second))
		for start := time.Now(); ; {
			was := worked()
			time.Sleep(500 * time.Millisecond)
			if worked()-was < 100*time.Millisecond {
				break
			}
			if time.Since(start) > raced.Limit(3*time.Second) {
				t.Fatalf("%s still keeps the processor busy", src)
			}
		}
	}
}

func worked() time.Duration {
	var u syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &u)
	return time.Duration(u.Utime.Nano() + u.Stime.Nano())
}
