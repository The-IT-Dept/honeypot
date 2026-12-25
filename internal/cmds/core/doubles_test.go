package core_test

import (
	"strconv"
	"testing"

	"github.com/the-it-dept/honeypot/internal/testkit/bomb"
)

// TestDoubles has values that are made of themselves, again and again, in each of the languages there are: whatever is not
// counted once is not counted ninety times, and is twice as large each time.
func TestDoubles(t *testing.T) {
	var l []string
	for _, e := range []string{`$x$x`, `$(printf %q "$x$x")`, `$(echo "$x$x")`, `${x//\"/\"\"}`, `${x@Q}${x@Q}`, `$(echo "$x"|sed 's/./&&/g')`, `$(echo "$x"|sed 's/.*/&&/')`, `$(echo "$x"|tr -d "\n"|xxd -p)`, `$(echo "$x"|base64)$x`, `$(echo "$x"|od -c)`, `$(echo "$x"|xxd)`, `$(printf "%s%s" "$x" "$x")`, `$(echo "$x"|paste - /dev/null)$x`, `$(eval echo "$x$x")`} {
		l = append(l, `x='"'; for i in {1..90}; do x="`+e+`"; done; echo ${#x}`)
	}
	l = append(l, `a=('"'); for i in {1..90}; do a=("${a[@]}" "${a[@]}"); done; echo ${#a[@]}`, `declare -A a; for i in {1..90}; do a[$i${a[*]}]=${!a[*]}; done`, `echo a>/tmp/a; for i in {1..90}; do cat /tmp/a /tmp/a>/tmp/b; mv /tmp/b /tmp/a; done`, `echo a>/tmp/a; for i in {1..90}; do cat /tmp/a>>/tmp/b; cat /tmp/b>>/tmp/a; done`,
		`f(){ x=$x$x; f; }; x=a; f`, `x=a; while :; do x=$(echo $x $x); done`, `alias a='a a'; shopt -s expand_aliases; a`, `x='$x$x'; for i in {1..60}; do x="${x//x/x\$x}"; eval "x=\"$x\""; done`,
		`mkdir -p /tmp/d; for i in {1..60}; do cp -r /tmp/d /tmp/e; mv /tmp/e /tmp/d/; done`, `mkdir -p /tmp/d; echo a>/tmp/d/a; for i in {1..60}; do tar cf /tmp/d/$i.tar /tmp/d; done`, `echo a>/tmp/a; for i in {1..60}; do zip /tmp/a.zip /tmp/a; cat /tmp/a.zip /tmp/a.zip>/tmp/a; done`)
	for _, e := range []string{`repr([x,x])`, `repr(x)`, `str([x,x])`, `json.dumps([x,x])`, `json.dumps(x)`, `ascii(x+x) if isinstance(x,str) else ascii([x,x])`, `x+x`, `[x,x]`, `(x,x)`, `{'a':x,'b':x}`, `pickle.dumps([x,x])`, `'%s%s'%(x,x)`, `'{}{}'.format(x,x)`, `f'{x}{x}'`, `f'{x!r}'`, `str(x).replace('"','""')`, `re.sub('.','\\g<0>\\g<0>',str(x))`, `re.escape(str(x)+'.')`, `copy.deepcopy([x,x])`, `pprint.pformat([x,x])`, `str(x).encode('unicode_escape').hex()`, `urllib.parse.quote(str(x)+'%')`, `html.escape(str(x))`, `shlex.quote(str(x)+"'")`, `base64.b64encode(str(x).encode()*2).decode()`, `eval(repr([x,x]))`, `json.loads(json.dumps([x,x]))`, `zlib.compress(repr(x).encode())*2`, `','.join([str(x),str(x)])`, `str(x).join([str(x)]*3)`, `collections.deque([x,x])`, `functools.partial(print,x,x)`, `Exception(x,x)`, `types.SimpleNamespace(a=x,b=x)`, `collections.namedtuple('N','a b')(x,x)`, `collections.OrderedDict(a=x,b=x)`, `slice(x,x)`, `list(map(repr,[x,x]))`, `string.Template('$x$x').substitute(x=x)`, `textwrap.indent(repr([x,x]),'  ')`, `csv.writer`, `traceback.format_exception_only(ValueError,ValueError(x,x))`} {
		for _, first := range []string{`'"'`, `[[]]`} {
			l = append(l, "python3 - <<'P'\nimport json,pickle,re,copy,pprint,urllib.parse,html,shlex,base64,zlib,collections,functools,types,string,textwrap,csv,traceback\nx="+first+"\nfor i in range(90):\n  try: x="+e+"\n  except MemoryError: break\nprint(len(repr(x)))\nP")
		}
	}
	for _, e := range []string{`$x.$x`, `"$x$x"`, `quotemeta($x)`, `join(",",$x,$x)`, `$x x 2`, `sprintf("%s%s",$x,$x)`, `($x=~s/./$&$&/gr)`, `[$x,$x]`, `{a=>$x,b=>$x}`, `unpack("H*",$x)`} {
		l = append(l, `perl -e '$x="\""; for(1..90){ $x=`+e+` } print length("$x")'`)
	}
	for _, e := range []string{`tojson`, `[.,.]`, `[.,.]|tojson`, `{a:.,b:.}`, `{a:.,b:.}|tostring`, `[.,.]|@json`, `[tostring,tostring]|@sh`, `[tostring,tostring]|@csv`, `tostring|@uri`, `tostring|@html`, `tostring|.+.`, `tostring|gsub("(?<a>.)";.a+.a)`, `tostring|[.,.]|join(.[0])`, `tostring|split("")|map(.+.)|add`} {
		l = append(l, `echo '"\""' | jq 'def f(n): if n==0 then . else (`+e+`)|f(n-1) end; f(90)|length'`, `echo '[[]]' | jq 'reduce range(90) as $i (.;`+e+`)|length'`)
	}
	for _, e := range []string{`x=x x`, `gsub(/./,"&&",x)`, `x=sprintf("%s%s",x,x)`, `$0=$0 $0; x=$0`, `OFS=x; $3=x; x=$0`, `a[x]=x; for(k in a) x=x k`, `n=split(x,b,""); x=""; for(j=1;j<=n;j++) x=x b[j] b[j]`} {
		l = append(l, `awk 'BEGIN{x="a"; $0="a"; for(i=0;i<90;i++){ `+e+` }; print length(x)}'`)
	}
	for i := range l { // the names that a failure is told by
		l[i] += " # " + strconv.Itoa(i)
	}
	keep(t, bomb.Lang{Stays: true, Call: func(f string, _ []string) string { return f }, Funcs: l}, func(s string) string { return s }, func(e string) string { return e }, nil)
}
