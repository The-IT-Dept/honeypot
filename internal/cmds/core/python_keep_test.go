package core_test

import (
	"context"
	"io"
	"maps"
	"net/netip"
	"regexp"
	"runtime"
	"runtime/metrics"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/testkit/bomb"
	"github.com/the-it-dept/honeypot/internal/testkit/raced"
)

// large is what the programs below work on: each defines a name, which is that of what it needs.
var large = map[string]string{
	"s": `s="a"*8000000`, "u": `u="\xe9b"*3000000`, "b": `b=b"a"*8000000`, "ba": `ba=bytearray(8000000)`, "mv": `mv=memoryview(b"a"*8000000)`, "n": `n=1<<4000000`,
	"l": `l=list(range(100000))`, "tp": `tp=tuple(range(100000))`, "d": `d=dict.fromkeys(range(100000),"x")`, "st": `st=set(range(100000))`, "fs": `fs=frozenset(range(100000))`, "w": `w=["abcdefgh"*100]*3000`, "it": `it=iter(range(10**9))`,
	"sio": `import io;sio=io.StringIO("a,b\n"*2000000)`, "bio": `import io;bio=io.BytesIO(b"ab\n"*3000000)`, "pat": `import re;pat=re.compile("((a)|b)*")`, "mt": `import re;mt=re.match("((a)|b)*","a"*1000000)`, "tpl": `import string;tpl=string.Template("$a"*100000)`,
	"dq": `import collections;dq=collections.deque(range(100000))`, "ct": `import collections;ct=collections.Counter(range(50000))`, "od": `import collections;od=collections.OrderedDict.fromkeys(range(50000),1)`, "ar": `import array;ar=array.array("i",range(100000))`,
	"dc": `import decimal;dc=decimal.Decimal("1.5")`, "fr": `import fractions;fr=fractions.Fraction(1<<100000,3)`, "npa": `import numpy;npa=numpy.ones((1000,1000))`, "nw": `import ipaddress;nw=ipaddress.ip_network("0.0.0.0/0")`, "sha": `import hashlib;sha=hashlib.sha256()`,
	"dp": "dp=[]\nfor i in range(100000): dp=[dp]", "dt": "dt=()\nfor i in range(100000): dt=(dt,)", "fn": `fn=lambda *a:"a"*1000000`, "null": `null=open("/dev/null","w")`,
	"el": `import xml.etree.ElementTree as E;el=E.fromstring("<a>"+"<b/>"*20000+"</a>")`,
}

var (
	pyText   = regexp.MustCompile(`"[^"]*"`)
	pyAttr   = regexp.MustCompile(`\.\w+`)
	pyName   = regexp.MustCompile(`[a-z]+`)
	pyFunc   = regexp.MustCompile(`^[\w.]+$`)
	pyModule = regexp.MustCompile(`\b([a-z_][\w.]*)\.\w+\(`)
	pyWhose  = regexp.MustCompile(`^([a-z_][\w.]*)\.\w+\(`)
)

// python1500 keeps what expr is 1500 times over, or the exception that it raised.
func python1500(expr string) string {
	var p strings.Builder
	if m := pyWhose.FindStringSubmatch(expr); m != nil && large[m[1]] == "" {
		p.WriteString("import " + m[1] + "\n")
	}
	bare := pyAttr.ReplaceAllString(pyText.ReplaceAllString(expr, ""), "")
	seen := map[string]bool{}
	for _, n := range pyName.FindAllString(bare, -1) {
		if large[n] != "" && !seen[n] {
			seen[n] = true
			p.WriteString(large[n] + "\n")
		}
	}
	first, last := "", expr
	if i := strings.LastIndex(expr, "; "); i >= 0 {
		first, last = expr[:i]+"; ", expr[i+2:]
	}
	return p.String() + "k=[]\nfor i in range(1500):\n  try: " + first + "k.append(" + last + ")\n  except Exception as e: k.append(e)\n"
}

// pythonRun runs programs for somebody who has logged in and so may hold more than a guest.
func pythonRun(t *testing.T) func(ctx context.Context, src string) {
	d, _, stop := testkit.Deps()
	before := runtime.NumGoroutine()
	t.Cleanup(func() {
		stop()
		for range 100 { // nothing goes on when its program has ended
			if runtime.NumGoroutine() <= before+4 { // the tests before this one have some of their own that come and go
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Errorf("%d goroutines have become %d", before, runtime.NumGoroutine())
	})
	return func(ctx context.Context, src string) {
		s := svc.NewSession(d.Bus, "ssh", netip.MustParseAddrPort("198.51.100.7:4000"), 22)
		s.Log(event.Event{Kind: event.Login, Data: map[string]any{"accepted": true}})
		shell.New(shell.Options{Deps: d, Sess: s, User: "root", Stdin: strings.NewReader(""), Stdout: io.Discard, Stderr: io.Discard}).Run(ctx, quoted("python3 -c")(src))
	}
}

// pythonNames asks Python itself for all that can be called: the methods of large, and what the modules have.
func pythonNames(t *testing.T) (methods, functions []string) {
	t.Helper()
	d, _, stop := testkit.Deps()
	defer stop()
	src := "import builtins,types\nskip='exit quit input copyright credits license help breakpoint __class__ __init_subclass__ __subclasshook__ __new__ __getattribute__ __del__'.split()\n"
	for _, n := range slices.Sorted(maps.Keys(large)) {
		if !slices.Contains([]string{"dp", "dt", "fn", "null", "it", "w"}, n) {
			src += strings.NewReplacer("8000000", "8", "3000000", "3", "100000", "10", "50000", "10", "2000000", "2", "20000", "2").Replace(large[n]) + "\nfor m in dir(" + n + "):\n  if m not in skip and callable(getattr(" + n + ",m,None)): print('m " + n + ".'+m)\n"
		}
	}
	src += `for m in dir(builtins):
  if m not in skip and callable(getattr(builtins,m)): print('f '+m)
for n in 'string textwrap re json base64 binascii zlib gzip bz2 lzma hashlib hmac struct itertools functools operator collections heapq bisect random math cmath statistics decimal fractions datetime calendar time csv io os.path shutil glob fnmatch pickle marshal copy pprint reprlib html xml.etree.ElementTree xml.sax.saxutils urllib.parse uuid ipaddress secrets codecs unicodedata difflib shlex ast dis tokenize inspect traceback types typing enum dataclasses contextlib weakref quopri colorsys configparser email.message email.utils numpy numpy.random numpy.linalg array'.split():
  x=__import__(n,None,None,['x'])
  for m in dir(x):
    v=getattr(x,m)
    if m[:2]!='__' and callable(v) and not isinstance(v,types.ModuleType) and not (isinstance(v,type) and issubclass(v,BaseException)) and str(getattr(v,'__module__',n)).strip('_').split('.')[0] in (n.split('.')[0],'None','builtins','posix','posixpath','genericpath','nt','collections_abc'): print('f '+n+'.'+m)
`
	var out, wrong strings.Builder
	s := svc.NewSession(d.Bus, "ssh", netip.MustParseAddrPort("198.51.100.7:4000"), 22)
	s.Log(event.Event{Kind: event.Login, Data: map[string]any{"accepted": true}})
	shell.New(shell.Options{Deps: d, Sess: s, User: "root", Stdin: strings.NewReader(""), Stdout: &out, Stderr: &wrong}).Run(t.Context(), quoted("python3 -c")(src))
	for l := range strings.Lines(out.String()) {
		if n, ok := strings.CutPrefix(strings.TrimSpace(l), "m "); ok {
			methods = append(methods, n)
		} else {
			functions = append(functions, strings.TrimSpace(l)[2:])
		}
	}
	if len(methods) < 900 || len(functions) < 1200 {
		t.Fatalf("%d methods and %d functions: %.1000s", len(methods), len(functions), wrong.String())
	}
	return methods, functions
}

// What Python makes it charges for, whoever makes it and however little each time.
func TestPythonKeepsLittle(t *testing.T) {
	_, whole := bomb.Whole()
	some := func(l []string, n int) (out []string) { // or all, if it is to be the whole sweep
		for i, f := range l {
			if whole || i%n == 0 {
				out = append(out, f)
			}
		}
		return out
	}
	methods, functions := pythonNames(t)
	run := pythonRun(t)
	keep := func(funcs []string, args ...[]string) {
		bomb.Lang{Funcs: funcs, Run: run, Call: func(f string, a []string) string {
			if !pyFunc.MatchString(f) { // an expression, with %1 and %2
				for i, x := range a {
					f = strings.ReplaceAll(f, "%"+string(rune('1'+i)), x)
				}
				return f
			}
			for i, x := range a { // the receiver, for one of its own kind
				a[i] = strings.ReplaceAll(x, "self", f[:max(0, strings.IndexByte(f, '.'))])
			}
			return calls(f, a)
		}}.Keep(t, python1500, args...)
	}
	var ops []string
	for _, o := range strings.Fields("+ - * / // % ** @ << >> & | ^ == < in is and") {
		ops = append(ops, "%1 "+o+" %2")
	}
	ops = append(ops, "-%1", "~%1", "+%1", "not %1", "%1[::-1]", "%1[1:]", "%1[:-1]", "%1[::2]", "%1[1:-1:3]", "[*%1]", "{*%1}", "{**%1}", `f"{%1}"`, `f"{%1!r}"`, `f"{%1!a}"`, `f"{%1:>9000000}"`, "[x for x in %1]", "{x:x for x in %1}", "list(x for x in %1)", "lambda *a,x=%1: x", "[%1]*100000", "(%1,)*100000", "dict(a=%1)",
		`str(%1)+"b"`, "slice(%1,%1)", "x=%1; x+=x; x", "x=%1; x*=3; x", "x=%1; x[1:1]=x; x", "x=%1; del x[::2]; x", "x,*c=%1; c", "x=%1; x+=(1,); x", "print(%1,file=null)", "print(*%1,file=null)", "%1 %% ()")
	keep(some(ops, 2), []string{"s", "s"}, []string{"b", "3"}, []string{"l", "l"}, []string{"n", "n"}, []string{"ba", "ba"}, []string{"u", "8000000"}, []string{"tp", "tp"}, []string{"st", "st"}, []string{"npa", "npa"}, []string{"d", "d"}, []string{"mv", "3"}, []string{"dq", "dq"}, []string{`"%8000000d"`, "3"}, []string{"dp", "dp"}, []string{"dt", "dt"}, []string{"3", "s"})
	keep(some(methods, 7), nil, []string{"self"}, []string{"s"}, []string{"b"}, []string{"8000000"}, []string{`"a"`, "s"}, []string{"l"}, []string{"dp"}, []string{"self", "self"}, []string{"1<<30"}, []string{"0", "8000000"}, []string{`"a"`}, []string{"w"}, []string{"fn"}, []string{"it"}, []string{`b"a"`, `b"bb"`}, []string{`"a"`, `"bb"`})
	keep(some(functions, 11), []string{"s"}, []string{"b"}, []string{"l"}, nil, []string{"s", "s"}, []string{"dp"}, []string{"dt"}, []string{"8000000"}, []string{"w"}, []string{`"a"`, "s"}, []string{"fn", "l"}, []string{"l", "l"}, []string{"n"}, []string{"it"}, []string{"d"}, []string{"s", "8000000"}, []string{"sio"}, []string{"u"}, []string{"b", "b"})
	keep([]string{`"%d"%i`, "[i]", "(i,i,i)", "{i:i}", "{i}", "object()", "lambda: i", "i+0.5", "[k[-1]] if k else i", "type(str(i),(),{})", "iter([i])", "(x for x in [i])", "Exception(i)", "memoryview(b)[i:]", "range(i)", "slice(i)", "bytearray(9)", "complex(i)", "open(\"/etc/passwd\")", "s[i:i+9]", "eval(str(i))", "compile(\"a%d\"%i,\"\",\"exec\")", "(lambda x: lambda: x)(i)", "sorted(l,key=fn)", "max(l,key=fn)", "list(map(fn,l))", "__import__(\"functools\").reduce(lambda a,b:fn(),l)", "{fn():1 for x in l}", "[fn()+str(x) for x in l]", "super", "property(i)", "map(str,[i])", "__import__(\"re\").compile(\"a%d\"%i)", "__import__(\"threading\").Thread(target=i)", "__import__(\"collections\").deque([i])", "__import__(\"re\").match(\".\",str(i))", "globals().setdefault(\"v%d\"%i,i)"}, nil)
}

// What killed the honeypot once, and what sweeps have found since. No single value here is one that Python would refuse.
func TestPythonFindings(t *testing.T) {
	deep := "x=()\nfor i in range(1000000): x=(x,)\n"
	chained := func(what string) string { return "f=len\nfor i in range(200000): f=" + what + "\nf([1])\n" }
	bomb.Lang{Stays: true, Run: pythonRun(t), Call: func(f string, _ []string) string { return f }, Funcs: []string{
		`import re; re.sub("(a+)","\\1"*10000,"a"*100000)`,
		`import re; re.match("(a+)","a"*1000000).expand("\\1"*4000)`,
		`s="A"*8000000; l=[s[::-1] for i in range(1000)]`,
		`s="A"*8000000; l=[s[::2] for i in range(1000)]`,
		`s="A"*8000000; l=[s[1:-1:3] for i in range(1000)]`,
		`l=bytes(20000000); m=[l[::-1] for i in range(300)]`,
		`l=bytearray(20000000); m=[l[::-1] for i in range(300)]`,
		`b=bytes(8000000); m=[memoryview(b)[::-1].tobytes() for i in range(1500)]`,
		`a=["a"*8000000]*3000; print(*a,file=open("/dev/null","w"))`,
		`print(*range(3000),sep="a"*8000000,file=open("/dev/null","w"))`,
		`import re; re.compile("("*90+"a"+")"*90).findall("a"*1000000)`,
		`import re; re.split("(a)(b)?","a"*3000000)`,
		`a="a "*2000000; m=[a%() for _ in range(1500)]`,
		`a="a "*2000000; m=[a.format() for _ in range(1500)]`,
		`a=1<<60000000; m=[-a for i in range(3000)]`,
		"n=1<<4000000; k=[]\nfor i in range(3000):\n  try: k.append(n+3)\n  except MemoryError as e: k.append(e)", // each error left room for the next one
		`a=1<<60000000; m=[~a for i in range(3000)]`,
		`import json; json.dumps([1,[2,[3]]]*1000,indent=10**6)`,
		`import ipaddress; list(ipaddress.ip_network("0.0.0.0/0").hosts())`,
		"import numpy as np\na=np.ones((700,700))\nfor i in range(6): a=a@a\nprint(a[0][0])",
		"import numpy as np\na=np.ones((700,700))\nfor i in range(300): a+=a\nprint(a[0][0])",
		"import numpy as np\na=np.ones(4000000)\ni=np.arange(4000000)\nfor _ in range(100): a=a[i]\nprint(a[7])",
		deep + "hash(x)", deep + "repr(x)", deep + "x==(x,)", deep + "del x", deep + "import copy; copy.deepcopy(x)", deep + "import pickle; pickle.dumps(x)", deep + "isinstance(1,x)", deep + `"a".startswith(x)`,
		"e=None\nfor i in range(300000):\n  n=ValueError(i); n.__context__=e; e=n\nraise e",
		"i=[1]\nfor _ in range(1000000): i=map(abs,i)\nnext(i)",
		"i=[1]\nfor _ in range(1000000): i=iter(map(abs,i))\nlist(i)",
		"import itertools\ni=[1]\nfor _ in range(300000): i=itertools.chain(i,[1])\nlist(i)",
		chained("staticmethod(f)"), chained("classmethod(f)"), chained("__import__('functools').partial(f)"), chained("property(f)"), chained("(lambda g: lambda x: g(x))(f)"),
		"x=(int,)\nfor _ in range(60): x=(x,x)\nissubclass(str,x)", "x=(int,)\nfor _ in range(60): x=(x,x)\nisinstance('',x)", "x=()\nfor _ in range(60): x=(x,x)\nhash(x)", "x=[]\nfor _ in range(60): x=[x,x]\nx==[x,x]",
		`eval("a"+".a"*3000000)`, `eval("a"+"()"*3000000)`, `eval("-"*3000000+"1")`, `eval("("*3000000)`, `eval("1"+"+1"*3000000)`, `eval("not "*2000000+"1")`, `eval("lambda:"*1000000+"1")`, `eval("1 if 1 else "*500000+"1")`, `eval("await "*1000000+"a")`, `eval("["*90+"0,"*5000000+"]"*90)`, `compile("f'"+"{f\""*100000,"","eval")`,
		`compile("if 1:\n"+"".join(" "*i+"if 1:\n" for i in range(3000)),"","exec")`, `compile("a="*1000000+"1","","exec")`, `compile("def f(x:"+"list["*100000,"","exec")`, `exec("x=0\n"*2000000)`,
		"__import__('a.'*4000000)", `import os; [os.path.exists("a/"*4000000) for i in range(1500)]`, `import marshal; marshal.dumps(1<<100000000)`, `import marshal; marshal.loads(marshal.dumps(1<<30000000))`,
		`import threading; [threading.Thread(target=lambda: ["a"*4000000]*2 and input()).start() for i in range(1000)]`,
		`import os; [os.fork() for i in range(30)]; x="a"*8000000; y=[x+str(i) for i in range(100)]`,
		python1500("bz2.BZ2Decompressor()"), python1500("zlib.decompressobj()"), `b=bytearray(8000000); [b.rjust(8000000) for i in range(1500)]`,
		`int("9"*4000,36)**100000`, `import sys; sys.set_int_max_str_digits(0); str(7**3000000)`, `import sys; sys.set_int_max_str_digits(0); int("7"*8000000)`,
	}}.Keep(t, func(expr string) string { return expr }, nil)
}

// kinds are values of all kinds, each with what comes before it.
var kinds = [][2]string{
	{`import array`, `array.array('i')`},
	{`import contextvars`, `contextvars.ContextVar('a')`},
	{`import io`, `io.BufferedReader(io.BytesIO())`},
	{`import hmac`, `hmac.new(b'a',b'b','md5')`},
	{`import ctypes`, `ctypes.create_string_buffer(1000)`},
	{`import numpy`, `numpy.zeros(1)`},
	{`import io`, `io.StringIO('a')`},
	{`import io`, `io.StringIO('')`},
	{`import io`, `io.BytesIO()`},
	{``, `{i}`},
	{``, `{str(i)}`},
	{``, `type('X',(),{})`},
	{``, `type(str(i),(),{'a':1})`},
	{``, `[i]`},
	{``, `[]`},
	{``, `{}`},
	{``, `()`},
	{``, `object()`},
	{``, `(i,2)`},
	{``, `lambda:1`},
	{``, `2.5+i`},
	{``, `i`},
	{``, `str(i)`},
	{``, `{i:2}`},
	{``, `dict.fromkeys(range(9))`},
	{``, `dict.fromkeys(range(100))`},
	{``, `set(range(20))`},
	{``, `slice(1)`},
	{``, `ValueError(1)`},
	{`import datetime`, `datetime.datetime(2020,1,1)`},
	{`import uuid`, `uuid.uuid4()`},
	{`import re`, `re.match('a','a')`},
	{`import re`, `re.match('(a)(b)?','a')`},
	{`import types`, `types.SimpleNamespace(a=1)`},
	{`import collections`, `collections.deque()`},
	{`import collections`, `collections.OrderedDict()`},
	{`import collections`, `collections.Counter('ab')`},
	{``, `iter([1])`},
	{``, `property()`},
	{``, `super(int,1)`},
	{``, `list(range(100))`},
	{``, `bytes(100)`},
	{``, `bytes(1)`},
	{``, `'a'*100`},
	{``, `bytearray(100)`},
	{``, `bytearray()`},
	{``, `1<<200`},
	{``, `complex(i)`},
	{``, `range(i)`},
	{``, `iter(range(i))`},
	{``, `memoryview(b'a')`},
	{``, `k.append`},
	{``, `(x for x in k)`},
	{``, `map(str,k)`},
	{``, `zip(k)`},
	{`import threading`, `threading.Event()`},
	{`import threading`, `threading.Lock()`},
	{`import threading`, `threading.Thread()`},
	{`import random`, `random.Random()`},
	{`import fractions`, `fractions.Fraction(1,2)`},
	{`import decimal`, `decimal.Decimal(1)`},
	{`import hashlib`, `hashlib.sha256()`},
	{`import zlib`, `zlib.compressobj()`},
	{`import zlib`, `zlib.decompressobj()`},
	{`import csv`, `csv.reader([])`},
	{`import json`, `json.JSONEncoder()`},
	{`import weakref`, `weakref.ref(type('A',(),{})())`},
	{`class A: pass`, `A()`},
	{`class A: __slots__='a'`, `A()`},
	{"class A: pass\ndef f(i):\n  a=A(); a.x=i; return a", `f(i)`},
	{"def f():\n  yield 1", `f()`},
	{`async def f(): pass`, `f()`},
	{"def f():\n  try: 1/0\n  except Exception as e: return e", `f()`},
	{`import dataclasses`, `dataclasses.make_dataclass('A',['x'])`},
	{`import enum`, `enum.Enum('A','a b')`},
	{`import itertools`, `itertools.tee([1],3)`},
	{`import itertools`, `itertools.product([1,2],[3])`},
	{`import functools`, `functools.partial(len,1)`},
	{`import functools`, `functools.lru_cache(None)(lambda i:i)`},
	{`import select`, `select.poll()`},
	{`import ssl`, `ssl.SSLContext()`},
	{`import lzma`, `lzma.LZMADecompressor()`},
	{`import xml.etree.ElementTree as E`, `E.fromstring('<a b="c"/>')`},
	{`import xml.parsers.expat as E`, `E.ParserCreate()`},
	{`import ast`, `ast.parse('a+1')`},
	{``, `compile('a+1','','exec')`},
	{``, `compile('def f(a): return a+%d'%i,'','exec')`},
	{"import socket\ndef f():\n  s=socket.socket(); s.close(); return s", `f()`},
	{"def f():\n  s=open('/etc/passwd'); s.close(); return s", `f()`},
	{`import os`, `os.stat('/etc')`},
	{`import os`, `next(os.scandir('/etc'))`},
	{`import typing`, `typing.List[int]`},
	{`import typing`, `typing.Union[int,str]`},
	{`import typing`, `typing.TypeVar('T')`},
	{``, `list[int]`},
	{``, `int|str`},
	{``, `'%d'%i`},
	{``, `'é'*50`},
	{``, `[None]*1000`},
	{``, `k[-1:]`},
	{``, `sorted([3,1,2])`},
	{``, `'a b c'.split()`},
	{``, `'abc'[1:]`},
	{`import copy`, `copy.copy([1])`},
	{`import io`, `io.TextIOWrapper(io.BytesIO())`},
	{`import string`, `string.Template('a')`},
	{`import re`, `re.compile('a%d'%i)`},
	{`import ipaddress`, `ipaddress.ip_address(i)`},
	{`import pathlib`, `pathlib.Path('a')`},
	{`import logging`, `logging.LogRecord('a',1,'b',1,'c',(),None)`},
	{`import queue`, `queue.Queue()`},
	{`import asyncio`, `asyncio.Event()`},
	{`import email.message`, `email.message.Message()`},
	{`import configparser`, `configparser.ConfigParser()`},
	{`import argparse`, `argparse.ArgumentParser()`},
	{`import http.cookies`, `http.cookies.SimpleCookie()`},
	{`import urllib.parse`, `urllib.parse.urlparse('http://a/b')`},
	{`import urllib.request`, `urllib.request.Request('http://a/b')`},
	{"import inspect\ndef g(a): pass", `inspect.signature(g)`},
	{"import weakref\ndef f(i):\n  s=set([(i,j) for j in range(9999)]); return weakref.proxy(s)", `f(i)`},
	{"import collections\nT=collections.namedtuple('A','x y')", `T(1,2)`},
}

// What a program has been charged for is what it holds, whatever that is made of: many of a kind take the memory that the
// share of its visitor says, give or take a half.
func TestPythonHoldsWhatItCounts(t *testing.T) {
	if raced.On || testing.Short() {
		t.Skip("it measures memory")
	}
	live := func() int64 {
		runtime.GC()
		runtime.GC()
		s := []metrics.Sample{{Name: "/memory/classes/heap/objects:bytes"}}
		metrics.Read(s)
		return int64(s[0].Value.Uint64())
	}
	d, _, stop := testkit.Deps()
	defer stop()
	from := netip.MustParseAddr("198.51.100.7")
	a := budget.New(budget.Options{Limit: 1100 << 20})
	only, whole := bomb.Whole()
	for i, c := range kinds {
		if !whole && i%4 != 0 || !strings.Contains(c[1], only) {
			continue
		}
		src := c[0] + "\nimport os,time\nr='a'*2000000\nk=[]\ni=0\ntry:\n  while 1: k.append(" + c[1] + "); i+=1\nexcept MemoryError: del r; os.write(1,b'full'); time.sleep(60)\n"
		before := live()
		ctx, hold := a.Open(t.Context(), from)
		ctx, leave := context.WithTimeout(ctx, 30*time.Second)
		r, w := io.Pipe()
		s := svc.NewSession(d.Bus, "ssh", netip.AddrPortFrom(from, 4000), 22)
		s.Log(event.Event{Kind: event.Login, Data: map[string]any{"accepted": true}})
		ended := make(chan struct{})
		var wrong strings.Builder
		go func() {
			defer close(ended)
			shell.New(shell.Options{Deps: d, Sess: s, User: "root", Stdin: strings.NewReader(""), Stdout: w, Stderr: &wrong}).Run(ctx, quoted("python3 -c")(src))
			_ = w.Close()
		}()
		said := make([]byte, 4)
		_, _ = io.ReadFull(r, said)
		held := (live() - before) >> 20
		leave()
		<-ended
		hold.Close()
		if string(said) != "full" {
			t.Errorf("%s: %.300s", c[1], wrong.String())
		} else if t.Logf("%3d MB of %s", held, c[1]); held > 70 {
			t.Errorf("%d MB of %s, though a visitor may have 44", held, c[1])
		}
	}
}

// One function inside another, and what they give for the next: the values are not those that anybody chose.
func TestPythonNested(t *testing.T) {
	_, whole := bomb.Whole()
	methods, functions := pythonNames(t)
	var funcs []string
	for i, f := range append(methods, functions...) {
		if whole || i%19 == 0 {
			funcs = append(funcs, f)
		}
	}
	values := append(slices.Sorted(maps.Keys(large)), "0", "-1", "3", "10**9", "8000000", "None", "2.5e300", "'a'", "''", "b''", "','", "str", "int", "len", "(s,)", "[s]*1000", "{s:s}", "'%s%s'", "'{0}{0}'", "s*2", "True", "slice(None,None,-1)")
	bomb.Lang{Funcs: funcs, Values: values, Call: calls, Run: pythonRun(t), Whole: func(e string) string {
		var mods strings.Builder
		for _, m := range pyModule.FindAllStringSubmatch(e, -1) {
			if large[m[1]] == "" {
				mods.WriteString("import " + m[1] + "\n")
			}
		}
		return mods.String() + strings.Replace(python1500(e), "k.append("+e+")", "x="+e+"; k.append(x); k.append(str(x)); k.append(x+x)", 1)
	}}.Sweep(t, 1)
}

// What is made in another way than before, so that it can be charged and stopped, is what it was.
func TestPythonStaysRight(t *testing.T) {
	run := func(src string) string {
		out, wrong, _ := testkit.Run("python3", "", "-c", "def t(f):\n  try: r=repr(f())\n  except BaseException as e: r=type(e).__name__+': '+str(e)\n  print(r[:200])\n"+src)
		return strings.TrimSpace(out + wrong)
	}
	for _, c := range [][2]string{
		{"x=[]\nfor i in range(100000): x=[x]\nt(lambda: repr(x))", "RecursionError: maximum recursion depth exceeded while getting the repr of an object"},
		{"x=()\ny=()\nfor i in range(100000): x=(x,);y=(y,)\nt(lambda: x==y)", "RecursionError: maximum recursion depth exceeded in comparison"},
		{"t(lambda: eval('a'+'.a'*100000))", "RecursionError: maximum recursion depth exceeded during compilation"},
		{"t(lambda: eval('('*3000+')'*3000))", "SyntaxError: too many nested parentheses (<string>, line 1)"},
		{"t(lambda: 'x'*(1<<40))\nt(lambda: b'x'*(1<<40))\nt(lambda: [0]*(1<<40))\nt(lambda: 1<<(1<<40))\nt(lambda: len('x'*1000000))", "MemoryError: \nMemoryError: \nMemoryError: \nMemoryError: \n1000000"},
		{"import re\nt(lambda: re.sub('(a+)','\\\\1'*3,'xaa'))\nt(lambda: re.match('(a)(b)?','a').expand('<\\\\1\\\\2>'))\nt(lambda: [x.span() for x in re.finditer('é.','aéb éc')])\nt(lambda: re.split('(,)( )?','a, b,c'))", "'xaaaaaa'\n'<a>'\n[(1, 3), (4, 6)]\n['a', ',', ' ', 'b', ',', None, 'c']"},
		{"import json\nt(lambda: json.dumps([1,[2]],indent=2))\nt(lambda: json.dumps([1,{'a':[]}],indent='-'))", `'[\n  1,\n  [\n    2\n  ]\n]'` + "\n" + `'[\n-1,\n-{\n--"a": []\n-}\n]'`},
		// A dict has a table of its own: what is taken out of it leaves holes, and hashes are the same.
		{"d={}\nfor i in range(3000): d[i]=i; d[str(i)]=i\nfor i in range(0,3000,2): del d[i]\nfor i in range(0,3000,4): d[i]=-i\nn=float('nan')\nt(lambda: (len(d),d[4],d.get(2),d['2'],list(d)[-1],n in {float('nan'):1},{1:'a',1.0:'b',True:'c'}))", "(5250, -4, None, 2, 2996, False, {1: 'c'})"},
		{"class H:\n  def __init__(s,v): s.v=v\n  def __hash__(s): return 7\n  def __eq__(s,o): return s.v==o.v\nh={H(i):i for i in range(300)}\nfor i in range(0,300,3): del h[H(i)]\nt(lambda: (len(h),h[H(4)],H(3) in h,h.pop(H(299)),list(h.values())[-1]))", "(200, 4, False, 299, 298)"},
		// A numpy array may be worked out late, and by then it is another.
		{"import numpy as np\na=np.ones((3,3)); b=a; c=a@a; a+=a; e=a+1\na[0]=5\nt(lambda: (b.tolist(),c.tolist(),e.tolist()))", "([[5.0, 5.0, 5.0], [2.0, 2.0, 2.0], [2.0, 2.0, 2.0]], [[3.0, 3.0, 3.0], [3.0, 3.0, 3.0], [3.0, 3.0, 3.0]], [[3.0, 3.0, 3.0], [3.0, 3.0, 3.0], [3.0, 3.0, 3.0]])"},
		{"t(lambda: f'{5:0>12,}|{5:012,}|{-5:012,}|{12345.5:015,.1f}')", "'000000000005|0,000,000,005|-000,000,005|0,000,012,345.5'"},
		{"import hashlib\nt(lambda: hashlib.pbkdf2_hmac('sha1',b'password',b'salt',2).hex())\nt(lambda: hashlib.scrypt(b'password',salt=b'NaCl',n=1024,r=8,p=16,dklen=16).hex())", "'ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957'\n'fdbabe1c9d3472007856e7190d01e9fe'"},
		{"import marshal\nt(lambda: [marshal.loads(marshal.dumps(n))==n for n in (2**31,-2**31,-2**31-1,2**63,-3**200,1<<105,(1<<105)-1,1<<4000001)])\nt(lambda: marshal.dumps(-2**31-1)[1:].hex())", "[True, True, True, True, True, True, True, True]\n'fdffffff010000000200'"},
		{"t(lambda: (b'a'<b'b',b'abc'>=b'abd',b'a'==bytearray(b'a'),b'a'!=b'a',97 in b'abc',b'bc' in b'abc',b'x' in b'abc',b'a' in bytearray(b'cba')))\nt(lambda: 300 in b'a')\nt(lambda: 'a' in b'a')", "(True, False, True, False, True, True, False, True)\nValueError: byte must be in range(0, 256)\nTypeError: a bytes-like object is required, not 'str'"},
		{"import os\nt(lambda: os.stat('a'*5000))\nt(lambda: (os.path.exists('a'*5000),len(os.path.normpath('a/../'*3000+'a'*8000))))", "OSError: [Errno 36] File name too long: '" + strings.Repeat("a", 159) + "\n(False, 8000)"},
		// The library's functions are read when they are first called, and only then is it known that this one is a generator.
		{"import ipaddress\nt(lambda: type(ipaddress.summarize_address_range(*[ipaddress.ip_address('192.0.2.0')]*2)).__name__)\nt(lambda: (lambda *a: a)(*[1,2]))", "'generator'\n(1, 2)"},
		{"import os,threading,time\nthreading.Thread(target=lambda: os._exit(0)).start()\ntime.sleep(9)\nt(lambda: 'os._exit ends one thread'); os._exit(0)", ""},
		{"import itertools,ipaddress\nt(lambda: [str(x) for x in itertools.islice(ipaddress.ip_network('0.0.0.0/0').hosts(),2)])", "['0.0.0.1', '0.0.0.2']"},
		{"import _sre\nt(lambda: type(_sre.compile('a',0,[99999,5,1<<31],0,{},(None,))).__name__)\nt(lambda: 1)", "'Pattern'\n1"},
		{"import os\np=os.fork()\nq=os.fork()\nif p==0 and q==0: print('grandchild')\nelif q: os.waitpid(q,0)\nif p and q: os.waitpid(p,0)", "grandchild"},
		{"l=['a'*100000]*30\nt(lambda: len(''.join(l)))\nx='ab'*50000\nt(lambda: (x[::-1][:4],x[1::2][:3],x[-3:],len(x[::3])))", "3000000\n('baba', 'bbb', 'bab', 33334)"},
		// All of a text file is read in pieces, and it does not show.
		{"n='/tmp/t1'\nopen(n,'wb').write('é\\r\\nb\\rc\\n'.encode()*300000+b'\\xc3')\nt(lambda: open(n).read())\nf=open(n,errors='replace')\nt(lambda: (f.read(3),len(f.read()),f.read(),f.newlines))\nt(lambda: len(open(n,newline='',encoding='latin-1').read()))\nt(lambda: len(open('/dev/null').read()))", "UnicodeDecodeError: 'utf-8' codec can't decode byte 0xc3 in position 2400000: unexpected end of data\n('é\\nb', 1799998, '', ('\\r', '\\n', '\\r\\n'))\n2400001\n0"},
		// What a pipe gives is less than what was asked for, and the rest of that is not on the bill.
		{"import os\nr,w=os.pipe()\nif os.fork()==0:\n  os.close(r)\n  with open(w,'wb') as f: f.write(b'x'*9000000)\n  os._exit(0)\nos.close(w)\nf=open(r,'rb')\nt(lambda: (len(f.read(6000000)),len(f.read())))", "(6000000, 3000000)"},
		{"t(lambda: type.__dict__['__mro__'].__get__('a'))\nt(lambda: type.__dict__['__mro__'].__get__(int))", "TypeError: descriptor '__mro__' for 'type' objects doesn't apply to a 'str' object\n(<class 'int'>, <class 'object'>)"},
	} {
		if got := run(c[0]); got != c[1] {
			t.Errorf("%s\n got %s\nwant %s", c[0], got, c[1])
		}
	}
}
