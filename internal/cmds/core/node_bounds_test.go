package core_test

import (
	"maps"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/testkit/bomb"
)

// nodeCall writes a call of one of the functions below: of a method on the first argument, or of what the name says.
func nodeCall(f string, a []string) string {
	if m, ok := strings.CutPrefix(f, "."); ok {
		return "(" + a[0] + ")." + m + "(" + strings.Join(a[1:], ",") + ")"
	}
	if op, ok := strings.CutPrefix(f, "op "); ok {
		return "((" + a[0] + ") " + op + " (" + a[len(a)-1] + "))"
	}
	return calls(f, a)
}

const nodeFuncs = `String Number Boolean Array Object BigInt Symbol parseInt parseFloat isNaN encodeURIComponent decodeURIComponent escape unescape btoa atob structuredClone eval
Array.from Array.of Array.isArray Object.keys Object.values Object.entries Object.fromEntries Object.assign Object.create Object.freeze Object.getOwnPropertyNames Object.getOwnPropertyDescriptors Object.groupBy
JSON.stringify JSON.parse Math.max Math.min Math.pow Math.hypot String.fromCharCode String.fromCodePoint String.raw Number.parseFloat Reflect.ownKeys Reflect.apply Reflect.construct Symbol.for Promise.all Promise.resolve Map.groupBy
Buffer.from Buffer.alloc Buffer.allocUnsafe Buffer.concat Buffer.byteLength Buffer.compare util.inspect util.format util.isDeepStrictEqual util.parseArgs util.promisify util.stripVTControlCharacters util.styleText querystring.stringify querystring.parse querystring.escape url.parse url.resolve url.format path.join path.resolve path.normalize path.relative path.basename path.parse
zlib.gzipSync zlib.gunzipSync zlib.deflateSync zlib.inflateSync zlib.inflateRawSync zlib.unzipSync zlib.crc32 crypto.createHash crypto.randomBytes crypto.pbkdf2Sync crypto.scryptSync crypto.hkdfSync crypto.timingSafeEqual sha hmac seal open_
fs.readFileSync fs.writeFileSync fs.readdirSync fs.existsSync fs.statSync fs.mkdirSync cp.execSync cp.spawnSync process.stdout.write process.nextTick process.emitWarning setTimeout setImmediate queueMicrotask console.log console.table console.dir console.error
events.once stream.Readable.from vm.runInNewContext vm.runInThisContext assert.deepStrictEqual assert.strictEqual readline.createInterface dns.lookup
new_Array new_Map new_Set new_WeakMap new_RegExp new_Date new_Error new_AggregateError new_Proxy new_Uint8Array new_Float64Array new_ArrayBuffer new_DataView new_URL new_URLSearchParams new_TextDecoder new_TextEncoder new_Function new_Promise new_Blob new_Headers new_Request new_Response new_FormData new_Intl.NumberFormat new_Intl.DateTimeFormat
.at .charAt .charCodeAt .codePointAt .concat .endsWith .includes .indexOf .lastIndexOf .localeCompare .match .matchAll .normalize .padEnd .padStart .repeat .replace .replaceAll .search .slice .split .startsWith .substr .substring .toLowerCase .toUpperCase .trim .toString .toWellFormed .toLocaleString .toFixed .toPrecision .toJSON .valueOf
.push .pop .shift .unshift .splice .sort .reverse .join .fill .flat .flatMap .map .filter .reduce .reduceRight .forEach .some .every .find .findIndex .findLast .copyWithin .keys .values .entries .toSorted .toReversed .toSpliced .with .set .get .has .delete .add .clear .union .intersection .difference .bind .call .apply .exec .test .then .next .return .take .drop .toArray .subarray .readUIntBE .write .toString .equals .swap16 .byteLength .hasOwnProperty
op_+ op_- op_* op_/ op_% op_** op_& op_| op_<< op_>> op_>>> op_== op_=== op_< op_in op_instanceof op_&& op_|| op_?? op_,`

func nodeNames() (names []string) {
	for _, n := range strings.Fields(nodeFuncs) {
		n = strings.Replace(n, "op_", "op ", 1)
		names = append(names, strings.Replace(n, "new_", "new ", 1))
	}
	return names
}

const nodeSet = `const cp=child_process;const sha=(...a)=>a.reduce((h,x)=>h.update(x),crypto.createHash("sha512")).digest("hex");const hmac=(k,...a)=>crypto.createHmac("sha256",k).update(a[0]).digest();
const seal=(x)=>{const c=crypto.createCipheriv("aes-256-cbc",Buffer.alloc(32),Buffer.alloc(16));return Buffer.concat([c.update(x),c.final()])};const open_=(x)=>{const c=crypto.createDecipheriv("aes-256-gcm",Buffer.alloc(32),Buffer.alloc(12));return c.update(x)};`

// nodeAnything computes e again and again, with values of all kinds to do it with, and nodeLarge keeps what comes of it.
// Both are to leave most of the visitor's share for that.
func nodeAnything(e string) string {
	return nodeSet + `let s="ab,".repeat(100000),b=Buffer.from(s),l=Array.from({length:50000},(_,i)=>i),w=Array(1000).fill(s.slice(0,1000)),d=[],o={};for(let i=0;i<60;i++){d=[d,d];o={a:o,b:o}}
const h={[s]:s,1:l},m=new Map(l.slice(0,1000).map(x=>[x,x<5?s:x])),g=function*(){while(1)yield s},p=new Proxy(h,{});process.on("unhandledRejection",()=>1).on("uncaughtException",()=>1);
(function f(){for(let i=0;i<20;i++){try{const x=` + e + `;const y=String(x);const z=x+x;util.inspect(x,{depth:9})}catch(e){}}setImmediate(f)})()`
}

func nodeLarge(e string) string {
	return nodeSet + `let i=0;const s="a".repeat(300000),u=".b".repeat(100000),c="a,".repeat(50000),b=Buffer.from(s),l=Array.from({length:50000},(_,i)=>i),h=Object.fromEntries(l.slice(0,10000).map(x=>["k"+x,x])),jl=JSON.stringify(l),E=new events(),R=new stream.Readable({read(){}}),T=new stream.PassThrough();E.setMaxListeners(0);
process.on("unhandledRejection",()=>1).on("uncaughtException",()=>1);const a=[];for(i=1;i<=1500;i++)try{a.push(` + e + `)}catch(e){a.push(e)}console.log(1)`
}

// The programs of the tests below get as far as to what they are to try.
func TestNodeBoundsAreTried(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	tried := "(console.log('tried'),process.exit())"
	for name, src := range map[string]string{
		"anything": nodeAnything(tried), "large": nodeLarge(tried),
		// and what holds less than its visitor may is not out of memory
		"text":  `const s="a".repeat(3500000),b=Buffer.from(s),u=".b".repeat(1000000),l=Array.from({length:50000},(_,i)=>i),h=Object.fromEntries(l.slice(0,10000).map(x=>["k"+x,x]));JSON.stringify(l);` + tried,
		"calls": `const l=Array(60000).fill(1);l.map(x=>x+1).map(x=>x+1);` + tried,
	} {
		ctx, hold := budget.New(budget.Options{Limit: 1100 << 20}).Open(t.Context(), netip.MustParseAddr("192.0.2.1"))
		var out strings.Builder
		s := svc.NewSession(d.Bus, "ssh", netip.MustParseAddrPort("198.51.100.7:4000"), 22)
		shell.New(shell.Options{Deps: d, Sess: s, User: "root", Stdin: strings.NewReader(""), Stdout: &out, Stderr: &out}).Run(ctx, quoted("node -e")(src))
		if hold.Close(); out.String() != "tried\n" {
			t.Errorf("%s: %.300q", name, out.String())
		}
	}
}

func TestNodeIsBounded(t *testing.T) {
	sweep(t, bomb.Lang{
		Values: []string{"s", "s", "b", "'a'", "''", "','", "l", "w", "d", "o", "h", "m", "1", "0", "-1", "1e9", "1e308", "2n**4000n", "null", "undefined", "'%s'.repeat(1000)", "/(a|b)*a{900}/", "/(.)*/g", "/a/g", "x=>s", "x=>l", "(a,b)=>s+a", "'a'.repeat(1e6)", "s+s", "[...l,...l]", "[s,s,s]", "{length:1e9}", "{length:1e6}", "{get a(){return s},toString(){return s}}", "'[1,'.repeat(20000)", "'('.repeat(20000)", "'1+'.repeat(200000)+1", "'$&$&$&$&'", "'hex'", "'base64'", "g()", "String", "Buffer.alloc(1e6)", "new Map([[s,l]])", "p", "'/tmp/x'"},
		Funcs:  nodeNames(), Call: nodeCall,
		Whole: nodeAnything,
	}, 1, quoted("node -e"))
}

func TestNodeKeepsLittle(t *testing.T) {
	forms := map[string]string{
		"template": "`${s}${i}`", "spread": "[...l]", "spread_text": "[...s.slice(0,100000)]", "spread_object": "({...h})", "destruct": "(()=>{const [a,...r]=l;return r})()", "destruct_object": "(()=>{const {1:a,...r}=h;return r})()", "rest": "((...a)=>a)(...l.slice(0,1000))",
		"class_": "new (class{#a=s+i;b=[1,2]})", "getter": "({get a(){return s}})", "closure": "(()=>{const t=s+i;return()=>t})()", "generator": "(()=>{const g=(function*(){yield s+i;yield 1})();g.next();return g})()", "async_": "(async()=>{const t=s+i;await new Promise(()=>1);return t})()",
		"captures": "/(.)(.*)/.exec(s.slice(0,1e6)+i)", "groups": "/(?<a>.)(?<b>.*)/.exec(s.slice(0,1e6)+i)", "match_all": "[...s.slice(0,60000).matchAll(/((((a))))/g)]", "replace_fn": "s.slice(0,100000).replace(/a/g,x=>x+x+i)", "split_re": "s.slice(0,100000).split(/(,)/)", "typed": "new Uint8Array(1e6)", "typed_list": "new Float64Array(l)", "view": "b.subarray(i)",
		"json_list": "JSON.stringify(l)", "json_back": "JSON.parse(jl)", "json_deep": "JSON.parse('['.repeat(500)+']'.repeat(500))", "map_": "new Map(l.map(x=>[x,x]))", "set_": "new Set(l)", "weak": "new WeakMap([[{},s+i]])", "bigint": "(BigInt(i)+(1n<<100000n))", "bigpow": "(3n**60000n)", "date": "new Date(i)", "error": "new Error(s+i)", "error_stack": "new Error('x'+i).stack",
		"proxy": "new Proxy({a:i},{})", "bound": "Object.bind({},s+i)", "symbol": "Symbol('x'+i)", "symbol_for": "Symbol.for('x'+i)", "fn_new": "new Function('a','return '+i)", "eval_fn": "eval('(function(){return '+i+'})')", "timer": "setTimeout(()=>1,1e8,s+i)", "interval": "setInterval(()=>1,1e8)", "immediate": "setImmediate(()=>s+i)", "tick": "process.nextTick(()=>1,s+i)", "micro": "Promise.resolve(s+i).then(x=>x)",
		"emitter": "new events().on('a',()=>i)", "listener": "E.on('x'+i,()=>1)", "readable": "stream.Readable.from([s+i])", "push_stream": "R.push(s.slice(0,1e6)+i)", "through": "T.write(s.slice(0,1e6)+i)", "url_": "new URL('http://a/'+i)", "params": "new URLSearchParams({a:s.slice(0,1e6)+i})", "headers": "new Headers({a:'b'+i})", "response": "new Response(s.slice(0,1e6)+i)", "blob": "new Blob([s.slice(0,1e6)+i])",
		"hash": "crypto.createHash('sha256')", "hash_out": "crypto.createHash('sha256').update('a'+i).digest('hex')", "cipher": "crypto.createCipheriv('aes-256-gcm',Buffer.alloc(32),Buffer.alloc(12))", "gcm_held": "(()=>{const d=crypto.createDecipheriv('aes-256-gcm',Buffer.alloc(32),Buffer.alloc(12));d.update(b);return d})()", "random": "crypto.randomBytes(1e6)", "uuid": "crypto.randomUUID()", "keyobj": "crypto.createSecretKey(b)",
		"inspect_": "util.inspect(l,{maxArrayLength:null})", "format_": "util.format('%s',s+i)", "gzip": "zlib.gzipSync(crypto.randomBytes(200000))", "exec_": "cp.execSync('echo '+i)", "spawn_": "cp.spawn('sleep',['100'])", "open_fd": "fs.openSync('/etc/passwd')", "read_": "fs.readFileSync('/etc/passwd','utf8')+i", "server": "http.createServer()", "socket": "new net.Socket()", "require_": "require('module').createRequire('/tmp/'+i)", "env": "(process.env['v'+i]=s.slice(0,1e6)+i)",
		"arguments_": "(function(){return arguments})(...l.slice(0,1000))", "sparse": "(()=>{const a=[];a[1e6]=1;return a})()", "length_": "(()=>{const a=[];a.length=1e6;return a})()", "define": "Object.defineProperty({},'x'+i,{value:s+i})", "global": "(globalThis['g'+i]=s+i)", "context": "vm.createContext({a:s+i})", "storage": "new async_hooks.AsyncLocalStorage()", "regexp": "new RegExp('a'+i)", "tagged": "((x)=>x)`a${i}`",
	}
	names, as := nodeNames(), func(f string, _ []string) string { return f }
	call := func(f string, a []string) string {
		if forms[f] != "" {
			return forms[f]
		}
		return nodeCall(f, a)
	}
	keep(t, bomb.Lang{Funcs: names, Call: call}, quoted("node -e"), nodeLarge, []string{"s"}, []string{"s", "s"}, []string{"s", "1"}, []string{"l"}, []string{"l", "x=>s+x"}, []string{"b", "s"}, []string{"u", "'x'"}, []string{"h"}, []string{"c", "','"})
	keep(t, bomb.Lang{Funcs: slices.Sorted(maps.Keys(forms)), Call: call}, quoted("node -e"), nodeLarge, nil)
	small := []string{"i+''", "[i]", "[i,i,i,i]", "({a:i})", "({[i]:1,['b'+i]:2})", "()=>i", "function(){return i}", "class{}", "Symbol()", "new Date(i)", "/a/g", "i+0.5", "BigInt(i)", "a[a.length-1]", "[a[a.length-1]]", "Object.create(a[a.length-1]||null)", "new Map([[i,i]])", "new Set([i])", "Buffer.from([i])", "new Error(i)", "Promise.resolve(i)", "new Promise(()=>1)", "(async()=>{await 1})()", "(function*(){yield i})()",
		"(H[i]=1)", "(H['key '+i]=[i])", "M.set(i,[i])", "S.add('x'+i)", "(L[i%9]??=[]).push(i)", "(t+=i,t.slice(-100))", "eval(''+i)", "eval('()=>'+i)", "new Function(i)", "setTimeout(()=>1,1e8)", "process.nextTick(()=>1)", "queueMicrotask(()=>1)", "console.log(i)", "new WeakRef({})", "process.on('x'+i,()=>1)", "new events()", "fs.appendFileSync('/tmp/g'+i,'x')", "Object.defineProperty(a,'p'+i,{get(){return 1}})", "[].entries()", "'ab'.matchAll(/a/g)", "new URL('http://a')", "new Proxy({},{})"}
	keep(t, bomb.Lang{Funcs: small, Call: as}, quoted("node -e"), func(e string) string {
		return `const a=[],H={},M=new Map(),S=new Set(),L=[];let t="";process.on("unhandledRejection",()=>1);for(let i=0;i<1e8;i++)a.push(` + e + `)`
	}, nil)
	// what has a name holds that too, and a function what it has worked with until it is over
	names = []string{"(()=>{const g=(function*(){yield s+i;yield 1})();g.next();return g})()", "(async()=>{await(s+i,new Promise(()=>1))})()", "(async()=>{await g(1,2,3,s+i);await new Promise(()=>1)})()", "(function f(n){g(1,2,3,s+n);return n?f(n-1)+1:0})(2000)", "Symbol(s+i)", "Symbol.for(s+i)", "({[Symbol(s+i)]:1})", "Object.values({[s+i]:()=>1})[0]", "Object.values({[s+i]:class{}})[0]", "Object.values({[Symbol(s+i)]:()=>1})[0]", "(f=f.bind(null))", "console.time(s+i)", "console.count(s+i)"}
	keep(t, bomb.Lang{Funcs: names, Call: as}, quoted("node -e"), func(e string) string {
		return `const a=[],s="a".repeat(300000);let f=Object.values({[s]:()=>1})[0];const g=()=>1;for(let i=0;i<1e8;i++)a.push(` + e + `)`
	}, nil)
	// what was taken out of something is not in it any more, or counts
	var out []string
	for _, how := range []string{"x.pop()", "x.shift()", "x.length=0", "x.splice(0,1)", "x.splice(0,1,1)", "delete x[0]", "x[0]=1", "x.fill(1)", "x.copyWithin(0,1)"} {
		out = append(out, "(()=>{const x=[1];x.pop();x.push(s+i);x.push(2);x.reverse();"+how+";"+how+";return x})()", "(()=>{const x=[s+i];"+how+";return x})()")
	}
	out = append(out, "(()=>{const x=new Map([[1,s+i]]);x.delete(1);return x})()", "(()=>{const x=new Map([[s+i,1]]);x.clear();return x})()", "(()=>{const x=new Set([s+i,1]);x.delete(s+i);return x})()", "(()=>{const x={a:s+i,b:1};delete x.a;return x})()", "(()=>{const x={[s+i]:1};delete x[s+i];return x})()",
		"(()=>{const x=setTimeout(()=>1,1e8,s+i);clearTimeout(x);return x})()", "(()=>{const x=[s+i][Symbol.iterator]();x.next();x.next();return x})()", "/^a+/.exec(s+i).index", "(s+i).slice(0,9)", "(s+i).match(/.$/)[0]", "(s+i).replace(/a+/,'')", "JSON.parse('['+JSON.stringify(s+i)+',1]')[1]", "Buffer.from(s+i).subarray(0,1)", "new Uint8Array(3e5).slice(0,1)", "'x'.concat(s+i).substring(1,3)", "(s+i).substr(5,5)", "[...(s+i).matchAll(/a{5}$|.$/g)][0]", "JSON.parse('{\"a\":\"'+s+i+'\",\"b\":\"c\"}').b",
		"(()=>{const e=new events(),f=()=>s+i;e.on('a',f);e.off('a',f);return e})()", "(()=>{const x=new stream.PassThrough();x.write(s+i);x.read();return x})()", "new Error(s+i).stack.slice(0,5)", "(()=>{try{null[s+i]}catch(e){return e}})()", "(()=>{try{undefined.x(s+i)}catch(e){return e}})()", "Promise.reject(s+i).catch(()=>1)", "(function(){return arguments.length})(s+i)", "(()=>{const [,b]=[s+i,1];return()=>b})()", "((...r)=>()=>r.length)(s+i)", "util.inspect(s+i).at(-2)", "path.basename('/'+s+'/b')", "Object.keys({[s+i]:1}).length", "Object.freeze([s+i])", "(s+i).normalize()", "(s+i).toUpperCase()", "Symbol(s+i).toString()", "Symbol(s+i).description", "new Proxy([s+i],{})", "new WeakMap([[{},s+i]])", "new WeakRef([s+i])", "structuredClone([s+i])", "vm.runInNewContext('x',{x:s+i})", "new vm.Script('1;//'+s.slice(0,9e3)+i)", "crypto.createHash('md5').update(s+i)", "crypto.createHmac('md5',s+i)", "zlib.createGzip().write(s+i)", "new TextEncoder().encode(s+i)", "new Date(s+i)", "Object.assign(()=>1,{a:s+i})", "({get [s+i](){return 1}})", "({[s+i](){}})", "class{static [s+i](){}}", "class{#a;static{this.x=s+i}}", "new (class extends Array{})(s+i)", "`${s}`+i", "[s+i].entries()", "[s+i].map(x=>()=>x)", "[s+i].values().map(x=>x)", "Object.defineProperty({},s+i,{value:1})", "Reflect.ownKeys({[s+i]:1})", "async_hooks.executionAsyncResource?.(s+i)", "process.emitWarning(s+i)", "(process.title=s+i)", "(process.exitCode=undefined,process.argv.push(s+i))", "process.on(s+i,()=>1)", "new Function(s+i,'')", "(require.cache[s+i]={})", "(module.exports[s+i]=1)", "(globalThis[s+i]=1)", "readline.createInterface({input:new stream.PassThrough(),prompt:s+i})", "new AbortController().abort(s+i)", "AbortSignal.abort(s+i)", "new Headers({a:s+i})", "new FormData().append(s+i,s)", "http.request({host:'127.0.0.1',port:1,path:'/'+s+i}).on('error',()=>1)", "new http.Agent({a:s+i})", "net.connect({port:1,host:'127.0.0.1',x:s+i}).on('error',()=>1)", "cp.spawn('true',[s.slice(0,9e4)+i])", "new Worker?.(s+i)", "fs.createReadStream('/tmp/'+s.slice(0,200)+i).on('error',()=>1)", "new Blob([s+i])", "new URLSearchParams(s+i)", "new Intl.NumberFormat('en',{a:s+i})", "new Error('x',{cause:s+i})", "new AggregateError([s+i])", "Object.assign(new Error('x'),{name:s+i})", "Error.captureStackTrace({a:s+i})")
	keep(t, bomb.Lang{Funcs: out, Call: as}, quoted("node -e"), func(e string) string {
		return `const cp=child_process,a=[],s="a".repeat(300000);process.on("unhandledRejection",()=>1).on("uncaughtException",()=>1);for(let i=0;i<1e8;i++)try{a.push(` + e + `)}catch(e){a.push(e)}`
	}, nil)
	// and what is left of a long text is not all of it
	keep(t, bomb.Lang{Stays: true, Funcs: []string{"(s+i).split('0')[1]", "(s+i).trim().at(-1)", "new URL('http://a/'+s+i).host", "(()=>{let t=s+i;while(t.length>300)t=t.slice(0,t.length*.6);return t})()"}, Call: as}, quoted("node -e"), func(e string) string {
		return `const a=[],s="a".repeat(300000);for(let i=1;i<1e8;i+=10)a.push(` + e + `)`
	}, nil)
	// a pattern takes many times what its text does
	keep(t, bomb.Lang{Stays: true, Funcs: []string{"new RegExp(i+r)", "eval('/'+i+r+'/')", "eval('(()=>/'+i+r+'/)')", "'a'.match(i+r)"}, Call: as}, quoted("node -e"), func(e string) string {
		return `const a=[],r="[ab]".repeat(6000);for(let i=0;i<1e8;i++)a.push(` + e + `)`
	}, nil)
}

// What a program is made of is bounded as well: how deep it goes, how long it is, and what it does before it runs.
func TestNodeSourcesAreBounded(t *testing.T) {
	all := []string{"(", "[", "{a:", "!", "-", "`${", "x=>", "a?b:", "a.b.c(", "async()=>", "class{a(){", "function(){", "if(1)", "{", "[...", "new ", "a[", "typeof ", "1+", "1**", "a,", "a=", "a??=", "let[", "for(;;)", "/(", "'", "\\u{", "label:", "switch(1){case ", "try{", "await ", "yield "}
	keepless := func(e string) string { return e }
	sweep(t, bomb.Lang{Values: []string{"1"}, Funcs: all, Call: func(f string, _ []string) string {
		return "try{eval(" + "'" + strings.ReplaceAll(f, "'", `\'`) + "'.repeat(300000))}catch(e){};" + "for(;;)try{new Function('" + strings.ReplaceAll(f, "'", `\'`) + "'.repeat(3000))}catch(e){}"
	}, Whole: keepless}, 1, quoted("node -e"))
}
