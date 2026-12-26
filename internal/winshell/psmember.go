package winshell

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
)

// member evaluates a.b, a.b(…), [T]::b and [T]::b(…).
func (r *psRun) member(n *psMember) any {
	of := r.eval(n.of)
	name := r.str(r.eval(n.name))
	var args []any
	for _, a := range n.args {
		args = append(args, r.eval(a))
	}
	if n.call {
		if b, ok := of.(*bound); ok && strings.EqualFold(name, "invoke") { // ("abc".Replace).Invoke("a", "b")
			if of, name = b.of, b.name; b.typ != "" {
				return r.static(b.typ, name, args, true)
			}
		}
	}
	if n.static {
		t := ""
		switch x := of.(type) {
		case *psType:
			t = x.name
		case string:
			t = x
		default:
			return opaque{name}
		}
		if !n.call && callable[strings.ToLower(name)] {
			return &bound{typ: t, name: name}
		}
		return r.static(t, name, args, n.call)
	}
	if n.call {
		if l, ok := of.([]any); ok && strings.EqualFold(name, "add") { // an ArrayList is only a list here
			r.store(n.of, r.keep(append([]any(nil), l...), arg(args, 0)))
			return nil
		}
		return r.method(of, name, args)
	}
	return r.property(of, name)
}

func (r *psRun) property(o any, name string) any {
	l := strings.ToLower(name)
	switch t := o.(type) {
	case nil:
		return nil
	case *object:
		if v, ok := t.get(name); ok {
			return v
		}
		if l == "count" || l == "length" {
			return int64(1)
		}
		if callable[l] && t.class != "PSCustomObject" {
			return &bound{of: t, name: name}
		}
		return nil
	case *hashT:
		if v, ok := t.m[l]; ok {
			return v
		}
		switch l {
		case "count":
			return int64(len(t.keys))
		case "keys":
			var out []any
			for _, k := range t.keys {
				out = append(out, k)
			}
			return out
		case "values":
			var out []any
			for _, k := range t.keys {
				out = append(out, t.m[strings.ToLower(k)])
			}
			return out
		}
		return nil
	case string:
		switch {
		case l == "length":
			return int64(len([]rune(t)))
		case l == "result": // of a task, all of which are over at once here
			return t
		case callable[l]:
			return &bound{of: t, name: name}
		}
		return nil
	case []byte:
		switch l {
		case "length", "count":
			return int64(len(t))
		case "result":
			return t
		}
		return nil
	case []any:
		if l == "length" || l == "count" {
			return int64(len(t))
		}
		var out []any // a property of each
		for _, x := range t {
			if v := r.property(x, name); v != nil {
				out = r.keep(out, v)
			}
		}
		return collapse(out)
	case time.Time:
		switch l {
		case "year":
			return int64(t.Year())
		case "month":
			return int64(t.Month())
		case "day":
			return int64(t.Day())
		case "hour":
			return int64(t.Hour())
		case "minute":
			return int64(t.Minute())
		case "second":
			return int64(t.Second())
		case "dayofweek":
			return t.Weekday().String()
		case "ticks":
			return t.UnixNano()/100 + 621355968000000000
		case "date":
			return t.Truncate(24 * time.Hour)
		}
		return nil
	case *psType:
		switch l {
		case "name":
			return t.name[strings.LastIndexByte(t.name, '.')+1:]
		case "fullname":
			return t.name
		}
		return r.sneaky(name)
	case *psBlock:
		return nil
	case opaque:
		if l == "languagemode" {
			return "FullLanguage"
		}
		return r.sneaky(name)
	}
	if l == "count" || l == "length" {
		return int64(1)
	}
	return nil
}

// reflection are the calls that only lead to others.
var reflection = words2set("gettype getmethod getmethods getfield getfields getproperty getconstructor getvalue setvalue invoke")

// sneaky is what reflection returns. Attackers use it to switch AMSI off.
func (r *psRun) sneaky(name string) any {
	if !reflection[strings.ToLower(name)] {
		r.b.odd = true
	}
	if strings.Contains(strings.ToLower(name), "amsi") {
		r.sess.Tag("defence-evasion")
	}
	return opaque{name}
}

func arg(a []any, i int) any {
	if i < len(a) {
		return a[i]
	}
	return nil
}

func (r *psRun) method(o any, name string, a []any) any {
	r.tick()
	l := strings.ToLower(name)
	s0 := r.str(arg(a, 0))
	switch l {
	case "tostring":
		if t, ok := o.(time.Time); ok && s0 != "" {
			return t.Format(netTime(s0))
		}
		if s0 != "" {
			return r.formatOne(o, s0)
		}
		return r.str(o)
	case "gettype":
		t := typeOf(o)
		return newObject("System.RuntimeType", "IsPublic", true, "IsSerial", true, "Name", t[strings.LastIndexByte(t, '.')+1:], "BaseType", "System.Object", "FullName", t)
	case "equals":
		return equal(r, o, arg(a, 0))
	case "getawaiter", "getresult":
		return o
	case "dispose", "close", "flush", "refresh":
		if t, ok := o.(*object); ok {
			v, _ := r.netMethod(t, l, a)
			if v == nil {
				v, _ = r.comMethod(t, l, a)
			}
			return v
		}
		return nil
	}
	switch t := o.(type) {
	case nil:
		r.throwf("InvokeMethodOnNull", "You cannot call a method on a null-valued expression.")
	case string:
		return r.stringMethod(t, l, a)
	case *object:
		return r.objectMethod(t, l, a)
	case *hashT:
		switch l {
		case "add", "set_item":
			t.put(s0, arg(a, 1))
		case "containskey", "contains":
			_, ok := t.m[strings.ToLower(s0)]
			return ok
		case "getenumerator":
			var out []any
			for _, k := range t.keys {
				out = append(out, newObject("System.Collections.DictionaryEntry", "Name", k, "Key", k, "Value", t.m[strings.ToLower(k)]))
			}
			return out
		case "remove":
			delete(t.m, strings.ToLower(s0))
			for i, k := range t.keys {
				if strings.EqualFold(k, s0) {
					t.keys = append(t.keys[:i:i], t.keys[i+1:]...)
					break
				}
			}
		}
		return nil
	case *psBlock:
		if l == "invoke" {
			return r.call(t, a, nil, nil)
		}
	case time.Time:
		d := number(arg(a, 0))
		unit := map[string]time.Duration{"adddays": 24 * time.Hour, "addhours": time.Hour, "addminutes": time.Minute, "addseconds": time.Second, "addmilliseconds": time.Millisecond}[l]
		switch {
		case unit != 0:
			return t.Add(time.Duration(d * float64(unit)))
		case l == "addmonths":
			return t.AddDate(0, int(d), 0)
		case l == "addyears":
			return t.AddDate(int(d), 0, 0)
		}
		return t
	case []any:
		switch l {
		case "contains":
			for _, x := range t {
				if equal(r, x, arg(a, 0)) {
					return true
				}
			}
			return false
		case "foreach":
			if b, ok := arg(a, 0).(*psBlock); ok {
				var out []any
				for _, x := range t {
					for _, y := range list(r.call(b, nil, x, nil)) {
						out = r.keep(out, y)
					}
				}
				return out
			}
		}
		var out []any
		for _, x := range t {
			if v := r.method(x, name, a); v != nil {
				out = r.keep(out, v)
			}
		}
		return collapse(out)
	case opaque:
		switch l {
		case "getunresolvedproviderpathfrompspath", "getresolvedproviderpathfrompspath":
			return r.path(s0)
		case "invokescript":
			return r.call(r.compile(s0), nil, nil, nil)
		case "newscriptblock":
			return r.compile(s0)
		case "expandstring", "getcommand", "getcmdlet", "getcommandname":
			return arg(a, 0)
		}
		return r.sneaky(name)
	case *psType:
		return r.sneaky(name)
	}
	return nil
}

func (r *psRun) stringMethod(s, l string, a []any) any {
	s0 := r.str(arg(a, 0))
	n0 := int(number(arg(a, 0)))
	runes := func() []rune { return []rune(s) }
	bad := func() {
		r.throw(psError{msg: `Exception calling "` + l + `" with "` + r.str(int64(len(a))) + `" argument(s): "Index and length must refer to a location within the string. Parameter name: length"`, category: "NotSpecified: (:) [], MethodInvocationException", id: "ArgumentOutOfRangeException"})
	}
	switch l {
	case "replace":
		to := r.str(arg(a, 1))
		if s0 == "" {
			return s
		}
		if strings.Count(s, s0)*len(to)+len(s) > maxText {
			panic(halt{errKilled})
		}
		return strings.ReplaceAll(s, s0, to)
	case "split":
		cut := ""
		for _, x := range a {
			for _, y := range list(x) {
				if _, ok := y.(string); ok {
					cut += r.str(y)
				}
			}
		}
		var out []any
		from := 0
		for i, c := range s {
			if cut == "" && (c == ' ' || c == '\t' || c == '\n' || c == '\r') || cut != "" && strings.ContainsRune(cut, c) {
				out = r.keep(out, s[from:i])
				from = i + len(string(c))
			}
		}
		return r.keep(out, s[from:])
	case "tolower", "tolowerinvariant":
		return strings.ToLower(s)
	case "toupper", "toupperinvariant":
		return strings.ToUpper(s)
	case "trim", "trimstart", "trimend":
		cut := s0
		if cut == "" {
			cut = " \t\r\n"
		}
		switch l {
		case "trimstart":
			return strings.TrimLeft(s, cut)
		case "trimend":
			return strings.TrimRight(s, cut)
		}
		return strings.Trim(s, cut)
	case "contains":
		return strings.Contains(s, s0)
	case "startswith":
		return strings.HasPrefix(s, s0)
	case "endswith":
		return strings.HasSuffix(s, s0)
	case "indexof":
		return int64(strings.Index(s, s0))
	case "lastindexof":
		return int64(strings.LastIndex(s, s0))
	case "substring", "remove":
		c := runes()
		n := len(c) - n0
		if len(a) > 1 {
			n = int(number(a[1]))
		}
		if n0 < 0 || n < 0 || n0 > len(c) || n > len(c)-n0 {
			bad()
		}
		if l == "remove" {
			return string(c[:n0]) + string(c[n0+n:])
		}
		return string(c[n0 : n0+n])
	case "insert":
		c := runes()
		if n0 < 0 || n0 > len(c) {
			bad()
		}
		return string(c[:n0]) + r.str(arg(a, 1)) + string(c[n0:])
	case "padleft", "padright":
		pad := r.str(arg(a, 1))
		if pad == "" {
			pad = " "
		}
		n := n0 - len(runes())
		if n <= 0 {
			return s
		}
		if n > maxText/4 {
			panic(halt{errKilled})
		}
		if l == "padleft" {
			return strings.Repeat(pad[:1], n) + s
		}
		return s + strings.Repeat(pad[:1], n)
	case "tochararray":
		return r.cast("char[]", s)
	case "compareto":
		return int64(strings.Compare(s, s0))
	case "normalize", "clone":
		return s
	}
	r.throw(psError{msg: "Method invocation failed because [System.String] does not contain a method named '" + l + "'.", category: "InvalidOperation: (" + l + ":String) [], RuntimeException", id: "MethodNotFound"})
	return nil
}

// unreachable is what .NET says when it does not get to a URL.
func unreachable(link string, err error) string {
	if u, bad := url.Parse(link); errors.Is(err, errNoName) && bad == nil {
		return "The remote name could not be resolved: '" + u.Hostname() + "'"
	}
	if answered(err) || errors.Is(err, errUpload) {
		return err.Error()
	}
	return "Unable to connect to the remote server"
}

func (r *psRun) netFailed(method, link string, args int, err error) {
	msg := fmt.Sprintf(`Exception calling "%s" with "%d" argument(s): "%s"`, method, args, unreachable(link, err))
	r.throw(psError{msg: msg, category: "NotSpecified: (:) [], MethodInvocationException", id: "WebException"})
}

func (r *psRun) objectMethod(o *object, l string, a []any) any {
	s0 := r.str(arg(a, 0))
	data, _ := o.get("_data")
	raw, _ := data.([]byte)
	if v, ok := r.netMethod(o, l, a); ok {
		return v
	}
	if v, ok := r.comMethod(o, l, a); ok {
		return v
	}
	switch class := strings.ToLower(o.class); {
	case class == "system.net.webclient" || class == "system.net.http.httpclient":
		if base, ok := o.get("BaseAddress"); ok && !strings.Contains(s0, "://") {
			s0 = r.str(base) + s0
		}
		switch l {
		case "downloadstring", "getstringasync", "downloaddata", "openread", "getbytearrayasync", "downloadfile", "downloadfileasync":
			file := r.str(arg(a, 1))
			b, _, err := r.request(s0, "WebClient."+l, file, "GET", r.headOf(o, "Headers"), nil)
			if err != nil {
				r.netFailed(map[string]string{"downloadstring": "DownloadString", "downloadfile": "DownloadFile", "downloaddata": "DownloadData"}[l], s0, len(a), err)
			}
			switch {
			case strings.HasPrefix(l, "downloadfile"):
				if err := r.keepFile(file, b); err != nil {
					r.netFailed("DownloadFile", s0, len(a), err)
				}
				return nil
			case strings.Contains(l, "string"):
				return decodeText(b)
			}
			return b
		case "uploadstring", "uploaddata", "uploadfile", "uploadvalues", "postasync":
			head, sent, name := r.headOf(o, "Headers"), []byte(nil), r.str(arg(a, len(a)-1))
			switch l {
			case "uploaddata":
				sent = r.bytesOf(a[len(a)-1])
			case "uploadfile":
				b, err := r.disk.Read(r.path(name))
				if err != nil {
					r.netFailed("UploadFile", s0, len(a), errUpload)
				}
				f := newForm()
				f.file("file", name, b)
				sent = f.done(head)
			case "uploadvalues":
				sent = r.formOf(a[len(a)-1])
				head.Set("Content-Type", "application/x-www-form-urlencoded")
			default:
				if sent = []byte(name); l == "postasync" {
					sent = r.bytesOf(a[len(a)-1])
				}
			}
			method := "POST"
			if len(a) > 2 {
				method = r.str(a[1])
			}
			b, _, err := r.request(s0, "WebClient."+l, "", method, head, sent)
			if err != nil {
				r.netFailed(map[string]string{"uploaddata": "UploadData", "uploadfile": "UploadFile", "uploadvalues": "UploadValues", "postasync": "PostAsync"}[l]+map[bool]string{true: "UploadString"}[l == "uploadstring"], s0, len(a), err)
			}
			if l == "uploadstring" {
				return decodeText(b)
			}
			return b
		}
		return opaque{l}
	case strings.HasPrefix(class, "system.io."):
		switch l {
		case "readtoend":
			return decodeText(raw)
		case "toarray":
			return raw
		case "copyto":
			if to, ok := arg(a, 0).(*object); ok {
				to.put("_data", raw)
			}
			return nil
		case "write", "writeline":
			b, ok := arg(a, 0).([]byte)
			if !ok {
				b = []byte(s0)
			}
			if len(raw)+len(b) <= maxText {
				o.put("_data", append(append([]byte(nil), raw...), b...))
			}
			return nil
		}
		return nil
	case class == "system.random":
		lo, hi := 0, 1<<31-1
		if len(a) == 1 {
			hi = int(number(a[0]))
		} else if len(a) > 1 {
			lo, hi = int(number(a[0])), int(number(a[1]))
		}
		if hi <= lo {
			return int64(lo)
		}
		return int64(lo + rand.IntN(hi-lo)) //nolint:gosec // Get-Random
	case strings.HasPrefix(class, "win32_process") && l == "terminate", class == "system.diagnostics.process" && l == "kill":
		id, ok := o.get("ProcessId")
		if !ok {
			id, _ = o.get("Id")
		}
		r.h.kill(int(number(id)))
		return nil
	case class == "win32_shadowcopy" && l == "delete":
		r.dropShadows()
		return nil
	case l == "isinrole":
		return true
	case l == "delete" && (class == "system.io.fileinfo" || class == "system.io.directoryinfo"):
		return nil
	case strings.HasPrefix(class, "system.text.") && (l == "getstring" || l == "getbytes"):
		return r.encoding(o.class, l, arg(a, 0))
	}
	if v, ok := o.get(l); ok {
		if b, ok := v.(*psBlock); ok {
			return r.call(b, a, nil, nil)
		}
		return v
	}
	return r.sneaky(l)
}

// keepFile writes a download. A name without a directory goes where PowerShell's process is: the home.
func (r *psRun) keepFile(file string, b []byte) error {
	if file == "" {
		return errName
	}
	return r.saveFile(file, b)
}

func (r *psRun) encoding(class, l string, v any) any {
	wide := strings.HasSuffix(strings.ToLower(class), "unicode")
	if l == "getstring" {
		b, ok := v.([]byte)
		if !ok {
			b, _ = r.cast("byte[]", v).([]byte)
		}
		if wide {
			return utf16le(b)
		}
		return text(b)
	}
	if wide {
		return encodeUTF16(r.str(v))
	}
	return []byte(r.str(v))
}

// enums are types that only have values.
var enums = words2set("io.filemode io.fileaccess io.fileshare io.seekorigin io.searchoption io.compression.compressionmode reflection.bindingflags net.securityprotocoltype stringsplitoptions environment+specialfolder " +
	"diagnostics.processwindowstyle text.regularexpressions.regexoptions microsoft.win32.registryhive microsoft.win32.registryvaluekind")

// static is a type's own properties and methods.
func (r *psRun) static(t, name string, a []any, call bool) any {
	r.tick()
	l := strings.ToLower(name)
	s0 := r.str(arg(a, 0))
	short := strings.ToLower(t)
	short = strings.TrimPrefix(short, "system.")
	if !call && enums[short] {
		return opaque{name}
	}
	switch short {
	case "convert":
		switch l {
		case "frombase64string":
			b, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(s0), ""))
			if err != nil {
				r.throw(psError{msg: `Exception calling "FromBase64String" with "1" argument(s): "The input is not a valid Base-64 string as it contains a non-base 64 character, more than two padding characters, or an illegal character among the padding characters. "`, category: "NotSpecified: (:) [], MethodInvocationException", id: "FormatException"})
			}
			r.b.blob(b)
			return b
		case "tobase64string":
			b, _ := r.cast("byte[]", arg(a, 0)).([]byte)
			return base64.StdEncoding.EncodeToString(b)
		case "tochar":
			return r.cast("char", arg(a, 0))
		case "tobyte", "toint32", "toint16", "toint64":
			if len(a) > 1 && number(a[1]) == 16 {
				v, _ := psNumber("0x" + strings.TrimPrefix(strings.ToLower(s0), "0x"))
				return v
			}
			return r.cast("int", arg(a, 0))
		case "tostring":
			return s0
		}
	case "text.encoding", "text.unicodeencoding", "text.utf8encoding", "text.asciiencoding":
		if l == "getencoding" {
			l = s0
		}
		return newObject("System.Text."+l, "EncodingName", l)
	case "math":
		x, y := number(arg(a, 0)), number(arg(a, 1))
		switch l {
		case "round":
			p := math.Pow(10, min(max(y, 0), 15))
			return number2(math.RoundToEven(x*p) / p)
		case "floor", "truncate":
			return number2(math.Floor(x))
		case "ceiling":
			return number2(math.Ceil(x))
		case "max":
			return number2(max(x, y))
		case "min":
			return number2(min(x, y))
		case "pow":
			return number2(math.Pow(x, y))
		case "sqrt":
			return number2(math.Sqrt(x))
		case "abs":
			return number2(math.Abs(x))
		case "pi":
			return math.Pi
		}
	case "datetime":
		switch l {
		case "now", "utcnow":
			return r.now()
		case "today":
			return r.now().Truncate(24 * time.Hour)
		case "parse":
			return r.cast("datetime", s0)
		}
	case "guid":
		return newObject("System.Guid", "Guid", r.m.Seed.UUID("win/guid/"+r.now().String()))
	case "environment":
		switch l {
		case "machinename":
			return r.m.WinHostname
		case "username":
			return r.user.name
		case "userdomainname":
			return r.user.domain
		case "osversion":
			return newObject("System.OperatingSystem", "Platform", "Win32NT", "ServicePack", "", "Version", "10.0.26100.0", "VersionString", "Microsoft Windows NT 10.0.26100.0")
		case "processorcount":
			return int64(cpuLogic)
		case "is64bitoperatingsystem", "is64bitprocess":
			return true
		case "newline":
			return "\r\n"
		case "currentdirectory":
			return r.cwd()
		case "getenvironmentvariable":
			if v, ok := r.lookVar(s0); ok {
				return v
			}
			return nil
		case "setenvironmentvariable":
			r.setenv(s0, r.str(arg(a, 1)))
			return nil
		case "getfolderpath":
			switch strings.ToLower(s0) {
			case "desktop":
				return r.user.home + `\Desktop`
			case "startup":
				return r.user.home + `\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup`
			case "system":
				return `C:\Windows\system32`
			case "commonapplicationdata":
				return `C:\ProgramData`
			}
			return r.user.home + `\AppData\Roaming`
		case "exit":
			r.code, r.quit = int(int32(number(arg(a, 0)))), true //nolint:gosec // wraps
			return nil
		}
	case "io.file":
		p := r.path(s0)
		switch l {
		case "exists":
			_, i, err := r.disk.Find(p)
			return err == nil && !i.Mode.IsDir()
		case "writealltext", "writeallbytes", "writealllines", "appendalltext":
			b, ok := arg(a, 1).([]byte)
			if !ok {
				if l == "writealllines" {
					b = []byte(r.join(arg(a, 1), "\r\n") + "\r\n")
				} else {
					b = []byte(r.str(arg(a, 1)))
				}
			}
			f, err := r.disk.Write(p, b, l == "appendalltext")
			if err != nil {
				r.throw(psError{msg: `Exception calling "` + name + `" with "2" argument(s): "Could not find a part of the path '` + p + `'."`, category: "NotSpecified: (:) [], MethodInvocationException", id: "DirectoryNotFoundException"})
			}
			r.used(b)
			r.wroteFile(f, "powershell")
			return nil
		case "open":
			return r.openFile(s0, strings.ToLower(r.str(arg(a, 1))))
		case "openread":
			return r.openFile(s0, "open")
		case "openwrite", "create", "createtext":
			return r.openFile(s0, "create")
		case "copy", "move":
			if b, err := r.disk.Read(p); err == nil {
				if f, err := r.disk.Write(r.path(r.str(arg(a, 1))), b, false); err == nil {
					r.wroteFile(f, "powershell")
				}
				if l == "move" {
					_ = r.disk.Remove(p, false)
				}
			}
			return nil
		case "readalltext", "readallbytes", "readalllines":
			b, err := r.disk.Read(p)
			if err != nil {
				r.throw(psError{msg: `Exception calling "` + name + `" with "1" argument(s): "Could not find file '` + p + `'."`, category: "NotSpecified: (:) [], MethodInvocationException", id: "FileNotFoundException"})
			}
			switch l {
			case "readallbytes":
				return b
			case "readalllines":
				return textLines(decodeText(b))
			}
			return decodeText(b)
		case "delete":
			_ = r.disk.Remove(p, false)
			return nil
		}
	case "io.path":
		switch l {
		case "gettemppath":
			return r.getenv("TEMP") + `\`
		case "getrandomfilename":
			h := r.m.Seed.Hex(r.now().String(), 11)
			return h[:8] + "." + h[8:]
		case "combine":
			p := s0
			for _, x := range a[min(1, len(a)):] {
				p = strings.TrimSuffix(p, `\`) + `\` + r.str(x)
			}
			return p
		case "getfilename":
			_, n := splitPath(s0)
			return n
		case "getdirectoryname":
			d, _ := splitPath(s0)
			return d
		}
	case "string":
		switch l {
		case "join":
			if len(a) == 2 {
				return r.join(a[1], s0)
			}
			return r.join(append([]any(nil), a[min(1, len(a)):]...), s0)
		case "isnullorempty":
			return s0 == ""
		case "isnullorwhitespace":
			return strings.TrimSpace(s0) == ""
		case "format":
			return r.format(s0, a[min(1, len(a)):])
		case "empty":
			return ""
		}
	case "security.principal.windowsidentity":
		if l == "getcurrent" {
			return newObject("System.Security.Principal.WindowsIdentity", "AuthenticationType", "NTLM", "ImpersonationLevel", "None", "IsAuthenticated", true, "IsSystem", r.user.virtual == `NT AUTHORITY\SYSTEM`,
				"Name", r.user.whole(), "User", newObject("System.Security.Principal.SecurityIdentifier", "ToString", r.userSID(), "Value", r.userSID()))
		}
	case "net.dns":
		switch l {
		case "gethostname":
			return r.m.WinHostname
		case "gethostaddresses", "gethostbyname", "gethostentry":
			at, err := r.address("Net.Dns", s0)
			if err != nil {
				r.throw(psError{msg: `Exception calling "` + name + `" with "1" argument(s): "No such host is known"`, category: "NotSpecified: (:) [], MethodInvocationException", id: "SocketException"})
			}
			var l []any
			for _, a := range append(slices.Clone(at.V6), at.V4...) {
				family := "InterNetwork"
				if a.Is6() {
					family = "InterNetworkV6"
				}
				l = append(l, newObject("System.Net.IPAddress", "AddressFamily", family, "IPAddressToString", a.String(), "ToString", a.String()))
			}
			if l != nil && !strings.EqualFold(name, "GetHostAddresses") {
				return newObject("System.Net.IPHostEntry", "HostName", s0, "Aliases", []any{}, "AddressList", l)
			}
			return l
		}
	case "scriptblock", "management.automation.scriptblock":
		if l == "create" {
			return r.compile(s0)
		}
	case "reflection.assembly":
		b, _ := arg(a, 0).([]byte)
		if strings.HasPrefix(l, "load") && len(b) > 0 {
			r.used(b)
			sum, saved := r.d.Quarantine.Put(b)
			r.log(event.Event{Kind: event.FileUpload, File: "assembly in memory", SHA256: sum, Size: int64(len(b)), Data: map[string]any{"via": "Reflection.Assembly.Load", "saved": saved}})
		}
	case "diagnostics.process":
		if l == "start" {
			i, ok := arg(a, 0).(*object)
			if !ok {
				i = newObject("System.Diagnostics.ProcessStartInfo", "FileName", s0, "Arguments", r.str(arg(a, 1)))
			}
			return r.startProcess(i)
		}
	case "net.webrequest", "net.httpwebrequest":
		if strings.HasPrefix(l, "create") {
			return newObject("System.Net.HttpWebRequest", "RequestUri", s0, "Method", "GET", "UserAgent", nil, "Headers", newHash(), "Timeout", int64(100000), "Proxy", nil, "Credentials", nil)
		}
	case "bitconverter":
		switch l {
		case "tostring":
			return strings.ToUpper(dashed(r.bytesOf(arg(a, 0))))
		case "toint32", "touint32", "toint16", "touint16", "toint64", "touint64":
			b := r.bytesOf(arg(a, 0))
			from := min(max(int(number(arg(a, 1))), 0), len(b))
			n := int64(0)
			for i, x := range b[from:min(len(b), from+map[bool]int{true: 8, false: map[bool]int{true: 2, false: 4}[strings.HasSuffix(l, "16")]}[strings.HasSuffix(l, "64")])] {
				n |= int64(x) << (8 * i)
			}
			return n
		}
	case "net.servicepointmanager":
		return nil
	case "security.cryptography.md5", "security.cryptography.sha1", "security.cryptography.sha256", "security.cryptography.sha512", "security.cryptography.hashalgorithm":
		if l == "create" {
			return newObject("System." + short + strings.ToLower(s0))
		}
	}
	return r.sneaky(name)
}

func textLines(s string) []any {
	var out []any
	s = strings.ReplaceAll(s, "\r\n", "\n")
	if s == "" {
		return nil
	}
	for _, l := range strings.Split(strings.TrimSuffix(s, "\n"), "\n") {
		out = append(out, l)
		if len(out) >= 200_000 {
			break
		}
	}
	return out
}

// newNet is New-Object.
func (r *psRun) newNet(class string, a []any) any {
	l := strings.TrimPrefix(strings.ToLower(class), "system.")
	in := func() []byte {
		switch t := arg(a, 0).(type) {
		case *object:
			d, _ := t.get("_data")
			b, _ := d.([]byte)
			return b
		case []byte:
			return t
		case []any:
			if len(t) == 1 {
				if b, ok := t[0].([]byte); ok { // New-Object T (,$bytes)
					return b
				}
			}
			b, _ := r.cast("byte[]", t).([]byte)
			return b
		}
		return nil
	}
	unpack := func(z io.Reader, err error) *object {
		var out []byte
		if err == nil {
			out, _ = io.ReadAll(io.LimitReader(z, maxText))
			r.b.tick(1 + len(out)/1024)
		}
		return newObject("System.IO.Compression.Stream", "_data", out)
	}
	switch l {
	case "io.filestream":
		return r.openFile(r.str(arg(a, 0)), strings.ToLower(r.str(arg(a, 1))))
	case "diagnostics.processstartinfo":
		return newObject("System.Diagnostics.ProcessStartInfo", "FileName", r.str(arg(a, 0)), "Arguments", r.str(arg(a, 1)), "UseShellExecute", true, "WindowStyle", "Normal", "CreateNoWindow", false,
			"RedirectStandardOutput", false, "RedirectStandardError", false, "RedirectStandardInput", false, "WorkingDirectory", "", "Verb", "")
	case "diagnostics.process":
		return newObject("System.Diagnostics.Process", "StartInfo", r.newNet("Diagnostics.ProcessStartInfo", nil))
	case "byte[]", "system.byte[]":
		n := number(arg(a, 0))
		if n < 0 || n > maxDiskBytes {
			panic(halt{errKilled})
		}
		return make([]byte, int(n))
	case "net.webclient":
		return newObject("System.Net.WebClient", "BaseAddress", "", "Headers", newHash(), "Encoding", nil, "Proxy", nil, "Credentials", nil)
	case "net.http.httpclient":
		return newObject("System.Net.Http.HttpClient", "DefaultRequestHeaders", newHash())
	case "net.sockets.tcpclient":
		target := r.str(arg(a, 0)) + ":" + r.str(arg(a, 1))
		r.sess.Tag("reverse-shell")
		r.log(event.Event{Kind: event.Forward, Data: map[string]any{"target": target, "type": "TCPClient"}})
		r.b.sleep(2 * time.Second)
		r.throw(psError{who: "New-Object", msg: `Exception calling ".ctor" with "2" argument(s): "No connection could be made because the target machine actively refused it ` + target + `"`, category: "InvalidOperation: (:) [New-Object], MethodInvocationException", id: "ConstructorInvokedThrowException,Microsoft.PowerShell.Commands.NewObjectCommand"})
	case "io.memorystream":
		return newObject("System.IO.MemoryStream", "_data", in())
	case "io.streamreader", "io.binaryreader", "io.bufferedstream":
		if s, ok := arg(a, 0).(string); ok {
			b, _ := r.disk.Read(r.path(s))
			return newObject("System.IO.StreamReader", "_data", b)
		}
		return newObject("System.IO.StreamReader", "_data", in())
	case "io.compression.gzipstream":
		return unpack(gzip.NewReader(bytes.NewReader(in())))
	case "io.compression.deflatestream":
		return unpack(flate.NewReader(bytes.NewReader(in())), nil)
	case "random":
		return newObject("System.Random")
	case "text.utf8encoding", "text.asciiencoding", "text.unicodeencoding":
		return newObject("System.Text."+strings.TrimSuffix(l[5:], "encoding"), "EncodingName", l)
	case "collections.arraylist", "collections.generic.list[object]", "collections.generic.list[string]":
		return []any{}
	case "psobject", "object", "management.automation.psobject":
		return &object{class: "PSCustomObject"}
	case "management.automation.pscredential":
		pw := r.str(arg(a, 1))
		if o, ok := arg(a, 1).(*object); ok {
			v, _ := o.get("_text")
			pw = r.str(v)
		}
		r.log(event.Event{Kind: "credential.made", User: r.str(arg(a, 0)), Password: pw})
		return newObject("System.Management.Automation.PSCredential", "UserName", r.str(arg(a, 0)), "Password", "System.Security.SecureString")
	}
	if o := r.newCOM(class); o != nil {
		return o
	}
	if !strings.HasPrefix(l, "security.cryptography.") {
		r.b.odd = true
	}
	return newObject(class)
}
