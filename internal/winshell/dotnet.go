package winshell

import (
	"context"
	"crypto/md5"  //nolint:gosec // as scripts ask for it
	"crypto/sha1" //nolint:gosec // as above
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	mem "github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/event"
)

// The objects of .NET and COM that droppers are made of: what PowerShell makes with New-Object, and SQL Server with
// sp_OACreate. An object keeps what it was told in its properties, those whose names begin with _ unseen.

// bound is a method that was named and not called: ($w.DownloadString).Invoke(…).
type bound struct {
	of   any
	typ  string // or it belongs to a type
	name string
}

// callable are the methods that scripts pick up in this way.
var callable = words2set("downloadstring downloadfile downloaddata openread uploadstring frombase64string getstring getbytes load start create run exec open send shellexecute getresponse getresponsestream readtoend " +
	"invokescript newscriptblock write savetofile replace split substring join format tostring")

func words2set(s string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(s) {
		m[w] = true
	}
	return m
}

// comClasses are the COM objects that can be made, by the names they go by.
var comClasses = map[string]string{
	"msxml2.xmlhttp": "http", "microsoft.xmlhttp": "http", "msxml2.serverxmlhttp": "http", "winhttp.winhttprequest.5.1": "http",
	"{88d96a0a-f192-11d4-a65f-0040963251e5}": "http", "{88d96a0b-f192-11d4-a65f-0040963251e5}": "http", "{2087c2f4-2cef-4953-a8ab-66779b670495}": "http",
	"adodb.stream": "stream", "{00000566-0000-0010-8000-00aa006d2ea4}": "stream",
	"wscript.shell": "wsh", "wscript.shell.1": "wsh", "{72c24dd5-d70a-438b-8a42-98424b88afb8}": "wsh", "{f935dc22-1cf0-11d0-adb9-00c04fd58a0b}": "wsh",
	"shell.application": "shell", "shell.application.1": "shell", "{13709620-c279-11ce-a49e-444553540000}": "shell",
	"scripting.filesystemobject": "files", "{0d43fe01-f093-11cf-8940-00a0c9054228}": "files",
}

// newCOM makes a COM object, or returns nil for a class that is not one of those.
func (r *psRun) newCOM(class string) *object {
	id := strings.ToLower(strings.TrimSpace(class))
	kind := comClasses[id]
	if i := strings.IndexByte(id, '.'); kind == "" && i > 0 { // Msxml2.XMLHTTP.6.0
		if j := strings.IndexByte(id[i+1:], '.'); j > 0 {
			kind = comClasses[id[:i+1+j]]
		}
	}
	switch kind {
	case "":
		return nil
	case "http":
		return newObject("System.__ComObject", "_com", kind, "readyState", int64(0), "status", int64(0), "statusText", "", "responseText", "", "responseBody", nil)
	case "stream":
		return newObject("System.__ComObject", "_com", kind, "Type", int64(2), "Mode", int64(0), "Charset", "Unicode", "State", int64(0), "Position", int64(0), "Size", int64(0))
	case "wsh":
		return newObject("System.__ComObject", "_com", kind, "CurrentDirectory", r.cwd())
	}
	return newObject("System.__ComObject", "_com", kind)
}

// data is the content of an object that has some.
func data(o *object) []byte {
	v, _ := o.get("_data")
	b, _ := v.([]byte)
	return b
}

// bytesOf is a value as bytes: those it has, or those of its text.
func (r *psRun) bytesOf(v any) []byte {
	switch t := v.(type) {
	case []byte:
		return t
	case *object:
		return data(t)
	case []any:
		b, _ := r.cast("byte[]", t).([]byte)
		return b
	}
	return []byte(r.str(v))
}

// comMethod calls a method of a COM object. ok is false when it has none of that name.
func (r *psRun) comMethod(o *object, l string, a []any) (v any, ok bool) {
	kind, _ := o.get("_com")
	s0 := r.str(arg(a, 0))
	switch kind {
	case "http":
		switch l {
		case "open":
			o.put("_method", strings.ToUpper(s0))
			o.put("_url", r.str(arg(a, 1)))
			o.put("readyState", int64(1))
		case "send":
			r.comSend(o, arg(a, 0))
		case "getresponseheader":
			t, _ := o.get("_type")
			return r.str(t), true
		case "getallresponseheaders":
			t, _ := o.get("_type")
			return "Content-Type: " + r.str(t) + "\r\n", true
		case "waitforresponse":
			return true, true
		case "setrequestheader":
			h, ok := get(o, "_headers").(*hashT)
			if !ok {
				h = newHash()
				o.put("_headers", h)
			}
			if len(h.keys) < 100 {
				h.put(r.str(arg(a, 0)), arg(a, 1))
			}
			return nil, true
		case "setoption", "settimeouts", "setproxy", "setproxycredentials", "setcredentials", "setautologonpolicy", "abort":
		default:
			return nil, false
		}
		return nil, true
	case "stream":
		return r.adoStream(o, l, a)
	case "wsh":
		switch l {
		case "run":
			if r.log(event.Event{Kind: event.Command, Command: s0, Data: map[string]any{"via": "WScript.Shell"}}); truth(arg(a, 2)) {
				_, code := r.output(s0)
				return int64(code), true
			}
			r.spawnLine(s0)
			return int64(0), true
		case "exec":
			r.log(event.Event{Kind: event.Command, Command: s0, Data: map[string]any{"via": "WScript.Shell"}})
			text, code := r.output(s0)
			return newObject("System.__ComObject", "_com", "exec", "Status", int64(1), "ExitCode", int64(code), "ProcessID", int64(r.h.lastPID()), "StdOut", r.textStream([]byte(text)), "StdErr", r.textStream(nil), "StdIn", r.textStream(nil)), true
		case "regwrite":
			key, name := splitPath(s0)
			kind := r.str(arg(a, 2))
			if kind == "" {
				kind = "REG_SZ"
			}
			r.recordReg(strings.TrimSuffix(key, `\`), regValue{name: name, kind: kind, data: r.str(arg(a, 1))})
			return nil, true
		case "expandenvironmentstrings":
			return r.percent(s0), true
		case "popup", "sendkeys", "appactivate":
			return int64(0), true
		}
	case "shell":
		if l == "shellexecute" {
			line := strings.TrimSpace(s0 + " " + r.str(arg(a, 1)))
			r.log(event.Event{Kind: event.Command, Command: line, Data: map[string]any{"via": "Shell.Application"}})
			r.spawnLine(line)
			return nil, true
		}
	case "files":
		return r.fileSystem(l, a)
	case "text":
		return r.textMethod(o, l, a)
	case "exec":
		return nil, l == "terminate"
	}
	return nil, false
}

// comSend is the request that an XMLHTTP object makes.
func (r *psRun) comSend(o *object, body any) {
	u, _ := o.get("_url")
	m, _ := o.get("_method")
	link, method := r.str(u), r.str(m)
	if link == "" {
		r.comFailed("0x8000000A", "The data necessary to complete this operation is not yet available.")
	}
	sent, isBytes := body.([]byte)
	if s := r.str(body); !isBytes {
		sent = []byte(s)
	}
	b, kind, err := r.request(link, "XMLHTTP", "", method, r.headOf(o, "_headers"), sent)
	status := http.StatusOK
	if no := refusal(0); errors.As(err, &no) {
		status, err = int(no), nil
	}
	switch {
	case errors.Is(err, errNoName):
		r.comFailed("0x80072EE7", "The server name or address could not be resolved")
	case err != nil:
		r.comFailed("0x80072EE2", "The operation timed out")
	}
	for k, v := range map[string]any{"readyState": int64(4), "status": int64(status), "statusText": http.StatusText(status), "responseBody": b, "responseText": decodeText(b[:min(len(b), maxText)]), "_type": kind} {
		o.put(k, v)
	}
}

func (r *psRun) comFailed(code, text string) {
	r.throw(psError{msg: text, category: "OperationStopped: (:) [], COMException", id: "System.Runtime.InteropServices.COMException", code: code})
}

// adoStream is ADODB.Stream, which droppers put a download on the disk with.
func (r *psRun) adoStream(o *object, l string, a []any) (any, bool) {
	b := data(o)
	set := func(b []byte, at int) {
		o.put("_data", b)
		o.put("Size", int64(len(b)))
		o.put("Position", int64(at))
	}
	p, _ := o.get("Position")
	at := min(max(int(number(p)), 0), len(b))
	put := func(x []byte) {
		if at+len(x) <= maxDiskBytes {
			b = append(b[:at:at], x...)
			set(b, len(b))
		}
	}
	switch l {
	case "open":
		o.put("State", int64(1))
	case "close":
		o.put("State", int64(0))
		set(nil, 0)
	case "write":
		put(r.bytesOf(arg(a, 0)))
	case "writetext":
		s := r.str(arg(a, 0))
		if number(arg(a, 1)) == 1 {
			s += "\r\n"
		}
		put([]byte(s))
	case "read":
		o.put("Position", int64(len(b)))
		return b[at:], true
	case "readtext":
		o.put("Position", int64(len(b)))
		return decodeText(b[at:]), true
	case "loadfromfile":
		x, err := r.disk.Read(r.path(r.str(arg(a, 0))))
		if err != nil {
			r.comFailed("0x800A0BBA", "File could not be opened.")
		}
		set(x, 0)
	case "savetofile":
		f, err := r.disk.Write(r.path(r.str(arg(a, 0))), b, false)
		if err != nil {
			r.comFailed("0x800A0BBC", "Write to file failed.")
		}
		r.used(b)
		r.wroteFile(f, "ADODB.Stream")
	case "copyto":
		if to, ok := arg(a, 0).(*object); ok {
			to.put("_data", b)
			to.put("Size", int64(len(b)))
		}
	case "flush", "seteos", "skipline", "cancel":
	default:
		return nil, false
	}
	return nil, true
}

// fileSystem is Scripting.FileSystemObject.
func (r *psRun) fileSystem(l string, a []any) (any, bool) {
	p, q := r.path(r.str(arg(a, 0))), r.path(r.str(arg(a, 1)))
	_, i, err := r.disk.Find(p)
	switch l {
	case "createtextfile", "opentextfile":
		mode := number(arg(a, 1))
		if l == "createtextfile" {
			mode = 2
		} else if mode == 1 || arg(a, 1) == nil {
			b, err := r.disk.Read(p)
			if err != nil {
				r.comFailed("0x800A0035", "File not found")
			}
			return r.textStream(b), true
		}
		if mode != 8 {
			if _, err := r.disk.Write(p, nil, false); err != nil {
				r.comFailed("0x800A004C", "Path not found")
			}
		}
		o := r.textStream(nil)
		o.put("_path", p)
		return o, true
	case "fileexists":
		return err == nil && !i.Mode.IsDir(), true
	case "folderexists":
		return err == nil && i.Mode.IsDir(), true
	case "deletefile", "deletefolder":
		_ = r.disk.Remove(p, l == "deletefolder")
	case "copyfile":
		if b, err := r.disk.Read(p); err == nil {
			if f, err := r.disk.Write(q, b, false); err == nil {
				r.wroteFile(f, "FileSystemObject")
			}
		}
	case "movefile":
		_ = r.disk.Rename(p, q)
	case "createfolder":
		_ = r.disk.Mkdir(p)
	case "getspecialfolder":
		return []string{`C:\Windows`, `C:\Windows\System32`, strings.TrimSuffix(r.getenv("TEMP"), `\`)}[min(max(int(number(arg(a, 0))), 0), 2)], true
	case "gettempname":
		return "rad" + strings.ToUpper(r.m.Seed.Hex(r.now().String(), 5)) + ".tmp", true
	case "getfile", "getfolder":
		if err == nil {
			return r.item(i), true
		}
		r.comFailed("0x800A0035", "File not found")
	case "getparentfoldername":
		d, _ := splitPath(r.str(arg(a, 0)))
		return strings.TrimSuffix(d, `\`), true
	default:
		return nil, false
	}
	return nil, true
}

// textStream is a file open as text, or what a program printed.
func (r *psRun) textStream(b []byte) *object {
	return newObject("System.__ComObject", "_com", "text", "_data", b, "AtEndOfStream", len(b) == 0, "Line", int64(1))
}

func (r *psRun) textMethod(o *object, l string, a []any) (any, bool) {
	b := data(o)
	rest := func(n int) {
		o.put("_data", b[n:])
		o.put("AtEndOfStream", len(b) == n)
	}
	switch l {
	case "readall":
		rest(len(b))
		return decodeText(b), true
	case "readline":
		line, _, more := strings.Cut(string(b), "\n")
		n := len(line)
		if more {
			n++
		}
		rest(n)
		return text([]byte(strings.TrimSuffix(line, "\r"))), true
	case "read":
		n := min(max(int(number(arg(a, 0))), 0), len(b))
		rest(n)
		return text(b[:n]), true
	case "write", "writeline", "writeblanklines":
		s := r.str(arg(a, 0))
		if l != "write" {
			s += "\r\n"
		}
		if p, ok := o.get("_path"); ok {
			if f, err := r.disk.Write(r.str(p), []byte(s), true); err == nil {
				r.wroteFile(f, "FileSystemObject")
			}
		}
		return nil, true
	case "close":
		return nil, true
	}
	return nil, false
}

// COM is an object that SQL Server made.
type COM struct {
	s *Shell
	o *object
}

// COMError is one that an object raised.
type COMError struct {
	Code uint32 // an HRESULT
	Text string
}

func (e *COMError) Error() string { return e.Text }

// COM makes an object of a class. ok is false for one that nobody has registered.
func (s *Shell) COM(class string) (c *COM, ok bool) {
	r := &psRun{frame: s.top}
	o := r.newCOM(class)
	return &COM{s, o}, o != nil
}

// act does something to the object with the budget of a line.
func (c *COM) act(ctx context.Context, do func(r *psRun) any) (v any, err error) {
	c.s.line(ctx, func() {
		defer func() {
			switch p := recover().(type) {
			case nil:
			case psThrow:
				code, _ := psNumber(p.e.code)
				err = &COMError{uint32(int64(number(code))), p.e.msg} //nolint:gosec // eight digits of an HRESULT
			default:
				panic(p)
			}
		}()
		f := c.s.top.child()
		f.ps = newPS("5")
		v = do(&psRun{frame: f, stdio: stdio{strings.NewReader(""), charge{c.s, discard{}}, charge{c.s, discard{}}}})
	})
	c.s.sweep()
	switch t := v.(type) {
	case *object:
		return &COM{c.s, t}, err
	case nil, string, bool, int64, float64, []byte, time.Time:
		return t, err
	}
	return "", err
}

// Get returns a property: nil, a string, bool, int64, float64, []byte, time.Time, or another COM.
func (c *COM) Get(ctx context.Context, name string) (any, error) {
	return c.act(ctx, func(r *psRun) any {
		if v, ok := c.o.get(name); ok {
			return v
		}
		return c.call(r, name, nil)
	})
}

// Set changes a property.
func (c *COM) Set(ctx context.Context, name string, v any) error {
	_, err := c.act(ctx, func(*psRun) any { c.o.put(name, plain(v)); return nil })
	return err
}

// Call calls a method.
func (c *COM) Call(ctx context.Context, name string, args ...any) (any, error) {
	return c.act(ctx, func(r *psRun) any {
		for i := range args {
			args[i] = plain(args[i])
		}
		return c.call(r, name, args)
	})
}

func (c *COM) call(r *psRun, name string, args []any) any {
	v, ok := r.comMethod(c.o, strings.ToLower(name), args)
	if !ok {
		if v, ok = c.o.get(name); !ok {
			r.throw(psError{msg: "Unknown name.", code: "0x80020006"})
		}
	}
	return v
}

// plain turns an argument from outside into a value of here.
func plain(v any) any {
	if c, ok := v.(*COM); ok {
		return c.o
	}
	return v
}

// output runs a command line and returns what it prints.
func (f *frame) output(line string) (string, int) {
	var b wrapped
	_, run := f.prepare(line, stdio{strings.NewReader(""), &b, &b})
	code := run()
	return text(b.Bytes()), code
}

// .NET's own.

// netMethod calls a method of one of .NET's objects that hold a file, a request or a process.
func (r *psRun) netMethod(o *object, l string, a []any) (v any, ok bool) {
	s0 := r.str(arg(a, 0))
	switch class := strings.ToLower(strings.TrimPrefix(o.class, "System.")); {
	case class == "io.filestream":
		return r.fileStream(o, l, a)
	case class == "io.fileinfo":
		switch l {
		case "openread", "open", "openwrite", "create":
			return r.openFile(r.str(o), map[string]string{"openread": "open", "open": strings.ToLower(s0), "openwrite": "openorcreate", "create": "create"}[l]), true
		case "delete":
			_ = r.disk.Remove(r.str(o), false)
			return nil, true
		case "copyto", "moveto":
			if b, err := r.disk.Read(r.str(o)); err == nil {
				if f, err := r.disk.Write(r.path(s0), b, false); err == nil {
					r.wroteFile(f, "powershell")
				}
			}
			if l == "moveto" {
				_ = r.disk.Remove(r.str(o), false)
			}
			return nil, true
		}
	case strings.HasPrefix(class, "security.cryptography."):
		if l == "computehash" {
			return hashBytes(class, r.contentOf(arg(a, 0))), true
		}
	case class == "net.httpwebrequest":
		switch l {
		case "getresponse", "getresponseasync":
			u, _ := o.get("RequestUri")
			link := r.str(u)
			var sent []byte
			if body, ok := o.get("_body"); ok {
				sent = data(body.(*object)) //nolint:forcetypeassert // put there below
			}
			m, _ := o.get("Method")
			head := r.headOf(o, "Headers")
			if t := r.str(get(o, "ContentType")); t != "" {
				head.Set("Content-Type", t)
			}
			b, kind, err := r.request(link, "WebRequest", "", r.str(m), head, sent)
			if err != nil {
				r.netFailed("GetResponse", link, 0, err)
			}
			return newObject("System.Net.HttpWebResponse", "IsMutuallyAuthenticated", false, "ContentLength", int64(len(b)), "ContentType", kind, "Method", r.str(m), "ResponseUri", link, "StatusCode", "OK", "StatusDescription", "OK", "_data", b), true
		case "getrequeststream":
			s := newObject("System.IO.MemoryStream", "_data", []byte(nil))
			o.put("_body", s)
			return s, true
		}
	case class == "net.httpwebresponse" && l == "getresponsestream":
		return newObject("System.IO.MemoryStream", "_data", data(o)), true
	case class == "diagnostics.process":
		switch l {
		case "start":
			info, _ := o.get("StartInfo")
			i, _ := info.(*object)
			p := r.startProcess(i)
			for _, x := range p.props {
				o.put(x.name, x.val)
			}
			return true, true
		case "waitforexit":
			return true, true
		}
	}
	return nil, false
}

// startProcess is Process.Start with a ProcessStartInfo.
func (r *psRun) startProcess(i *object) *object {
	if i == nil {
		i = newObject("")
	}
	file, _ := i.get("FileName")
	args, _ := i.get("Arguments")
	line := strings.TrimSpace(quoted(r.str(file)) + " " + r.str(args))
	r.log(event.Event{Kind: event.Command, Command: line, Data: map[string]any{"via": "Process.Start"}})
	name := r.str(file)
	name = strings.TrimSuffix(name[strings.LastIndexByte(name, '\\')+1:], ".exe")
	p := newObject("System.Diagnostics.Process", "Handles", int64(0), "Id", int64(0), "ProcessName", name, "HasExited", true, "ExitCode", int64(0))
	if v, _ := i.get("RedirectStandardOutput"); truth(v) {
		text, code := r.output(line)
		p.put("ExitCode", int64(code))
		p.put("StandardOutput", newObject("System.IO.StreamReader", "_data", []byte(text)))
		p.put("StandardError", newObject("System.IO.StreamReader", "_data", []byte(nil)))
		p.put("Id", int64(r.h.lastPID()))
		return p
	}
	p.put("Id", int64(r.spawnLine(line)))
	return p
}

func quoted(s string) string {
	if strings.ContainsAny(s, " \t") && !strings.HasPrefix(s, `"`) {
		return `"` + s + `"`
	}
	return s
}

// openFile is a FileStream. how is a FileMode.
func (r *psRun) openFile(file, how string) *object {
	p := r.path(file)
	o := newObject("System.IO.FileStream", "CanRead", true, "CanSeek", true, "CanWrite", how != "open", "Name", p, "Position", int64(0))
	_, i, err := r.disk.Find(p)
	switch {
	case how != "open" && how != "": // what is written is kept until it is closed
		if _, err := r.disk.Write(p, nil, how == "append" || how == "openorcreate"); err != nil {
			r.throw(psError{msg: `Exception calling ".ctor" with "3" argument(s): "Could not find a part of the path '` + p + `'."`, category: "NotSpecified: (:) [], MethodInvocationException", id: "DirectoryNotFoundException"})
		}
		in := &Incoming{}
		o.put("_in", opaqueFile{in})
		if b, err := r.disk.Read(p); err == nil && len(b) > 0 {
			in.WriteAt(r.d, mem.From(r.b.ctx), b, 0)
			if how == "append" {
				o.put("Position", int64(len(b)))
			}
		}
	case err != nil || i.Mode.IsDir():
		r.throw(psError{msg: `Exception calling "Open" with "3" argument(s): "Could not find file '` + p + `'."`, category: "NotSpecified: (:) [], MethodInvocationException", id: "FileNotFoundException"})
	default:
		o.put("Length", i.Len())
	}
	return o
}

// opaqueFile is a file on its way, in an object.
type opaqueFile struct{ in *Incoming }

func (r *psRun) fileStream(o *object, l string, a []any) (any, bool) {
	p, _ := o.get("Position")
	n, _ := o.get("Name")
	at, name := int64(number(p)), r.str(n)
	f, _ := o.get("_in")
	w, writes := f.(opaqueFile)
	switch l {
	case "write", "writebyte":
		if !writes {
			return nil, true
		}
		b := r.bytesOf(arg(a, 0))
		if l == "writebyte" {
			b = []byte{byte(int(number(arg(a, 0))))}
		} else if len(a) > 2 {
			from := min(max(int(number(a[1])), 0), len(b))
			b = b[from : from+min(max(int(number(a[2])), 0), len(b)-from)]
		}
		w.in.WriteAt(r.d, mem.From(r.b.ctx), b, at)
		r.used(b)
		o.put("Position", at+int64(len(b)))
	case "read":
		to, _ := arg(a, 0).([]byte)
		from := min(max(int(number(arg(a, 1))), 0), len(to))
		b, _ := r.disk.ReadAt(name, min(max(int(number(arg(a, 2))), 0), len(to)-from), at)
		o.put("Position", at+int64(len(b)))
		return int64(copy(to[from:], b)), true
	case "seek":
		o.put("Position", int64(number(arg(a, 0))))
		return arg(a, 0), true
	case "setlength":
	case "close", "dispose":
		if writes {
			o.put("_in", nil)
			w.in.Store(r.d, r.sess, r.disk, name, "powershell")
		}
	default:
		return nil, false
	}
	return nil, true
}

// contentOf is what a stream still has to give, or bytes as they are.
func (r *psRun) contentOf(v any) []byte {
	o, ok := v.(*object)
	if !ok || !strings.HasSuffix(o.class, "FileStream") {
		return r.bytesOf(v)
	}
	b, _ := r.disk.Read(r.str(get(o, "Name")))
	return b
}

func hashBytes(class string, b []byte) []byte {
	switch {
	case strings.Contains(class, "md5"):
		h := md5.Sum(b) //nolint:gosec // as above
		return h[:]
	case strings.Contains(class, "sha256"):
		h := sha256.Sum256(b)
		return h[:]
	case strings.Contains(class, "sha512"):
		h := sha512.Sum512(b)
		return h[:]
	}
	h := sha1.Sum(b) //nolint:gosec // as above
	return h[:]
}

// hostOf is the host in a link, for a message.
func hostOf(link string) string {
	u, err := url.Parse(link)
	if err != nil {
		return link
	}
	return u.Hostname()
}

// dashed is bytes as BitConverter writes them.
func dashed(b []byte) string {
	const digits = "0123456789abcdef"
	b = b[:min(len(b), maxText/3)]
	out := make([]byte, 0, 3*len(b))
	for i, x := range b {
		if i > 0 {
			out = append(out, '-')
		}
		out = append(out, digits[x>>4], digits[x&15])
	}
	return string(out)
}
