package winshell

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/vfs"
)

func init() {
	addCmdlets(
		cmdlet{"Get-ChildItem", "Path,Filter Include Exclude Recurse! Force! File! Directory! Hidden! System! Name! Depth Attributes", psDir},
		cmdlet{"Get-Item", "Path Force! Stream", psItem},
		cmdlet{"Get-Content", "Path Raw! Encoding TotalCount Head First Tail Last Wait! ReadCount Delimiter Stream Force!", psContent},
		cmdlet{"Set-Content", "Path,Value Encoding Force! NoNewline! PassThru! Stream", psSetContent},
		cmdlet{"Add-Content", "Path,Value Encoding Force! NoNewline! PassThru! Stream", psSetContent},
		cmdlet{"Clear-Content", "Path Force!", psSetContent},
		cmdlet{"Out-File", "FilePath,Encoding InputObject Append! Force! NoClobber! NoNewline! Width", psOutFile},
		cmdlet{"Tee-Object", "FilePath InputObject Append! Variable", psOutFile},
		cmdlet{"New-Item", "Path ItemType Type Name Value Force!", psNewItem},
		cmdlet{"mkdir", "Path Name Force!", psNewItem},
		cmdlet{"Remove-Item", "Path Recurse! Force! Filter Include Exclude", psRemove},
		cmdlet{"Copy-Item", "Path,Destination Recurse! Force! Filter PassThru! ToSession FromSession Container!", psCopy},
		cmdlet{"Move-Item", "Path,Destination Force! Filter PassThru!", psCopy},
		cmdlet{"Rename-Item", "Path,NewName Force! PassThru!", psRename},
		cmdlet{"Test-Path", "Path PathType", psTestPath},
		cmdlet{"Resolve-Path", "Path", psResolve},
		cmdlet{"Join-Path", "Path,ChildPath", func(r *psRun, c *psCall) {
			c.emit(strings.TrimRight(c.str(r, "Path"), `\/`) + `\` + strings.TrimLeft(c.str(r, "ChildPath"), `\/`))
		}},
		cmdlet{"Split-Path", "Path Parent! Leaf! Qualifier! Extension!", psSplitPath},
		cmdlet{"Set-Location", "Path PassThru!", psCD},
		cmdlet{"Push-Location", "Path", psCD},
		cmdlet{"Pop-Location", "", func(r *psRun, _ *psCall) {
			if n := len(r.pushed); n > 0 {
				d := r.pushed[n-1]
				r.pushed = r.pushed[:n-1]
				r.drive, r.dirs[d[0]] = d[0], d
			}
		}},
		cmdlet{"Get-Location", "", func(r *psRun, c *psCall) {
			c.emit(newObject("System.Management.Automation.PathInfo", "Path", r.cwd()))
		}},
		cmdlet{"Unblock-File", "Path", func(*psRun, *psCall) {}},
		cmdlet{"Get-FileHash", "Path,Algorithm", psHashFile},
		cmdlet{"Expand-Archive", "Path,DestinationPath Force!", psArchive},
		cmdlet{"Compress-Archive", "Path,DestinationPath Force! Update! CompressionLevel", psArchive},
		cmdlet{"Get-ItemProperty", "Path,Name", psProperty},
		cmdlet{"Get-ItemPropertyValue", "Path,Name", psProperty},
		cmdlet{"Set-ItemProperty", "Path,Name,Value Type PropertyType Force!", psSetProperty},
		cmdlet{"New-ItemProperty", "Path,Name Value PropertyType Type Force!", psSetProperty},
		cmdlet{"Remove-ItemProperty", "Path,Name Force!", psSetProperty},
		cmdlet{"Get-Acl", "Path", func(r *psRun, c *psCall) {
			c.emit(newObject("table:acl", "Path", c.str(r, "Path"), "Owner", `BUILTIN\Administrators`, "Access", `NT AUTHORITY\SYSTEM Allow  FullControl...`))
		}},
		cmdlet{"Set-Acl", "Path,AclObject", func(*psRun, *psCall) {}},
	)
}

// item is a file or directory as an object.
func (r *psRun) item(i vfs.Info) *object {
	full := WinPath(i.Path)
	mode := []byte("-a----")
	class := "System.IO.FileInfo"
	if i.Mode.IsDir() {
		mode, class = []byte("d-----"), "System.IO.DirectoryInfo"
	}
	for _, x := range []struct{ bit, at int }{{attrReadOnly, 2}, {attrHidden, 3}, {attrSystem, 4}} {
		if i.GID&x.bit != 0 {
			mode[x.at] = "--rhs-"[x.at]
		}
	}
	ext := path.Ext(i.Name)
	dir, _ := splitPath(full)
	if len(dir) > 3 {
		dir = strings.TrimSuffix(dir, `\`)
	}
	o := newObject(class, "Name", i.Name, "FullName", full, "Mode", string(mode[:len(mode)-map[bool]int{true: 1}[r.ps.core]]), "LastWriteTime", i.MTime, "CreationTime", i.MTime, "LastAccessTime", i.MTime, "Extension", ext,
		"BaseName", strings.TrimSuffix(i.Name, ext), "Exists", true, "PSIsContainer", i.Mode.IsDir(), "Attributes", map[bool]string{true: "Directory", false: "Archive"}[i.Mode.IsDir()], "_dir", dir)
	if !i.Mode.IsDir() {
		o.put("Length", i.Len())
		o.put("DirectoryName", dir)
	}
	return o
}

// paths are the files a cmdlet is to work on, from its argument or the pipeline.
func (r *psRun) paths(c *psCall, k string) []string {
	var out []string
	add := func(v any) {
		if o, ok := v.(*object); ok {
			if p, ok := o.get("FullName"); ok {
				v = p
			}
		}
		if s := r.str(v); s != "" && len(out) < 10_000 {
			out = append(out, s)
		}
	}
	if v, ok := c.set[strings.ToLower(k)]; ok {
		for _, x := range list(v) {
			add(x)
		}
	} else {
		for _, x := range c.in {
			add(x)
		}
	}
	r.b.tick(1 + len(out))
	return out
}

// find resolves one path, wildcards and all, reporting what is missing.
func (r *psRun) find(c *psCall, p string) []vfs.Info {
	p = strings.TrimPrefix(strings.TrimPrefix(p, "Microsoft.PowerShell.Core\\"), "FileSystem::")
	if strings.ContainsAny(p, "*?") {
		var out []vfs.Info
		for _, f := range r.glob(p) {
			out = append(out, f.info)
		}
		return out
	}
	_, i, err := r.disk.Find(r.path(p))
	if err != nil {
		r.missing(c, p)
		return nil
	}
	return []vfs.Info{i}
}

func (r *psRun) missing(c *psCall, p string) {
	full := r.path(p)
	if len(p) > 1 && p[1] == ':' && p[0]|0x20 != 'c' && p[0]|0x20 != 'd' {
		c.errorf(r, "DriveNotFound", "ObjectNotFound: ("+p[:1]+":String) [], DriveNotFoundException", "Cannot find drive. A drive with the name '%s' does not exist.", p[:1])
		return
	}
	c.errorf(r, "PathNotFound", "ObjectNotFound: ("+full+":String) [], ItemNotFoundException", "Cannot find path '%s' because it does not exist.", full)
}

// refused reports why something could not be done to a file.
func (r *psRun) refused(c *psCall, p string, err error) {
	switch {
	case errors.Is(err, errInUse):
		c.errorf(r, "GetContentReaderIOError", "ReadError: ("+p+":String) [], IOException", "The process cannot access the file '%s' because it is being used by another process.", p)
	case errors.Is(err, errNoPath) || errors.Is(err, errNoFile):
		c.errorf(r, "GetContentWriterDirectoryNotFoundError", "ObjectNotFound: ("+p+":String) [], DirectoryNotFoundException", "Could not find a part of the path '%s'.", p)
	case errors.Is(err, errName):
		c.errorf(r, "ItemExistsNotSupportedError", "InvalidArgument: ("+p+":String) [], NotSupportedException", "The given path's format is not supported.")
	case errors.Is(err, fs.ErrPermission):
		c.errorf(r, "UnauthorizedAccessError", "PermissionDenied: ("+p+":String) [], UnauthorizedAccessException", "Access to the path '%s' is denied.", p)
	default:
		c.errorf(r, "WriteError", "WriteError: ("+p+":String) [], IOException", "There is not enough space on the disk.")
	}
}

func psDir(r *psRun, c *psCall) {
	ps := r.paths(c, "Path")
	if len(ps) == 0 {
		ps = []string{r.cwd()}
	}
	depth := 0
	if c.has("Recurse") {
		depth = 60
	}
	if c.has("Depth") {
		depth = int(number(c.set["depth"]))
	}
	keep := func(i vfs.Info) bool {
		hidden := i.GID&(attrHidden|attrSystem) != 0
		if hidden && !c.has("Force") && !c.has("Hidden") || c.has("Hidden") && !hidden || c.has("File") && i.Mode.IsDir() || c.has("Directory") && !i.Mode.IsDir() {
			return false
		}
		if f := c.str(r, "Filter"); f != "" && !match(f, i.Name) {
			return false
		}
		for _, x := range list(c.set["exclude"]) {
			if match(r.str(x), i.Name) {
				return false
			}
		}
		in := list(c.set["include"])
		return len(in) == 0 || slices.ContainsFunc(in, func(x any) bool { return match(r.str(x), i.Name) })
	}
	var walk func(dir string, left int)
	walk = func(dir string, left int) {
		r.tick()
		l := r.disk.List(dir)
		var sub []vfs.Info
		order(l, "gn")
		for _, i := range l {
			if keep(i) {
				if c.has("Name") {
					c.emit(i.Name)
				} else {
					c.emit(r.item(i))
				}
			}
			if i.Mode.IsDir() && left > 0 && (c.has("Force") || i.GID&(attrHidden|attrSystem) == 0) {
				sub = append(sub, i)
			}
		}
		for _, i := range sub {
			walk(i.Path, left-1)
		}
	}
	for _, p := range ps {
		if keys, none := r.regKeys(p); !none {
			for _, key := range keys {
				if strings.ContainsAny(regKey(p), "*?") {
					c.emit(newObject("Microsoft.Win32.RegistryKey", "Name", key))
				} else {
					r.regChildren(c, key)
				}
			}
			continue
		}
		switch strings.ToLower(strings.TrimRight(p, `\`)) {
		case "env:":
			for _, k := range sorted(r.env) {
				c.emit(newObject("table:env", "Name", r.names[k], "Value", r.env[k]))
			}
			continue
		}
		glob := strings.ContainsAny(p, "*?")
		for _, i := range r.find(c, p) {
			if i.Mode.IsDir() && !glob {
				walk(i.Path, depth)
			} else if keep(i) {
				c.emit(r.item(i))
			}
		}
	}
}

func psItem(r *psRun, c *psCall) {
	for _, p := range r.paths(c, "Path") {
		if keys, none := r.regKeys(p); !none {
			for _, key := range keys {
				c.emit(newObject("Microsoft.Win32.RegistryKey", "Name", key))
			}
			continue
		}
		if k, ok := strings.CutPrefix(strings.ToLower(p), "env:"); ok {
			c.emit(newObject("table:env", "Name", r.names[strings.ToUpper(k)], "Value", r.getenv(k)))
			continue
		}
		for _, i := range r.find(c, p) {
			c.emit(r.item(i))
		}
	}
}

func psContent(r *psRun, c *psCall) {
	for _, p := range r.paths(c, "Path") {
		for _, i := range r.find(c, p) {
			full := WinPath(i.Path)
			b, err := r.disk.Read(full)
			if err != nil {
				r.refused(c, full, err)
				continue
			}
			b = b[:min(len(b), maxPipe)]
			r.b.tick(1 + len(b)/1024)
			if e := strings.ToLower(c.str(r, "Encoding")); e == "byte" || c.has("AsByteStream") {
				c.emit(b)
				continue
			}
			if c.has("Raw") {
				c.emit(decodeText(b))
				continue
			}
			l := textLines(decodeText(b))
			for _, k := range []string{"totalcount", "head", "first"} {
				if v, ok := c.set[k]; ok {
					l = l[:min(len(l), max(int(number(v)), 0))]
				}
			}
			for _, k := range []string{"tail", "last"} {
				if v, ok := c.set[k]; ok {
					l = l[max(0, len(l)-max(int(number(v)), 0)):]
				}
			}
			for _, x := range l {
				c.emit(x)
			}
		}
	}
}

// inBytes is text in the encoding asked for.
func (r *psRun) inBytes(s, enc, usual string) []byte {
	if enc == "" {
		enc = usual
	}
	switch strings.ToLower(enc) {
	case "unicode", "utf16", "utf-16":
		return append([]byte("\xff\xfe"), encodeUTF16(s)...)
	case "utf8", "utf8bom":
		if !r.ps.core || strings.HasSuffix(strings.ToLower(enc), "bom") {
			return append([]byte("\xef\xbb\xbf"), s...)
		}
	}
	return []byte(s)
}

func psSetContent(r *psRun, c *psCall) {
	in := c.in
	if v, ok := c.set["value"]; ok {
		in = list(v)
	}
	var b []byte
	if len(in) > 0 && c.name != "Clear-Content" {
		raw := true
		for _, x := range in {
			_, isRaw := x.([]byte)
			raw = raw && isRaw
		}
		if e := strings.ToLower(c.str(r, "Encoding")); raw || e == "byte" {
			b, _ = r.cast("byte[]", collapse(in)).([]byte)
			if x, ok := collapse(in).([]byte); ok {
				b = x
			}
		} else {
			var s strings.Builder
			for _, x := range in {
				s.WriteString(r.str(x))
				if !c.has("NoNewline") {
					s.WriteString("\r\n")
				}
				if s.Len() > maxPipe {
					panic(halt{errKilled})
				}
			}
			b = r.inBytes(s.String(), c.str(r, "Encoding"), "ascii")
		}
	}
	for _, p := range list(c.set["path"]) {
		full := r.path(r.str(p))
		f, err := r.disk.Write(full, b, c.name == "Add-Content")
		if err != nil {
			r.refused(c, full, err)
			continue
		}
		r.wroteFile(f, c.name)
	}
}

func psOutFile(r *psRun, c *psCall) {
	in := c.in
	if v, ok := c.set["inputobject"]; ok {
		in = list(v)
	}
	if c.name == "Tee-Object" {
		for _, x := range in {
			c.emit(x)
		}
		if v := c.str(r, "Variable"); v != "" {
			r.setVar(strings.ToLower(v), collapse(in))
			return
		}
	}
	s := crlf(r.render(in))
	if c.has("NoNewline") {
		s = strings.TrimSuffix(s, "\r\n")
	}
	b := r.inBytes(s, c.str(r, "Encoding"), map[bool]string{true: "utf8", false: "unicode"}[r.ps.core])
	full := r.path(c.str(r, "FilePath"))
	f, err := r.disk.Write(full, b, c.has("Append"))
	if err != nil {
		r.refused(c, full, err)
		return
	}
	r.wroteFile(f, c.name)
}

func psNewItem(r *psRun, c *psCall) {
	kind := strings.ToLower(c.str(r, "ItemType") + c.str(r, "Type"))
	if c.name == "mkdir" {
		kind = "directory"
	}
	ps := r.paths(c, "Path")
	if n := c.str(r, "Name"); n != "" {
		if len(ps) == 0 {
			ps = []string{"."}
		}
		ps = []string{strings.TrimRight(ps[0], `\`) + `\` + n}
	}
	for _, p := range ps {
		if key := regKey(p); key != "" {
			r.regSet(key, regValue{})
			c.emit(newObject("Microsoft.Win32.RegistryKey", "Name", key))
			continue
		}
		full := r.path(p)
		_, i, err := r.disk.Find(full)
		var f string
		switch {
		case err == nil && (!c.has("Force") || (kind == "directory") != i.Mode.IsDir()):
			what := "The file '" + full + "' already exists."
			if i.Mode.IsDir() {
				what = "An item with the specified name " + full + " already exists."
			}
			c.errorf(r, map[bool]string{true: "DirectoryExist", false: "NewItemIOError"}[i.Mode.IsDir()], "ResourceExists: ("+full+":String) [], IOException", "%s", what)
			continue
		case strings.HasPrefix(kind, "d"):
			err = r.disk.Mkdir(full)
			if errors.Is(err, fs.ErrExist) {
				err = nil
			}
		default:
			f, err = r.disk.Write(full, []byte(c.str(r, "Value")), false)
			if err == nil {
				r.wroteFile(f, "New-Item")
			}
		}
		if err != nil {
			r.refused(c, full, err)
			continue
		}
		if _, i, err := r.disk.Find(full); err == nil {
			c.emit(r.item(i))
		}
	}
}

func psRemove(r *psRun, c *psCall) {
	for _, p := range r.paths(c, "Path") {
		if key := regKey(p); key != "" {
			r.regDrop(key)
			continue
		}
		if k, ok := strings.CutPrefix(strings.ToLower(p), "env:"); ok {
			r.setenv(k, "")
			continue
		}
		for _, i := range r.find(c, p) {
			full := WinPath(i.Path)
			if i.Mode.IsDir() && !c.has("Recurse") && len(r.disk.List(i.Path)) > 0 {
				c.errorf(r, "RemoveItemIOError", "WriteError: ("+full+":String) [], IOException", "The directory is not empty.")
				continue
			}
			if err := r.disk.Remove(full, c.has("Recurse")); err != nil {
				r.refused(c, full, err)
			}
		}
	}
}

func psCopy(r *psRun, c *psCall) {
	to := c.str(r, "Destination")
	if to == "" {
		to = "."
	}
	for _, p := range r.paths(c, "Path") {
		for _, i := range r.find(c, p) {
			from, dst := WinPath(i.Path), r.target(to, i.Name)
			var err error
			switch {
			case c.name == "Move-Item":
				err = r.disk.Rename(from, dst)
			case i.Mode.IsDir() && c.has("Recurse"):
				_, err = (&call{frame: r.frame, stdio: r.stdio}).copyTree(from, dst, func(string) {})
			case i.Mode.IsDir():
				err = r.disk.Mkdir(dst)
			default:
				var b []byte
				if b, err = r.disk.Read(from); err == nil {
					var f string
					if f, err = r.disk.Write(dst, b, false); err == nil && r.mine(i) {
						r.wroteFile(f, "Copy-Item")
					}
				}
			}
			if err != nil {
				r.refused(c, dst, err)
			}
		}
	}
}

func psRename(r *psRun, c *psCall) {
	for _, p := range r.paths(c, "Path") {
		for _, i := range r.find(c, p) {
			dir, _ := splitPath(WinPath(i.Path))
			if err := r.disk.Rename(WinPath(i.Path), strings.TrimSuffix(dir, `\`)+`\`+c.str(r, "NewName")); err != nil {
				r.refused(c, WinPath(i.Path), err)
			}
		}
	}
}

func psTestPath(r *psRun, c *psCall) {
	for _, p := range r.paths(c, "Path") {
		if key := regKey(p); key != "" {
			r.h.mu.Lock()
			_, ok := r.h.regFind(key)
			r.h.mu.Unlock()
			c.emit(ok)
			continue
		}
		if k, ok := strings.CutPrefix(strings.ToLower(p), "env:"); ok {
			c.emit(r.getenv(k) != "")
			continue
		}
		if strings.ContainsAny(p, "*?") {
			c.emit(len(r.glob(p)) > 0)
			continue
		}
		_, i, err := r.disk.Find(r.path(p))
		ok := err == nil
		switch strings.ToLower(c.str(r, "PathType")) {
		case "leaf":
			ok = ok && !i.Mode.IsDir()
		case "container":
			ok = ok && i.Mode.IsDir()
		}
		c.emit(ok)
	}
}

func psResolve(r *psRun, c *psCall) {
	for _, p := range r.paths(c, "Path") {
		for _, i := range r.find(c, p) {
			c.emit(newObject("System.Management.Automation.PathInfo", "Path", WinPath(i.Path)))
		}
	}
}

func psSplitPath(r *psRun, c *psCall) {
	for _, p := range r.paths(c, "Path") {
		dir, name := splitPath(strings.TrimRight(p, `\`))
		switch {
		case c.has("Leaf"):
			c.emit(name)
		case c.has("Qualifier"):
			c.emit(p[:min(2, len(p))])
		case c.has("Extension"):
			c.emit(path.Ext(name))
		default:
			c.emit(strings.TrimSuffix(dir, `\`))
		}
	}
}

func psCD(r *psRun, c *psCall) {
	p := c.str(r, "Path")
	if c.name == "Push-Location" && len(r.pushed) < 100 {
		r.pushed = append(r.pushed, r.cwd())
	}
	if p == "" || p == "~" {
		p = r.user.home
	}
	_, i, err := r.disk.Find(r.path(p))
	if err != nil || !i.Mode.IsDir() {
		r.missing(c, p)
		return
	}
	w := WinPath(i.Path)
	r.drive, r.dirs[w[0]] = w[0], w
}

func psHashFile(r *psRun, c *psCall) {
	alg := strings.ToUpper(c.str(r, "Algorithm"))
	if alg == "" {
		alg = "SHA256"
	}
	for _, p := range r.paths(c, "Path") {
		for _, i := range r.find(c, p) {
			b, err := r.disk.Read(WinPath(i.Path))
			if err != nil {
				continue
			}
			c.emit(newObject("table:hash", "Algorithm", alg, "Hash", strings.ToUpper(hashOf(alg, b)), "Path", WinPath(i.Path)))
		}
	}
}

func psArchive(r *psRun, c *psCall) {
	if c.name == "Compress-Archive" {
		f, err := r.disk.Write(r.path(c.str(r, "DestinationPath")), []byte("PK\x05\x06"+strings.Repeat("\x00", 18)), false)
		if err != nil {
			r.refused(c, r.path(c.str(r, "DestinationPath")), err)
			return
		}
		r.wroteFile(f, c.name)
		return
	}
	for _, p := range r.paths(c, "Path") {
		for _, i := range r.find(c, p) {
			to := c.str(r, "DestinationPath")
			if to == "" {
				to = strings.TrimSuffix(i.Name, path.Ext(i.Name))
			}
			if err := r.unzip(i.Data, r.path(to)); err != nil {
				r.throw(psError{msg: `Exception calling "ExtractToDirectory" with "2" argument(s): "End of Central Directory record could not be found."`, category: "NotSpecified: (:) [], MethodInvocationException", id: "InvalidDataException"})
			}
		}
	}
}

func (r *psRun) regChildren(c *psCall, key string) bool {
	r.h.mu.Lock()
	n, ok := r.h.regFind(key)
	for i, s := range n.subs {
		n.subs[i] = r.h.regName(key, s)
	}
	r.h.mu.Unlock()
	for _, s := range n.subs {
		c.emit(newObject("Microsoft.Win32.RegistryKey", "Name", key+`\`+s))
	}
	return ok
}

func psProperty(r *psRun, c *psCall) {
	for _, p := range r.paths(c, "Path") {
		keys, none := r.regKeys(p)
		if none {
			for _, i := range r.find(c, p) {
				c.emit(r.item(i))
			}
			continue
		}
		for _, key := range keys {
			r.keyValues(c, p, key)
		}
	}
}

// keyValues emits the values of a registry key as one object.
func (r *psRun) keyValues(c *psCall, p, key string) {
	r.h.mu.Lock()
	vals := slices.Clone(r.regValues(key))
	r.h.mu.Unlock()
	if len(vals) == 0 {
		if !strings.ContainsAny(p, "*?") {
			r.missing(c, p)
		}
		return
	}
	o := newObject("PSCustomObject")
	want := list(c.set["name"])
	for _, v := range vals {
		if len(want) > 0 && !slices.ContainsFunc(want, func(x any) bool { return match(r.str(x), v.name) }) {
			continue
		}
		var d any = v.data
		if n, err := strconv.ParseInt(strings.TrimPrefix(v.data, "0x"), 16, 64); err == nil && v.kind == "REG_DWORD" {
			d = n
		}
		if c.name == "Get-ItemPropertyValue" {
			c.emit(d)
			continue
		}
		o.put(v.name, d)
	}
	if c.name == "Get-ItemPropertyValue" {
		return
	}
	if len(o.props) == 0 {
		c.errorf(r, "System.Management.Automation.PSArgumentException", "InvalidArgument: ("+c.str(r, "Name")+":String) [], PSArgumentException", "Property %s does not exist at path %s.", c.str(r, "Name"), key)
		return
	}
	for n := range o.props {
		o.brief = append(o.brief, o.props[n].name)
	}
	_, leaf := splitPath(key)
	for _, kv := range [][2]string{{"PSPath", `Microsoft.PowerShell.Core\Registry::` + key}, {"PSChildName", leaf}, {"PSProvider", `Microsoft.PowerShell.Core\Registry`}} {
		o.put(kv[0], kv[1])
		o.brief = append(o.brief, kv[0])
	}
	o.class = "list:registry"
	c.emit(o)
}

func psSetProperty(r *psRun, c *psCall) {
	for _, p := range r.paths(c, "Path") {
		key := regKey(p)
		if key == "" {
			continue // a file's attributes
		}
		v := regValue{name: c.str(r, "Name"), kind: "REG_SZ", data: c.str(r, "Value")}
		if _, num := c.set["value"].(int64); num || strings.EqualFold(c.str(r, "Type")+c.str(r, "PropertyType"), "dword") {
			v.kind, v.data = "REG_DWORD", fmt.Sprintf("0x%x", int64(number(c.set["value"])))
		}
		if c.name == "Remove-ItemProperty" {
			v.kind, v.data = "", ""
		}
		r.recordReg(key, v)
	}
}

// selectString is a -Pattern as an expression.
func (r *psRun) selectString(c *psCall) []*regexp.Regexp {
	var out []*regexp.Regexp
	for _, p := range list(c.set["pattern"]) {
		s := r.str(p)
		if c.has("SimpleMatch") {
			s = regexp.QuoteMeta(s)
		}
		out = append(out, r.regex(s, !c.has("CaseSensitive")))
	}
	return out
}
