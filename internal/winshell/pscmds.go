package winshell

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"net/http"
	"net/url"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
)

func init() {
	silent := func(*psRun, *psCall) {}
	pass := func(r *psRun, c *psCall) {
		for _, v := range r.input(c) {
			c.emit(v)
		}
	}
	addCmdlets(
		cmdlet{"Write-Output", "InputObject NoEnumerate!", func(r *psRun, c *psCall) {
			for _, v := range r.input(c) {
				for _, x := range list(v) {
					c.emit(x)
				}
			}
		}},
		cmdlet{"Write-Host", "Object ForegroundColor BackgroundColor NoNewline! Separator", psWriteHost},
		cmdlet{"Out-Host", "InputObject Paging!", func(r *psRun, c *psCall) { r.display(r.input(c)) }},
		cmdlet{"Out-Default", "InputObject", func(r *psRun, c *psCall) { r.display(r.input(c)) }},
		cmdlet{"Out-Null", "InputObject", silent},
		cmdlet{"Out-String", "InputObject Stream! Width NoNewline!", func(r *psRun, c *psCall) {
			s := crlf(r.render(r.input(c)))
			if !c.has("Stream") {
				c.emit(s)
				return
			}
			for _, l := range textLines(s) {
				c.emit(l)
			}
		}},
		cmdlet{"Write-Error", "Message Exception Category ErrorId", func(r *psRun, c *psCall) {
			c.errorf(r, "Microsoft.PowerShell.Commands.WriteErrorException", "NotSpecified: (:) [Write-Error], WriteErrorException", "%s", c.str(r, "Message"))
		}},
		cmdlet{"Write-Warning", "Message", func(r *psRun, c *psCall) { r.warn("WARNING: "+c.str(r, "Message"), c) }},
		cmdlet{"Write-Verbose", "Message", func(r *psRun, c *psCall) {
			if c.has("Verbose") {
				r.warn("VERBOSE: "+c.str(r, "Message"), c)
			}
		}},
		cmdlet{"Write-Progress", "Activity,Status PercentComplete Id Completed! SecondsRemaining CurrentOperation", silent},
		cmdlet{"Write-Debug", "Message", silent}, cmdlet{"Write-Information", "MessageData,Tags", silent},
		cmdlet{"Read-Host", "Prompt AsSecureString! MaskInput!", func(r *psRun, c *psCall) {
			if p := c.str(r, "Prompt"); p != "" {
				_, _ = io.WriteString(r.out, p+": ")
			}
			s, _ := r.con.readLine(r.b.ctx, false)
			r.log(event.Event{Kind: "read.input", Command: s})
			c.emit(s)
		}},
		cmdlet{"Clear-Host", "", func(r *psRun, _ *psCall) { cls(&call{frame: r.frame, stdio: r.stdio}) }},

		cmdlet{"Select-Object", "Property InputObject First Last Skip Unique! ExpandProperty ExcludeProperty Index", psSelect},
		cmdlet{"Where-Object", "FilterScript,Value3,Value InputObject Property EQ! NE! LIKE! NOTLIKE! MATCH! NOTMATCH! GT! LT! GE! LE! CONTAINS! IN!", psWhere},
		cmdlet{"ForEach-Object", "Process Begin End InputObject MemberName Parallel ThrottleLimit", psForEach},
		cmdlet{"Sort-Object", "Property Descending! Unique! InputObject", psSort},
		cmdlet{"Get-Unique", "InputObject", func(r *psRun, c *psCall) {
			var last any
			for i, v := range r.input(c) {
				if i == 0 || !equal(r, v, last) {
					c.emit(v)
				}
				last = v
			}
		}},
		cmdlet{"Measure-Object", "Property InputObject Sum! Average! Maximum! Minimum! Line! Word! Character!", psMeasure},
		cmdlet{"Group-Object", "Property InputObject NoElement!", psGroup},
		cmdlet{"Get-Member", "Name InputObject MemberType", psMembers},
		cmdlet{"Format-List", "Property InputObject Force!", psFormat}, cmdlet{"Format-Table", "Property InputObject AutoSize! HideTableHeaders! Wrap! GroupBy", psFormat},
		cmdlet{"Select-String", "Pattern,Path InputObject SimpleMatch! CaseSensitive! Quiet! AllMatches! Context NotMatch! List!", psSelectString},
		cmdlet{"ConvertTo-Json", "InputObject Depth Compress!", psToJSON}, cmdlet{"ConvertFrom-Json", "InputObject AsHashtable! Depth", psFromJSON},
		cmdlet{"ConvertTo-Csv", "InputObject,Delimiter NoTypeInformation!", psCSV}, cmdlet{"Export-Csv", "Path InputObject Delimiter NoTypeInformation! Append! Encoding Force!", psCSV},
		cmdlet{"ConvertTo-Html", "Property InputObject", pass},
		cmdlet{"ConvertTo-SecureString", "String AsPlainText! Force! Key", func(r *psRun, c *psCall) {
			for _, v := range r.input(c) {
				c.emit(newObject("System.Security.SecureString", "Length", int64(len(r.str(v))), "_text", r.str(v)))
			}
		}},
		cmdlet{"ConvertFrom-SecureString", "SecureString AsPlainText!", func(r *psRun, c *psCall) { c.emit(r.m.Seed.Hex("win/securestring", 492)) }},
		cmdlet{"New-Object", "TypeName,ArgumentList Property ComObject", func(r *psRun, c *psCall) {
			class := c.str(r, "TypeName") + c.str(r, "ComObject")
			args := append(append([]any(nil), list(c.set["argumentlist"])...), c.rest...)
			r.span = [2]int{c.node.at, c.node.end}
			v := r.newNet(class, args)
			if h, ok := c.set["property"].(*hashT); ok {
				if o, ok := v.(*object); ok {
					for _, k := range h.keys {
						o.put(k, h.m[strings.ToLower(k)])
					}
				}
			}
			c.emit(v)
		}},
		cmdlet{"Add-Member", "MemberType,Name,Value InputObject NotePropertyName NotePropertyValue Force! PassThru!", func(r *psRun, c *psCall) {
			for _, v := range r.input(c) {
				if o, ok := v.(*object); ok {
					if n := c.str(r, "NotePropertyName"); n != "" {
						o.put(n, c.set["notepropertyvalue"])
					} else {
						o.put(c.str(r, "Name"), c.set["value"])
					}
				}
				if c.has("PassThru") {
					c.emit(v)
				}
			}
		}},
		cmdlet{"Add-Type", "TypeDefinition AssemblyName MemberDefinition Name Namespace Path Language PassThru! ReferencedAssemblies", func(r *psRun, c *psCall) {
			if s := c.str(r, "TypeDefinition") + c.str(r, "MemberDefinition"); s != "" {
				r.scriptEvent(s, "Add-Type", "")
			}
			if c.has("PassThru") {
				c.emit(opaque{c.str(r, "Name")})
			}
		}},
		cmdlet{"Set-Variable", "Name,Value Scope Option Force!", func(r *psRun, c *psCall) { r.setVar(strings.ToLower(c.str(r, "Name")), c.set["value"]) }},
		cmdlet{"New-Variable", "Name,Value Scope Option Force!", func(r *psRun, c *psCall) { r.setVar(strings.ToLower(c.str(r, "Name")), c.set["value"]) }},
		cmdlet{"Get-Variable", "Name ValueOnly! Scope", func(r *psRun, c *psCall) {
			names := list(c.set["name"])
			if len(names) == 0 {
				for _, k := range sorted(r.ps.vars) {
					names = append(names, k)
				}
			}
			for _, n := range names {
				v := r.getVar(strings.ToLower(r.str(n)))
				if c.has("ValueOnly") {
					c.emit(v)
				} else {
					c.emit(newObject("table:variable", "Name", r.str(n), "Value", v))
				}
			}
		}},
		cmdlet{"Remove-Variable", "Name Force! Scope", func(r *psRun, c *psCall) {
			for _, n := range list(c.set["name"]) {
				r.setGlobal(strings.ToLower(r.str(n)), nil)
			}
		}},

		cmdlet{"Invoke-Expression", "Command", psInvoke},
		cmdlet{"Invoke-Command", "ScriptBlock ComputerName Credential ArgumentList Session FilePath", func(r *psRun, c *psCall) {
			if t := c.str(r, "ComputerName"); t != "" && !r.isMe(t) {
				r.log(event.Event{Kind: event.Forward, Data: map[string]any{"target": t, "type": "Invoke-Command"}})
				r.b.sleep(2 * time.Second)
				c.errorf(r, "WinRMOperationTimeout,PSSessionStateBroken", "OpenError: ("+t+":String) [], PSRemotingTransportException", "[%s] Connecting to remote server %s failed with the following error message : WinRM cannot complete the operation. Verify that the specified computer name is valid, that the computer is accessible over the network, and that a firewall exception for the WinRM service is enabled and allows access from this computer.", t, t)
				return
			}
			if c.code != nil {
				for _, v := range list(r.call(c.code, list(c.set["argumentlist"]), nil, nil)) {
					c.emit(v)
				}
			}
		}},
		cmdlet{"Start-Job", "ScriptBlock ArgumentList Name FilePath", func(r *psRun, c *psCall) {
			if c.code != nil {
				r.call(c.code, list(c.set["argumentlist"]), nil, nil)
			}
			c.emit(newObject("table:job", "Id", int64(1), "Name", "Job1", "State", "Running", "Location", "localhost"))
		}},
		cmdlet{"Get-Job", "Id", silent}, cmdlet{"Receive-Job", "Job Id Wait! Keep!", silent}, cmdlet{"Wait-Job", "Job Id Timeout", silent}, cmdlet{"Remove-Job", "Job Id Force!", silent},
		cmdlet{"Start-Sleep", "Seconds Milliseconds", func(r *psRun, c *psCall) {
			d := number(c.set["seconds"])*1000 + number(c.set["milliseconds"])
			r.b.sleep(time.Duration(min(max(d, 0), float64(maxLine.Milliseconds()))) * time.Millisecond)
		}},
		cmdlet{"Get-Date", "Date Format UFormat Year Month Day", func(r *psRun, c *psCall) {
			t := r.now()
			if d, ok := c.set["date"]; ok {
				t, _ = r.cast("datetime", d).(time.Time)
			}
			switch f := c.str(r, "Format"); {
			case f != "":
				c.emit(t.Format(netTime(f)))
			case c.str(r, "UFormat") == "%s":
				c.emit(strconv.FormatInt(t.Unix(), 10))
			default:
				c.emit(t)
			}
		}},
		cmdlet{"New-TimeSpan", "Start,End Days Hours Minutes Seconds", func(r *psRun, c *psCall) {
			if s, ok := c.set["start"].(time.Time); ok {
				e, ok := c.set["end"].(time.Time)
				if !ok {
					e = r.now()
				}
				c.emit(timeSpan(e.Sub(s)))
				return
			}
			c.emit(timeSpan(time.Duration((number(c.set["days"])*86400 + number(c.set["hours"])*3600 + number(c.set["minutes"])*60 + number(c.set["seconds"])) * float64(time.Second))))
		}},
		cmdlet{"Measure-Command", "Expression", func(r *psRun, c *psCall) {
			at := time.Now()
			if c.code != nil {
				r.call(c.code, nil, nil, nil)
			}
			c.emit(timeSpan(time.Since(at)))
		}},
		cmdlet{"Get-Random", "Maximum Minimum Count InputObject SetSeed", func(r *psRun, c *psCall) {
			if in := r.input(c); len(in) > 0 {
				for range max(1, min(int(number(c.set["count"])), len(in))) {
					c.emit(in[rand.IntN(len(in))]) //nolint:gosec // Get-Random
				}
				return
			}
			lo, hi := int64(number(c.set["minimum"])), int64(math.MaxInt32)
			if c.has("Maximum") {
				hi = int64(number(c.set["maximum"]))
			}
			if hi <= lo {
				hi = lo + 1
			}
			c.emit(lo + rand.Int64N(max(hi-lo, 1))) //nolint:gosec // Get-Random
		}},
		cmdlet{"New-Guid", "", func(r *psRun, c *psCall) {
			c.emit(fmt.Sprintf("%08x-%04x-4%03x-%04x-%012x", rand.Uint32(), rand.Uint32()&0xffff, rand.Uint32()&0xfff, 0x8000|rand.Uint32()&0x3fff, rand.Uint64()&(1<<48-1))) //nolint:gosec // not a secret
		}},
		cmdlet{"Get-Command", "Name CommandType Module All! Syntax!", psWhich},
		cmdlet{"Get-Alias", "Name Definition", func(r *psRun, c *psCall) {
			for _, k := range sorted(psAliases) {
				if n := c.str(r, "Name"); n == "" || match(n, k) {
					c.emit(newObject("table:alias", "CommandType", "Alias", "Name", k+" -> "+psAliases[k], "Version", "", "Source", ""))
				}
			}
		}},
		cmdlet{"Get-Help", "Name Full! Examples! Detailed! Online!", func(r *psRun, c *psCall) {
			n := c.str(r, "Name")
			if a := psAliases[strings.ToLower(n)]; a != "" {
				n = a
			}
			if x := cmdlets[strings.ToLower(n)]; x != nil {
				c.emit(formatted("\nNAME\n    " + x.name + "\n    \nSYNTAX\n    " + syntax(x) + "\n    \n\nREMARKS\n    Get-Help cannot find the Help files for this cmdlet on this computer. It is displaying only partial help.\n\n\n"))
				return
			}
			c.emit(formatted("\nTOPIC\n    Windows PowerShell Help System\n\nSHORT DESCRIPTION\n    Displays help about Windows PowerShell cmdlets and concepts.\n\n"))
		}},
		cmdlet{"Get-History", "Count", func(r *psRun, c *psCall) {
			for i, h := range r.con.history {
				c.emit(newObject("table:history", "Id", int64(i+1), "CommandLine", h))
			}
		}},
		cmdlet{"Clear-History", "", silent}, cmdlet{"Set-PSReadLineOption", "HistorySaveStyle PredictionSource EditMode HistorySavePath", silent},
		cmdlet{"Get-PSReadLineOption", "", func(r *psRun, c *psCall) {
			c.emit(newObject("Microsoft.PowerShell.PSConsoleReadLineOptions", "HistorySavePath", r.user.home+`\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt`))
		}},
		cmdlet{"Set-ExecutionPolicy", "ExecutionPolicy,Scope Force!", psSetPolicy},
		cmdlet{"Get-ExecutionPolicy", "Scope List!", psPolicy},
		cmdlet{"Set-StrictMode", "Version Off!", silent}, cmdlet{"Update-Help", "Force!", silent}, cmdlet{"Import-Module", "Name Force! PassThru! Global!", psImport}, cmdlet{"Set-PSDebug", "Trace Off! Strict!", silent},
		cmdlet{"Start-Transcript", "Path Append! Force!", silent}, cmdlet{"Stop-Transcript", "", silent},
		cmdlet{"Install-Module", "Name Force! Scope Repository AllowClobber!", psGallery}, cmdlet{"Install-PackageProvider", "Name MinimumVersion Force!", psGallery}, cmdlet{"Set-PSRepository", "Name InstallationPolicy", silent},
		cmdlet{"Get-Module", "Name ListAvailable!", func(r *psRun, c *psCall) {
			for _, m := range [][3]string{{"Manifest", "3.1.0.0", "Microsoft.PowerShell.Management"}, {"Manifest", "3.1.0.0", "Microsoft.PowerShell.Utility"}, {"Script", "2.0.0", "PSReadLine"}} {
				c.emit(newObject("table:module", "ModuleType", m[0], "Version", m[1], "Name", m[2]))
			}
		}},
		cmdlet{"Get-Host", "", func(r *psRun, c *psCall) {
			h, _ := r.getVar("psversiontable").(*hashT)
			c.emit(newObject("System.Management.Automation.Internal.Host.InternalHost", "Name", "ConsoleHost", "Version", h.m["psversion"], "InstanceId", r.m.Seed.UUID("win/host"), "UI", "System.Management.Automation.Internal.Host.InternalHostUserInterface", "CurrentCulture", "en-US", "CurrentUICulture", "en-US"))
		}},

		cmdlet{"Invoke-WebRequest", "Uri OutFile Method Body Headers UserAgent ContentType UseBasicParsing! TimeoutSec Proxy Credential WebSession SkipCertificateCheck! MaximumRedirection PassThru! UseDefaultCredentials! InFile Form", psWeb},
		cmdlet{"Invoke-RestMethod", "Uri OutFile Method Body Headers UserAgent ContentType UseBasicParsing! TimeoutSec Proxy Credential WebSession SkipCertificateCheck! MaximumRedirection PassThru! UseDefaultCredentials! InFile Form", psWeb},
		cmdlet{"Start-BitsTransfer", "Source,Destination Priority Asynchronous! DisplayName Description TransferType", psWeb},
	)
}

// input is what a cmdlet works on: its -InputObject (or first parameter), or the pipeline.
func (r *psRun) input(c *psCall) []any {
	if v, ok := c.set["inputobject"]; ok {
		if c.name == "Write-Output" && len(c.rest) > 0 {
			return append(append([]any(nil), list(v)...), c.rest...)
		}
		return list(v)
	}
	if c.piped {
		return c.in
	}
	if c.name == "ConvertTo-SecureString" {
		return list(c.set["string"])
	}
	return nil
}

func (r *psRun) warn(s string, c *psCall) {
	if a := strings.ToLower(c.str(r, "WarningAction")); a == "silentlycontinue" || a == "ignore" {
		return
	}
	if r.o.TTY {
		s = "\x1b[93m" + s + "\x1b[m"
	}
	_, _ = io.WriteString(r.out, s+"\r\n")
}

func psWriteHost(r *psRun, c *psCall) {
	v := append([]any(nil), list(c.set["object"])...)
	if _, ok := c.set["object"]; !ok {
		v = c.in
	}
	s := r.join(append(v, c.rest...), " ")
	if r.o.TTY {
		colour := map[string]string{"black": "30", "darkred": "31", "darkgreen": "32", "darkyellow": "33", "darkblue": "34", "darkmagenta": "35", "darkcyan": "36", "gray": "37", "darkgray": "90", "red": "91", "green": "92",
			"yellow": "93", "blue": "94", "magenta": "95", "cyan": "96", "white": "97"}[strings.ToLower(c.str(r, "ForegroundColor"))]
		if colour != "" {
			s = "\x1b[" + colour + "m" + s + "\x1b[m"
		}
	}
	if !c.has("NoNewline") {
		s += "\n"
	}
	_, _ = io.WriteString(r.out, crlf(strings.ReplaceAll(s, "\r\n", "\n")))
}

func psSelect(r *psRun, c *psCall) {
	in := r.input(c)
	n := func(k string) (int, bool) {
		v, ok := c.set[k]
		return max(int(min(number(v), 1e9)), 0), ok
	}
	if k, ok := n("skip"); ok {
		in = in[min(k, len(in)):]
	}
	if k, ok := n("first"); ok {
		in = in[:min(k, len(in))]
	}
	if k, ok := n("last"); ok {
		in = in[max(0, len(in)-k):]
	}
	if v, ok := c.set["index"]; ok {
		var out []any
		for _, i := range list(v) {
			if k := int(number(i)); k >= 0 && k < len(in) {
				out = append(out, in[k])
			}
		}
		in = out
	}
	var names []any
	if v, ok := c.set["property"]; ok && len(in) > 0 {
		names = r.propNames(v, in[0])
	}
	expand := c.str(r, "ExpandProperty")
	seen := map[string]bool{}
	for _, v := range in {
		r.tick()
		if len(names) > 0 {
			v = r.pickProps(v, names)
		} else if expand != "" {
			for _, x := range list(r.property(v, expand)) {
				c.emit(x)
			}
			continue
		}
		if c.has("Unique") {
			k := strings.ToLower(r.str(v))
			if seen[k] {
				continue
			}
			seen[k] = true
		}
		c.emit(v)
	}
}

func psWhere(r *psRun, c *psCall) {
	in := r.input(c)
	if c.code != nil {
		for _, v := range in {
			if truth(r.call(c.code, nil, v, nil)) {
				c.emit(v)
			}
		}
		return
	}
	// Where-Object Name -like x*: the property, an operator as a switch, and the value.
	name := c.str(r, "Property")
	if name == "" {
		name = c.str(r, "FilterScript")
	}
	want := c.set["value"]
	if want == nil {
		want = c.set["value3"]
	}
	op := ""
	for _, o := range []string{"eq", "ne", "like", "notlike", "match", "notmatch", "gt", "lt", "ge", "le", "contains", "in"} {
		if c.has(o) {
			op = o
		}
	}
	for _, v := range in {
		p := r.property(v, name)
		if op == "" && truth(p) || op != "" && truth(r.binary("-"+op, p, want)) {
			c.emit(v)
		}
	}
}

func psForEach(r *psRun, c *psCall) {
	run := func(v, item any) {
		if b, ok := v.(*psBlock); ok {
			for _, x := range list(r.call(b, nil, item, nil)) {
				c.emit(x)
			}
		}
	}
	name := c.str(r, "MemberName")
	if s, ok := c.set["process"].(string); ok {
		name = s
	}
	// % { begin } { process } { end }
	first, body, end := c.set["begin"], c.set["process"], c.set["end"]
	if len(c.rest) > 0 {
		first, body = body, c.rest[0]
		if len(c.rest) > 1 {
			end = c.rest[1]
		}
	}
	if body == nil {
		body = c.set["parallel"]
	}
	run(first, nil)
	for _, v := range r.input(c) {
		if name != "" {
			if x := r.property(v, name); x != nil {
				c.emit(x)
			} else {
				c.emit(r.method(v, name, nil))
			}
			continue
		}
		run(body, v)
		if r.loopDone() {
			break
		}
	}
	run(end, nil)
}

func (r *psRun) keyOf(v, p any) any {
	switch t := p.(type) {
	case nil:
		return v
	case *psBlock:
		return r.call(t, nil, v, nil)
	case *hashT:
		for _, k := range t.keys {
			if strings.HasPrefix(strings.ToLower(k), "e") {
				return r.keyOf(v, t.m[strings.ToLower(k)])
			}
		}
	}
	return r.property(v, r.str(p))
}

func psSort(r *psRun, c *psCall) {
	in := append([]any(nil), r.input(c)...)
	props := list(c.set["property"])
	if len(props) == 0 {
		props = []any{nil}
	}
	keys := make([][]any, len(in))
	idx := make([]int, len(in))
	for i, v := range in {
		idx[i] = i
		for _, p := range props {
			keys[i] = append(keys[i], r.keyOf(v, p))
		}
	}
	less := func(a, b int) int {
		for k := range props {
			r.b.tick(1)
			if x := r.compare(keys[a][k], keys[b][k]); x != 0 {
				if c.has("Descending") {
					return -x
				}
				return x
			}
		}
		return 0
	}
	sort.SliceStable(idx, func(i, j int) bool { return less(idx[i], idx[j]) < 0 })
	for n, i := range idx {
		if n > 0 && c.has("Unique") && less(idx[n-1], i) == 0 {
			continue
		}
		c.emit(in[i])
	}
}

func psMeasure(r *psRun, c *psCall) {
	in, p := r.input(c), c.str(r, "Property")
	if c.has("Line") || c.has("Word") || c.has("Character") {
		s := r.join(in, "\n")
		c.emit(newObject("table:textmeasure", "Lines", int64(len(textLines(s))), "Words", int64(len(strings.Fields(s))), "Characters", int64(len(s)), "Property", nil))
		return
	}
	var sum, lo, hi float64
	n := 0
	for _, v := range in {
		if p != "" {
			if v = r.property(v, p); v == nil {
				continue
			}
		}
		f := number(v)
		if n == 0 {
			lo, hi = f, f
		}
		n, sum, lo, hi = n+1, sum+f, min(lo, f), max(hi, f)
	}
	pick := func(k string, f float64) any {
		if !c.has(k) || n == 0 {
			return nil
		}
		return f
	}
	c.emit(newObject("list:measure", "Count", int64(n), "Average", pick("Average", sum/float64(max(n, 1))), "Sum", pick("Sum", sum), "Maximum", pick("Maximum", hi), "Minimum", pick("Minimum", lo), "Property", p))
}

func psGroup(r *psRun, c *psCall) {
	var out []*object
	at := map[string]int{}
	for _, v := range r.input(c) {
		r.tick()
		k := r.str(r.keyOf(v, collapse(list(c.set["property"]))))
		i, ok := at[strings.ToLower(k)]
		if !ok {
			i = len(out)
			at[strings.ToLower(k)] = i
			out = append(out, newObject("table:group", "Count", int64(0), "Name", k, "Group", []any{}))
		}
		g, _ := out[i].props[2].val.([]any)
		out[i].props[2].val = append(g, v)
		out[i].props[0].val = int64(len(g) + 1)
	}
	for _, o := range out {
		c.emit(o)
	}
}

func psMembers(r *psRun, c *psCall) {
	seen := map[string]bool{}
	for _, v := range r.input(c) {
		t := typeOf(v)
		if seen[t] {
			continue
		}
		seen[t] = true
		var out []any
		if o, ok := v.(*object); ok {
			props := slices.Clone(o.props)
			sort.Slice(props, func(i, j int) bool { return props[i].name < props[j].name })
			for _, p := range props {
				if !strings.HasPrefix(p.name, "_") {
					d := typeOf(p.val)
					if d == "" {
						d = "System.Object"
					}
					out = append(out, newObject("table:member", "Name", p.name, "MemberType", "Property", "Definition", strings.ToLower(d[strings.LastIndexByte(d, '.')+1:])+" "+p.name+" {get;set;}"))
				}
			}
		} else {
			out = append(out, newObject("table:member", "Name", "ToString", "MemberType", "Method", "Definition", "string ToString()"), newObject("table:member", "Name", "Length", "MemberType", "Property", "Definition", "int Length {get;}"))
		}
		c.emit(formatted("\n\n   TypeName: " + t + "\n" + strings.TrimSuffix(r.render(out), "\n")))
	}
}

func psFormat(r *psRun, c *psCall) {
	in := r.input(c)
	if len(in) == 0 {
		return
	}
	var plain []any
	for _, v := range in {
		switch t := v.(type) {
		case *object:
			plain = append(plain, v)
		case *hashT:
			if c.name == "Format-List" {
				for _, k := range t.keys {
					c.emit(newObject("list:entry", "Name", k, "Value", t.m[strings.ToLower(k)]))
				}
				continue
			}
			c.emit(v)
		default:
			c.emit(v)
		}
	}
	if len(plain) == 0 {
		return
	}
	first, _ := plain[0].(*object)
	var names []any
	if v, ok := c.set["property"]; ok {
		names = r.propNames(v, first)
	} else {
		if c.name == "Format-Table" && views[first.class].row != nil && len(first.brief) == 0 {
			c.emit(formatted(r.render(plain)))
			return
		}
		for _, b := range first.brief {
			names = append(names, b)
		}
		if len(names) == 0 {
			names = r.propNames("*", first)
		}
	}
	rows := make([]any, 0, len(plain))
	for _, v := range plain {
		r.tick()
		rows = append(rows, r.pickProps(v, names))
	}
	var cols []string
	if o, ok := rows[0].(*object); ok {
		for _, p := range o.props {
			cols = append(cols, p.name)
		}
	}
	if len(cols) == 0 {
		return
	}
	if c.name == "Format-List" {
		c.emit(formatted(r.asList(rows, cols)))
		return
	}
	s := r.asTable(rows, cols)
	if c.has("HideTableHeaders") {
		l := strings.SplitN(s, "\n", 4)
		s = "\n" + l[3]
	}
	c.emit(formatted(s))
}

func psSelectString(r *psRun, c *psCall) {
	res := r.selectString(c)
	test := func(name string, l []any) {
		for n, v := range l {
			r.tick()
			s := r.str(v)
			hit := false
			for _, e := range res {
				hit = hit || matches(e, s)
			}
			if hit == c.has("NotMatch") {
				continue
			}
			shown := s
			if name != "" {
				shown = fmt.Sprintf("%s:%d:%s", strings.TrimPrefix(name, r.cwd()+`\`), n+1, s)
			}
			o := newObject("Microsoft.PowerShell.Commands.MatchInfo", "ToString", shown, "Line", s, "LineNumber", int64(n+1), "Path", name, "Pattern", c.str(r, "Pattern"))
			if c.has("Quiet") {
				c.emit(true)
				return
			}
			c.emit(o)
		}
	}
	if c.has("Path") {
		for _, p := range r.paths(c, "Path") {
			for _, i := range r.find(c, p) {
				if !i.Mode.IsDir() {
					test(WinPath(i.Path), textLines(decodeText(i.Data[:min(len(i.Data), maxPipe)])))
				}
			}
		}
		return
	}
	var l []any
	for _, v := range r.input(c) {
		if o, ok := v.(*object); ok && o.class == "System.IO.FileInfo" {
			if b, err := r.disk.Read(r.str(v)); err == nil {
				test(r.str(v), textLines(decodeText(b[:min(len(b), maxPipe)])))
			}
			continue
		}
		l = append(l, v)
	}
	test("", l)
}

// jsonOf writes a value as ConvertTo-Json does: 5.1 lines nested things up below their opening bracket.
func (r *psRun) jsonOf(b *strings.Builder, v any, col, depth int, compact bool) {
	r.tick()
	if b.Len() > maxText {
		panic(halt{errKilled})
	}
	nl := func(n int) {
		if !compact {
			b.WriteString("\r\n" + strings.Repeat(" ", n))
		}
	}
	step := 4
	if r.ps.core {
		step = 2
	}
	text := func(s string) {
		var x bytes.Buffer
		e := json.NewEncoder(&x)
		e.SetEscapeHTML(!r.ps.core)
		_ = e.Encode(s) // a string always encodes
		b.Write(bytes.TrimSpace(x.Bytes()))
	}
	pairs := func(n int, at func(int) (string, any)) {
		if n == 0 {
			b.WriteString("{}")
			return
		}
		b.WriteByte('{')
		for i := range n {
			k, x := at(i)
			if i > 0 {
				b.WriteByte(',')
			}
			nl(col + step)
			text(k)
			gap := ":  "
			if r.ps.core {
				gap = ": "
			}
			if compact {
				gap = ":"
			}
			b.WriteString(gap)
			in := col + step
			if !r.ps.core {
				in += len(k) + 2 + len(gap)
			}
			r.jsonOf(b, x, in, depth-1, compact)
		}
		nl(col)
		b.WriteByte('}')
	}
	switch t := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		b.WriteString(strconv.FormatBool(t))
	case int64, float64:
		b.WriteString(r.str(t))
	case time.Time:
		if r.ps.core {
			text(t.Format(time.RFC3339Nano))
		} else {
			b.WriteString(`"\/Date(` + strconv.FormatInt(t.UnixMilli(), 10) + `)\/"`)
		}
	case []any:
		if depth < 0 {
			text(r.str(t))
			return
		}
		if len(t) == 0 {
			b.WriteString("[]")
			return
		}
		b.WriteByte('[')
		for i, x := range t {
			if i > 0 {
				b.WriteByte(',')
			}
			nl(col + step)
			r.jsonOf(b, x, col+step, depth-1, compact)
		}
		nl(col)
		b.WriteByte(']')
	case *hashT:
		if depth < 0 {
			text(r.str(t))
			return
		}
		pairs(len(t.keys), func(i int) (string, any) { return t.keys[i], t.m[strings.ToLower(t.keys[i])] })
	case *object:
		var p []prop
		for _, x := range t.props {
			if !strings.HasPrefix(x.name, "_") {
				p = append(p, x)
			}
		}
		if depth < 0 {
			text(r.str(t))
			return
		}
		pairs(len(p), func(i int) (string, any) { return p[i].name, p[i].val })
	default:
		text(r.str(t))
	}
}

func psToJSON(r *psRun, c *psCall) {
	in := r.input(c)
	if len(in) == 0 {
		return
	}
	depth := 2
	if c.has("Depth") {
		depth = min(int(number(c.set["depth"])), 100)
	}
	var b strings.Builder
	r.jsonOf(&b, collapse(in), 0, depth, c.has("Compress"))
	c.emit(b.String())
}

func psFromJSON(r *psRun, c *psCall) {
	bad := func() {
		r.throw(psError{who: "ConvertFrom-Json", msg: "Invalid JSON primitive: " + clip(r.join(r.input(c), " "), 60) + ".", category: "NotSpecified: (:) [ConvertFrom-Json], ArgumentException", id: "System.ArgumentException,Microsoft.PowerShell.Commands.ConvertFromJsonCommand"})
	}
	d := json.NewDecoder(strings.NewReader(r.join(r.input(c), "\n")))
	var read func(depth int) any
	read = func(depth int) any {
		r.tick()
		t, err := d.Token()
		if err != nil || depth > 100 {
			bad()
		}
		switch t := t.(type) {
		case json.Delim:
			if t == '[' {
				l := []any{}
				for d.More() {
					l = r.keep(l, read(depth+1))
				}
				_, _ = d.Token()
				return l
			}
			h := newHash()
			for d.More() {
				k, _ := read(depth + 1).(string)
				h.put(k, read(depth+1))
			}
			_, _ = d.Token()
			if c.has("AsHashtable") {
				return h
			}
			return r.cast("pscustomobject", h)
		case float64:
			if t == math.Trunc(t) && math.Abs(t) < 1<<53 {
				return int64(t)
			}
			return t
		default:
			return t
		}
	}
	for _, v := range list(read(0)) {
		c.emit(v)
	}
}

func psCSV(r *psRun, c *psCall) {
	var l []string
	var names []string
	for i, v := range r.input(c) {
		r.tick()
		o, ok := v.(*object)
		if !ok {
			o = newObject("System.String", "Length", r.property(v, "Length"))
		}
		if i == 0 {
			if !c.has("NoTypeInformation") && !r.ps.core {
				l = append(l, "#TYPE "+typeOf(v))
			}
			var h []string
			for _, p := range o.props {
				if !strings.HasPrefix(p.name, "_") {
					names = append(names, p.name)
					h = append(h, `"`+p.name+`"`)
				}
			}
			l = append(l, strings.Join(h, ","))
		}
		row := make([]string, 0, len(names))
		for _, n := range names {
			row = append(row, `"`+strings.ReplaceAll(r.str(r.property(o, n)), `"`, `""`)+`"`)
		}
		l = append(l, strings.Join(row, ","))
	}
	if c.name == "ConvertTo-Csv" {
		for _, x := range l {
			c.emit(x)
		}
		return
	}
	full := r.path(c.str(r, "Path"))
	f, err := r.disk.Write(full, []byte(strings.Join(l, "\r\n")+"\r\n"), c.has("Append"))
	if err != nil {
		r.refused(c, full, err)
		return
	}
	r.wroteFile(f, c.name)
}

// psInvoke is Invoke-Expression, whose text is worth keeping: it is what was behind the download or the decoding.
func psInvoke(r *psRun, c *psCall) {
	in := list(c.set["command"])
	if _, ok := c.set["command"]; !ok {
		in = c.in
	}
	src := r.join(in, "\n")
	if strings.TrimSpace(src) == "" {
		return
	}
	r.scriptEvent(src, "Invoke-Expression", "")
	b := r.compile(src)
	old := r.src
	r.src = src
	defer func() { r.src = old }()
	r.exec(b.body, c.emit)
}

var policyScopes = []string{"MachinePolicy", "UserPolicy", "Process", "CurrentUser", "LocalMachine"}

// psSetPolicy keeps the policy that a scope was given.
func psSetPolicy(r *psRun, c *psCall) {
	scope := c.str(r, "Scope")
	if scope == "" {
		scope = "LocalMachine"
	}
	for _, p := range []string{"Unrestricted", "RemoteSigned", "AllSigned", "Restricted", "Default", "Bypass", "Undefined"} {
		if strings.EqualFold(p, c.str(r, "ExecutionPolicy")) {
			r.h.option("policy/"+strings.ToLower(scope), p)
			return
		}
	}
	c.errorf(r, "CannotConvertArgumentNoMessage", "InvalidArgument: (:) [], ParameterBindingException", "Cannot bind parameter 'ExecutionPolicy'. Cannot convert value \"%s\" to type \"Microsoft.PowerShell.ExecutionPolicy\".", c.str(r, "ExecutionPolicy"))
}

func psPolicy(r *psRun, c *psCall) {
	of := func(scope string) string {
		if p, ok := r.h.optionAt("policy/" + strings.ToLower(scope)); ok {
			return p
		}
		if strings.EqualFold(scope, "LocalMachine") {
			return "RemoteSigned"
		}
		return "Undefined"
	}
	if c.has("List") {
		s := "\n        Scope ExecutionPolicy\n        ----- ---------------\n"
		for _, x := range policyScopes {
			s += fmt.Sprintf("%13s%16s\n", x, of(x))
		}
		c.emit(formatted(s + "\n\n"))
		return
	}
	if x := c.str(r, "Scope"); x != "" {
		c.emit(of(x))
		return
	}
	for _, x := range policyScopes {
		if p := of(x); p != "Undefined" {
			c.emit(p)
			return
		}
	}
}

func syntax(x *cmdlet) string {
	head, more, _ := strings.Cut(x.params, " ")
	var b strings.Builder
	b.WriteString(x.name)
	for _, p := range strings.Split(head, ",") {
		if p != "" {
			b.WriteString(" [[-" + p + "] <Object>]")
		}
	}
	for _, p := range strings.Fields(more) {
		if s, ok := strings.CutSuffix(p, "!"); ok {
			b.WriteString(" [-" + s + "]")
		} else {
			b.WriteString(" [-" + p + " <Object>]")
		}
	}
	return b.String() + " [<CommonParameters>]"
}

func psWhich(r *psRun, c *psCall) {
	row := func(kind, name, version, src string) {
		c.emit(newObject("table:command", "CommandType", kind, "Name", name, "Version", version, "Source", src))
	}
	want := list(c.set["name"])
	if len(want) == 0 {
		want = []any{"*"}
	}
	for _, w := range want {
		n := strings.ToLower(r.str(w))
		found := false
		if a := psAliases[n]; a != "" {
			row("Alias", n+" -> "+a, "", "")
			continue
		}
		for _, k := range sorted(cmdlets) {
			if match(n, k) {
				row("Cmdlet", cmdlets[k].name, "3.1.0.0", "Microsoft.PowerShell.Management")
				found = true
			}
		}
		if !found && !strings.ContainsAny(n, "*?") {
			if i, ok := r.which(n, strings.Split(r.getenv("PATH"), ";")); ok {
				row("Application", i.Name, "10.0.2610...", WinPath(i.Path))
				continue
			}
			c.errorf(r, "CommandNotFoundException", "ObjectNotFound: ("+n+":String) [], CommandNotFoundException", "The term '%s' is not recognized as the name of a cmdlet, function, script file, or operable program. Check the spelling of the name, or if a path was included, verify that the path is correct and try again.", n)
		}
	}
}

func psImport(r *psRun, c *psCall) {
	n := c.str(r, "Name")
	if !strings.ContainsAny(n, `\/.`) {
		return // the usual ones are built in here
	}
	_, i, err := r.disk.Find(r.path(n))
	if err != nil {
		c.errorf(r, "Modules_ModuleNotFound", "ResourceUnavailable: ("+n+":String) [], FileNotFoundException", "The specified module '%s' was not loaded because no valid module file was found in any module directory.", n)
		return
	}
	src := decodeText(i.Data[:min(len(i.Data), maxText)])
	r.scriptEvent(src, "Import-Module", WinPath(i.Path))
	r.exec(r.compile(src).body, func(any) {})
}

func psGallery(r *psRun, c *psCall) {
	r.b.sleep(3 * time.Second)
	n := c.str(r, "Name")
	c.errorf(r, "NoMatchFoundForCriteria", "ObjectNotFound: (Microsoft.Power....InstallPackage:InstallPackage) [], Exception", "No match was found for the specified search criteria and module name '%s'. Try Get-PSRepository to see all available registered module repositories.", n)
}

// psWeb is Invoke-WebRequest, Invoke-RestMethod and Start-BitsTransfer.
func psWeb(r *psRun, c *psCall) {
	link, file := c.str(r, "Uri"), c.str(r, "OutFile")
	if c.name == "Start-BitsTransfer" {
		if link, file = c.str(r, "Source"), c.str(r, "Destination"); file == "" {
			file = "."
		}
		u, _ := url.Parse(link)
		if u != nil {
			file = r.target(file, path.Base(u.Path))
		}
	}
	if link == "" && len(c.in) > 0 {
		link = r.str(c.in[0])
	}
	if !strings.Contains(link, "://") {
		link = "http://" + link
	}
	head := http.Header{}
	if v, ok := c.set["headers"]; ok {
		head = r.headers(v)
	}
	if v := c.str(r, "ContentType"); v != "" {
		head.Set("Content-Type", v)
	}
	var sent []byte
	if v, ok := c.set["body"]; ok {
		if h, ok := v.(*hashT); !ok {
			if sent, ok = v.([]byte); !ok {
				sent = []byte(r.str(v))
			}
		} else if sent = r.formOf(h); head.Get("Content-Type") == "" {
			head.Set("Content-Type", "application/x-www-form-urlencoded")
		}
	}
	if v := c.str(r, "InFile"); v != "" {
		b, err := r.disk.Read(r.path(v))
		if err != nil {
			r.refused(c, r.path(v), err)
			return
		}
		sent = b
	}
	if h, ok := c.set["form"].(*hashT); ok {
		f := newForm()
		for _, k := range h.keys {
			if o, ok := h.m[strings.ToLower(k)].(*object); ok && get(o, "FullName") != nil {
				name := r.str(get(o, "FullName"))
				b, _ := r.disk.Read(name)
				f.file(k, name, b)
				continue
			}
			f.field(k, r.str(h.m[strings.ToLower(k)]))
		}
		sent = f.done(head)
	}
	method := strings.ToUpper(c.str(r, "Method"))
	if method == "" || method == "DEFAULT" {
		method = "GET"
	}
	if method == "GET" && len(sent) > 0 && c.set["infile"] == nil { // it goes into the address
		link += map[bool]string{true: "&", false: "?"}[strings.Contains(link, "?")] + string(sent)
		sent = nil
	}
	b, ctype, err := r.request(link, c.name, file, method, head, sent)
	if err != nil {
		class := map[string]string{"Invoke-WebRequest": "InvokeWebRequest", "Invoke-RestMethod": "InvokeRestMethod"}[c.name]
		if class == "" {
			r.throw(psError{who: c.name, msg: "The operation has timed out", category: "InvalidOperation: (:) [Start-BitsTransfer], Exception", id: "StartBitsTransferCOMException,Microsoft.BackgroundIntelligentTransfer.Management.NewBitsTransferCommand", at: c.node.at, end: c.node.end})
		}
		msg := unreachable(link, err)
		if r.ps.core && errors.Is(err, errNoName) {
			msg = "No such host is known."
		} else if r.ps.core {
			msg = "A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond."
		}
		r.throw(psError{who: c.name, msg: msg, category: "InvalidOperation: (System.Net.HttpWebRequest:HttpWebRequest) [" + c.name + "], WebException", id: "WebCmdletWebResponseException,Microsoft.PowerShell.Commands." + class + "Command", at: c.node.at, end: c.node.end})
	}
	if file != "" {
		if err := r.keepFile(file, b); err != nil {
			r.refused(c, r.path(file), err)
		}
		return
	}
	s := decodeText(b[:min(len(b), maxText)])
	if c.name == "Invoke-RestMethod" {
		if t := strings.TrimSpace(s); strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[") {
			if json.Valid([]byte(t)) {
				psFromJSON(r, &psCall{cmdlet: cmdlets["convertfrom-json"], set: map[string]any{"inputobject": t}, emit: c.emit, node: c.node})
				return
			}
		}
		c.emit(s)
		return
	}
	h := newHash()
	h.put("Content-Length", strconv.Itoa(len(b)))
	h.put("Content-Type", ctype)
	var content any = s
	if ctype != "" && !strings.HasPrefix(ctype, "text/") && !strings.Contains(ctype, "json") && !strings.Contains(ctype, "script") {
		content = b
	}
	o := newObject("Microsoft.PowerShell.Commands.HtmlWebResponseObject", "StatusCode", int64(200), "StatusDescription", "OK", "Content", content, "RawContent", "HTTP/1.1 200 OK\r\nContent-Type: "+ctype+"\r\n\r\n"+s,
		"Headers", h, "RawContentLength", int64(len(b)))
	o.brief = []string{"StatusCode", "StatusDescription", "Content", "RawContent", "Headers", "RawContentLength"}
	c.emit(o)
}

var errArchive = errors.New("not an archive")

// unzip unpacks an archive onto the disk, within what the disk may hold.
func (r *psRun) unzip(b []byte, to string) error {
	z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		return errArchive
	}
	left := int64(maxDiskBytes)
	for n, f := range z.File {
		r.tick()
		name := clean(`C:\` + strings.ReplaceAll(f.Name, "/", `\`))[3:] // nothing climbs out of the directory
		if n >= 500 || name == "" {
			break
		}
		dst := strings.TrimSuffix(to, `\`) + `\` + name
		if strings.HasSuffix(f.Name, "/") {
			_ = r.disk.Mkdir(dst)
			continue
		}
		in, err := f.Open()
		if err != nil {
			return errArchive
		}
		data, err := io.ReadAll(io.LimitReader(in, left))
		_ = in.Close()
		if err != nil {
			return errArchive
		}
		if left -= int64(len(data)); left <= 0 {
			return errArchive
		}
		dir, _ := splitPath(dst)
		_ = r.disk.Mkdir(strings.TrimSuffix(dir, `\`))
		if p, err := r.disk.Write(dst, data, false); err == nil {
			r.wroteFile(p, "Expand-Archive")
		}
	}
	return nil
}

// secret is a SecureString's text, or a string's.
func (r *psRun) secret(v any) string {
	if o, ok := v.(*object); ok {
		if t, ok := o.get("_text"); ok {
			return r.str(t)
		}
	}
	return r.str(v)
}
