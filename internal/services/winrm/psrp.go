package winrm

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/winshell"
)

// PowerShell from afar, MS-PSRP: messages about pipelines and what comes out of them, cut in pieces that go through the
// remote shell protocol where a command line and its output would be. evil-winrm, Enter-PSSession and Invoke-Command use
// it.

// Kinds of message.
const (
	psCapability = 0x00010002
	psInit       = 0x00010004
	psReset      = 0x0002100c
	psSetMax     = 0x00021002
	psSetMin     = 0x00021003
	psAvailable  = 0x00021004
	psPoolState  = 0x00021005
	psCreate     = 0x00021006
	psHowMany    = 0x00021007
	psPrivate    = 0x00021009
	psInput      = 0x00041002
	psInputEnd   = 0x00041003
	psOutput     = 0x00041004
	psError      = 0x00041005
	psState      = 0x00041006
)

const (
	pieceHead   = 21       // before each piece: which message it is of, its number, whether it is the first or last, its size
	pieceSize   = 32 << 10 // of ours
	maxMessage  = 4 << 20
	maxElements = 200_000 // the tags of a message
	maxGoods    = 8 << 20 // what a pipeline is fed
	pipeStopped = 3
	pipeDone    = 4
)

// elem is any element of a message.
type elem struct {
	XMLName xml.Name
	N       string `xml:"N,attr"`
	Text    string `xml:",chardata"`
	Kids    []elem `xml:",any"`
}

// at finds the property that a path of names leads to.
func (e *elem) at(path ...string) *elem {
	for _, name := range path {
		var next *elem
		for i := range e.Kids {
			k := &e.Kids[i]
			if k.N == name {
				next = k
				break
			}
			if n := k.XMLName.Local; n == "MS" || n == "Props" {
				if next = k.at(name); next != nil && next.XMLName.Local != "" {
					break
				}
				next = nil
			}
		}
		if next == nil {
			return &elem{}
		}
		e = next
	}
	return e
}

// list are the members of a list.
func (e *elem) list() []elem {
	for i := range e.Kids {
		if n := e.Kids[i].XMLName.Local; n == "LST" || n == "IE" || n == "STK" || n == "QUE" {
			return e.Kids[i].Kids
		}
	}
	return nil
}

func isTrue(e *elem) bool { return strings.EqualFold(strings.TrimSpace(e.Text), "true") }

// psMessage is a message, put together again.
type psMessage struct {
	kind uint32
	body elem
	raw  []byte
}

// pieces puts messages together.
type pieces struct {
	b    []byte // a piece that has not all come
	part []byte // of a message so far
}

// add takes more of what the client sends and returns the messages that are whole. ok is false when it is none.
func (p *pieces) add(b []byte) (out []psMessage, ok bool) {
	p.b = append(p.b, b...)
	for len(p.b) >= pieceHead {
		n := binary.BigEndian.Uint32(p.b[17:])
		if n > maxMessage || len(p.part)+int(n) > maxMessage {
			return out, false
		}
		if len(p.b) < pieceHead+int(n) {
			break
		}
		flags, data := p.b[16], p.b[pieceHead:pieceHead+int(n)]
		if flags&1 != 0 {
			p.part = nil
		}
		p.part = append(p.part, data...)
		p.b = p.b[pieceHead+int(n):]
		if flags&2 == 0 {
			continue
		}
		m, good := readMessage(p.part)
		p.part = nil
		if !good {
			return out, false
		}
		out = append(out, m)
	}
	return out, len(p.b) <= maxMessage
}

func readMessage(b []byte) (m psMessage, ok bool) {
	if len(b) < 40 {
		return m, false
	}
	m.kind, m.raw = binary.LittleEndian.Uint32(b[4:]), bytes.TrimPrefix(b[40:], []byte("\xef\xbb\xbf"))
	if len(bytes.TrimSpace(m.raw)) == 0 {
		return m, true
	}
	if bytes.Count(m.raw, []byte("<")) > maxElements {
		return m, false
	}
	d := xml.NewDecoder(bytes.NewReader(m.raw)) //nolint:gosec // plain strings, and its size is bounded
	return m, d.Decode(&m.body) == nil
}

// guidBytes is a GUID as messages have it.
func guidBytes(s string) []byte {
	b, _ := hex.DecodeString(strings.ReplaceAll(s, "-", ""))
	if len(b) != 16 {
		return make([]byte, 16)
	}
	return append([]byte{b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6]}, b[8:]...)
}

// pool is a set of PowerShells that share what they remember: here one, whose pipelines run one after another.
type pool struct {
	id     string
	in     pieces
	events *command // what is not about a pipeline
	count  uint64   // of the messages sent
	mu     sync.Mutex

	run sync.Mutex // held by the pipeline that runs
	sh  *winshell.Shell
	out through
}

// through is an output whose end changes.
type through struct{ w io.Writer }

func (t *through) Write(b []byte) (int, error) { return t.w.Write(b) }

// send puts a message in a command's output.
func (p *pool) send(c *command, ctx context.Context, pipeline string, kind uint32, body string) { //nolint:revive // the command comes first
	b := binary.LittleEndian.AppendUint32([]byte{1, 0, 0, 0}, kind)
	b = append(append(append(b, guidBytes(p.id)...), guidBytes(pipeline)...), "\xef\xbb\xbf"+body...)
	p.mu.Lock()
	p.count++
	id := p.count
	p.mu.Unlock()
	w := &pipe{c: c, ctx: ctx}
	for n := uint64(0); ; n++ {
		k := min(len(b), pieceSize)
		flags := byte(0)
		if n == 0 {
			flags |= 1
		}
		if k == len(b) {
			flags |= 2
		}
		h := append(binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(nil, id), n), flags)
		h = append(binary.BigEndian.AppendUint32(h, uint32(k)), b[:k]...) //nolint:gosec // at most pieceSize
		if _, err := w.Write(h); err != nil {
			return
		}
		if b = b[k:]; len(b) == 0 {
			return
		}
	}
}

// Writing of values, the way that Export-Clixml does it.

func psText(s string) string {
	var b strings.Builder
	for i, r := range s {
		switch {
		case r < 0x20 || r >= 0x7f && r < 0xa0 || r == '_' && strings.HasPrefix(s[i:], "_x"):
			fmt.Fprintf(&b, "_x%04X_", r)
		case r > 0xffff:
			_, _ = b.WriteRune(r)
		default:
			_, _ = b.WriteRune(r)
		}
	}
	return esc(b.String())
}

func named(n string) string {
	if n == "" {
		return ""
	}
	return ` N="` + psText(n) + `"`
}

// clixml writes a value. ref counts the objects in a message.
func clixml(b *strings.Builder, name string, v any, ref *int) {
	n := named(name)
	switch v := v.(type) {
	case nil:
		b.WriteString("<Nil" + n + "/>")
	case string:
		b.WriteString("<S" + n + ">" + psText(v) + "</S>")
	case bool:
		fmt.Fprintf(b, "<B%s>%t</B>", n, v)
	case int64:
		tag := "I64"
		if v == int64(int32(v)) { //nolint:gosec // that is the question
			tag = "I32"
		}
		fmt.Fprintf(b, "<%s%s>%d</%[1]s>", tag, n, v)
	case float64:
		b.WriteString("<Db" + n + ">" + strconv.FormatFloat(v, 'G', -1, 64) + "</Db>")
	case time.Time:
		b.WriteString("<DT" + n + ">" + v.Format("2006-01-02T15:04:05.0000000Z07:00") + "</DT>")
	case []any:
		fmt.Fprintf(b, `<Obj%s RefId="%d"><TN RefId="%[2]d"><T>System.Object[]</T><T>System.Array</T><T>System.Object</T></TN><LST>`, n, *ref)
		*ref++
		for _, x := range v {
			clixml(b, "", x, ref)
		}
		b.WriteString("</LST></Obj>")
	case winshell.Object:
		if v.Class == "System.Collections.Hashtable" {
			fmt.Fprintf(b, `<Obj%s RefId="%d"><TN RefId="%[2]d"><T>System.Collections.Hashtable</T><T>System.Object</T></TN><DCT>`, n, *ref)
			*ref++
			for i, p := range v.Names {
				b.WriteString("<En>")
				clixml(b, "Key", p, ref)
				clixml(b, "Value", v.Vals[i], ref)
				b.WriteString("</En>")
			}
			b.WriteString("</DCT></Obj>")
			return
		}
		fmt.Fprintf(b, `<Obj%s RefId="%d"><TN RefId="%[2]d"><T>%s</T><T>System.Object</T></TN><ToString>%s</ToString><Props>`, n, *ref, esc(v.Class), psText(v.Text))
		*ref++
		for i, p := range v.Names {
			clixml(b, p, v.Vals[i], ref)
		}
		b.WriteString("</Props></Obj>")
	}
}

var categories = strings.Fields("NotSpecified OpenError CloseError DeviceError DeadlockDetected InvalidArgument InvalidData InvalidOperation InvalidResult InvalidType MetadataError NotImplemented NotInstalled ObjectNotFound " +
	"OperationStopped OperationTimeout SyntaxError ParserError PermissionDenied ResourceBusy ResourceExists ResourceUnavailable ReadError WriteError FromStdErr SecurityError")

// faultXML writes an error record.
func faultXML(f winshell.Fault) string {
	kind, rest, _ := strings.Cut(f.Category, ": ")
	target, rest, _ := strings.Cut(strings.TrimPrefix(rest, "("), ") [")
	what, class, _ := strings.Cut(target, ":")
	activity, reason, _ := strings.Cut(rest, "], ")
	number := 0
	for i, c := range categories {
		if c == kind {
			number = i
		}
	}
	return fmt.Sprintf(`<Obj RefId="0"><TN RefId="0"><T>System.Management.Automation.ErrorRecord</T><T>System.Object</T></TN><ToString>%s</ToString><MS><Obj N="Exception" RefId="1"><TN RefId="1"><T>System.Management.Automation.%s</T>`+
		`<T>System.Management.Automation.RuntimeException</T><T>System.SystemException</T><T>System.Exception</T><T>System.Object</T></TN><ToString>System.Management.Automation.%[2]s: %[1]s</ToString><Props>`+
		`<S N="Message">%[1]s</S><Nil N="InnerException"/><Nil N="HelpLink"/><S N="Source">System.Management.Automation</S><I32 N="HResult">-2146233087</I32></Props></Obj><S N="TargetObject">%[3]s</S>`+
		`<S N="FullyQualifiedErrorId">%[4]s</S><Nil N="InvocationInfo"/><I32 N="ErrorCategory_Category">%[5]d</I32><S N="ErrorCategory_Activity">%[6]s</S><S N="ErrorCategory_Reason">%[2]s</S>`+
		`<S N="ErrorCategory_TargetName">%[3]s</S><S N="ErrorCategory_TargetType">%[7]s</S><S N="ErrorCategory_Message">%[8]s: (%[3]s:%[7]s) [%[6]s], %[2]s</S><B N="SerializeExtendedInfo">false</B></MS></Obj>`,
		psText(f.Message), psText(reason), psText(what), psText(f.ID), number, psText(activity), psText(class), psText(kind))
}

// The first messages of a pool.
const (
	capability = `<Obj RefId="0"><MS><Version N="protocolversion">2.3</Version><Version N="PSVersion">2.0</Version><Version N="SerializationVersion">1.1.0.1</Version></MS></Obj>`
	opened     = `<Obj RefId="0"><MS><I32 N="RunspaceState">2</I32></MS></Obj>`
)

func private() string {
	var b strings.Builder
	b.WriteString(`<Obj RefId="0"><MS><Obj N="ApplicationPrivateData" RefId="1"><TN RefId="0"><T>System.Management.Automation.PSPrimitiveDictionary</T><T>System.Collections.Hashtable</T><T>System.Object</T></TN><DCT><En>` +
		`<S N="Key">PSVersionTable</S><Obj N="Value" RefId="2"><TNRef RefId="0"/><DCT>`)
	version := func(k, v string) {
		b.WriteString(`<En><S N="Key">` + k + `</S><Version N="Value">` + v + `</Version></En>`)
	}
	version("PSVersion", "5.1."+strings.TrimPrefix(winshell.Build, "10.0."))
	b.WriteString(`<En><S N="Key">PSEdition</S><S N="Value">Desktop</S></En><En><S N="Key">PSCompatibleVersions</S><Obj N="Value" RefId="3"><TN RefId="1"><T>System.Version[]</T><T>System.Array</T><T>System.Object</T></TN><LST>` +
		`<Version>1.0</Version><Version>2.0</Version><Version>3.0</Version><Version>4.0</Version><Version>5.0</Version><Version>5.1.` + strings.TrimPrefix(winshell.Build, "10.0.") + `</Version></LST></Obj></En>`)
	version("CLRVersion", "4.0.30319.42000")
	version("BuildVersion", winshell.Build)
	version("WSManStackVersion", "3.0")
	version("PSRemotingProtocolVersion", "2.3")
	version("SerializationVersion", "1.1.0.1")
	b.WriteString(`</DCT></Obj></En></DCT></Obj></MS></Obj>`)
	return b.String()
}

// feed takes what a client says to the pool. It returns false when that is nothing of this protocol.
func (p *pool) feed(ctx context.Context, b []byte) bool {
	list, ok := p.in.add(b)
	for _, m := range list {
		say := func(kind uint32, body string) { p.send(p.events, ctx, "", kind, body) }
		switch m.kind {
		case psCapability:
			say(psCapability, capability)
		case psInit:
			say(psPrivate, private())
			say(psPoolState, opened)
		case psSetMax, psSetMin, psReset:
			say(psAvailable, `<Obj RefId="0"><MS><B N="SetMinMaxRunspacesResponse">true</B><I64 N="ci">`+esc(strings.TrimSpace(m.body.at("ci").Text))+`</I64></MS></Obj>`)
		case psHowMany:
			say(psAvailable, `<Obj RefId="0"><MS><I64 N="SetMinMaxRunspacesResponse">1</I64><I64 N="ci">`+esc(strings.TrimSpace(m.body.at("ci").Text))+`</I64></MS></Obj>`)
		}
	}
	return ok
}

// job is a pipeline on its way.
type job struct {
	in     pieces
	begun  bool
	script string
	text   bool // its results are wanted as text
	args   []string
	goods  []string // what it is fed
	size   int
}

// feed takes more of a pipeline and returns true when it can run.
func (j *job) feed(b []byte) (ready, ok bool) {
	list, ok := j.in.add(b)
	for _, m := range list {
		switch m.kind {
		case psCreate:
			if j.begun {
				return false, false
			}
			j.begun = true
			j.script, j.text, j.args = script(m.body.at("PowerShell"))
			ready = isTrue(m.body.at("NoInput"))
		case psInput:
			s := unpsText(m.body.Text)
			if j.size += len(s); j.size > maxGoods*2 {
				return ready, false
			}
			j.goods = append(j.goods, s)
		case psInputEnd:
			ready = j.begun
		}
	}
	return ready, ok
}

// unpsText undoes psText.
func unpsText(s string) string {
	var b strings.Builder
	for {
		i := strings.Index(s, "_x")
		if i < 0 || i+7 > len(s) || s[i+6] != '_' {
			if i < 0 {
				b.WriteString(s)
				return b.String()
			}
			b.WriteString(s[:i+2])
			s = s[i+2:]
			continue
		}
		b.WriteString(s[:i])
		if n, err := strconv.ParseUint(s[i+2:i+6], 16, 16); err == nil {
			_, _ = b.WriteRune(rune(n))
		} else {
			b.WriteString(s[i : i+7])
		}
		s = s[i+7:]
	}
}

// script writes a pipeline as one would type it. Clients wrap what their user typed in Invoke-Expression and Out-String,
// which is left out: then text says that the results are wanted as text.
func script(ps *elem) (src string, text bool, args []string) {
	statements := [][]elem{ps.at("Cmds").list()}
	if more := ps.at("ExtraCmds").list(); len(more) > 0 {
		statements = nil
		for i := range more {
			statements = append(statements, more[i].at("Cmds").list())
		}
	}
	var lines []string
	for _, cmds := range statements {
		var parts []string
		for i := range cmds {
			c := &cmds[i]
			name := unpsText(c.at("Cmd").Text)
			params := c.at("Args").list()
			if isTrue(c.at("IsScript")) {
				for k := range params {
					args = append(args, unpsText(params[k].at("V").Text))
				}
				parts = append(parts, name)
				continue
			}
			switch base := strings.ToLower(name[strings.LastIndexByte(name, '\\')+1:]); {
			case i > 0 && base == "out-default":
				continue
			case i > 0 && i == len(cmds)-1 && base == "out-string":
				text = true
				continue
			case i == 0 && (base == "invoke-expression" || base == "iex") && len(params) == 1:
				parts = append(parts, unpsText(params[0].at("V").Text))
				continue
			}
			for k := range params {
				if n := params[k].at("N"); n.XMLName.Local == "S" {
					name += " -" + strings.TrimSuffix(strings.TrimPrefix(unpsText(n.Text), "-"), ":")
				}
				if v := literal(params[k].at("V")); v != "" {
					name += " " + v
				}
			}
			parts = append(parts, name)
		}
		lines = append(lines, strings.Join(parts, " | "))
	}
	return strings.Join(lines, "\n"), text, args
}

// literal is a value as one would type it.
func literal(e *elem) string {
	switch e.XMLName.Local {
	case "", "Nil":
		return ""
	case "B":
		return "$" + strings.ToLower(strings.TrimSpace(e.Text))
	case "I32", "I64", "U32", "U64", "Db", "By", "I16", "U16":
		return strings.TrimSpace(e.Text)
	case "Obj":
		if l := e.list(); l != nil {
			var out []string
			for i := range l {
				out = append(out, literal(&l[i]))
			}
			return strings.Join(out, ",")
		}
		for i := range e.Kids {
			if e.Kids[i].XMLName.Local == "ToString" {
				return "'" + strings.ReplaceAll(unpsText(e.Kids[i].Text), "'", "''") + "'"
			}
		}
		return ""
	}
	return "'" + strings.ReplaceAll(unpsText(e.Text), "'", "''") + "'"
}

// newPool makes the PowerShell that a remote shell stands for.
func (r *remote) newPool(id string) {
	r.pool = &pool{id: id, events: &command{cancel: func() {}, wake: make(chan struct{}), whole: true}}
}

// pipeline takes a new one, or more of one.
func (r *remote) pipeline(d svc.Deps, sess *svc.Session, id string, b []byte) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	c := r.commands[id]
	if c == nil {
		if len(r.commands) >= maxCommands {
			return false
		}
		c = &command{wake: make(chan struct{}), whole: true, job: &job{}}
		c.ctx, c.cancel = context.WithCancel(r.ctx)
		r.commands[id] = c
	}
	if c.job == nil {
		return false
	}
	ready, ok := false, budget.From(r.ctx).Charge(int64(len(b))) == nil // until the shell ends
	if ok {
		ready, ok = c.job.feed(b)
	}
	if !ok {
		return false
	}
	if ready {
		j := c.job
		c.job = nil
		sess.Go(func() { r.play(d, sess, id, c, j) })
	}
	return true
}

// play runs a pipeline.
func (r *remote) play(d svc.Deps, sess *svc.Session, id string, c *command, j *job) {
	p := r.pool
	state := pipeDone
	defer func() {
		if c.ctx.Err() != nil {
			state = pipeStopped
		}
		p.send(c, r.ctx, id, psState, fmt.Sprintf(`<Obj RefId="0"><MS><I32 N="PipelineState">%d</I32></MS></Obj>`, state))
		c.cancel()
		c.mu.Lock()
		c.done = true
		c.changed()
		c.mu.Unlock()
	}()
	say := func(v any) {
		var b strings.Builder
		ref := 0
		clixml(&b, "", v, &ref)
		p.send(c, c.ctx, id, psOutput, b.String())
	}
	p.run.Lock()
	defer p.run.Unlock()
	if p.sh == nil {
		p.sh = winshell.New(shell.Options{Deps: d, Sess: sess, User: r.user, Env: r.env, Stdin: strings.NewReader(""), Stdout: &p.out, Stderr: &p.out}, true)
		p.sh.Chdir(`%USERPROFILE%\Documents`)
	}
	sess.Tag("psrp")
	l := &lines{say: func(s string) { say(s) }}
	p.out.w = l
	if len(j.goods) > 0 {
		if file := r.keep(d, sess, p.sh, j); file != "" {
			sess.Log(event.Event{Kind: event.Command, User: r.user, Command: j.script[:min(len(j.script), event.MaxField)], Data: map[string]any{"arguments": j.args, "shell": "powershell"}})
			say(file)
			return
		}
	}
	to := winshell.Sink{Value: say, Fault: func(f winshell.Fault) { l.flush(); p.send(c, c.ctx, id, psError, faultXML(f)) }}
	if j.text {
		to.Value = nil
	}
	p.sh.Script(c.ctx, j.script, to)
	l.flush()
}

// keep stores what a pipeline was fed, if it is a file in base64: the way that clients copy one. The last piece may be the
// checksum of the rest, which then is a copy that the script would finish: it returns the path.
func (r *remote) keep(d svc.Deps, sess *svc.Session, sh *winshell.Shell, j *job) (path string) {
	var all, last []byte
	for _, s := range j.goods {
		b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
		if err != nil {
			raw := strings.Join(j.goods, "\n")
			sum, saved := d.Quarantine.Put([]byte(raw))
			sess.Log(event.Event{Kind: event.Payload, User: r.user, SHA256: sum, Size: int64(len(raw)), Data: map[string]any{"protocol": "pipeline input", "saved": saved, "raw": raw[:min(len(raw), 1024)]}})
			return ""
		}
		all, last = append(all, last...), b
	}
	is := func(b []byte) bool { return strings.EqualFold(fmt.Sprintf("%x", sha256.Sum256(b)), string(last)) }
	whole := is(all)
	if !whole && len(last) == 64 {
		if b, err := io.ReadAll(io.LimitReader(flate.NewReader(bytes.NewReader(all)), maxGoods)); err == nil && is(b) {
			all, whole = b, true
		}
	}
	if whole && len(j.args) > 0 && sh.Put(j.args[0], all, "winrm") == nil {
		return j.args[0]
	}
	if !whole {
		all = append(all, last...)
	}
	sum, saved := d.Quarantine.Put(all)
	sess.Log(event.Event{Kind: event.Payload, User: r.user, SHA256: sum, Size: int64(len(all)), Data: map[string]any{"protocol": "pipeline input", "saved": saved}})
	return ""
}

// lines turns what programs print into one string for each line.
type lines struct {
	b   []byte
	say func(string)
}

func (l *lines) Write(b []byte) (int, error) {
	l.b = append(l.b, b...)
	for {
		i := bytes.IndexByte(l.b, '\n')
		if i < 0 && len(l.b) < 32<<10 {
			return len(b), nil
		}
		if i < 0 {
			i = len(l.b) - 1
		}
		s := string(bytes.TrimRight(l.b[:i+1], "\r\n"))
		l.b = l.b[i+1:]
		l.say(s)
	}
}

func (l *lines) flush() {
	if len(l.b) > 0 {
		l.say(string(l.b))
		l.b = nil
	}
}
