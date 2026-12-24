package winrm

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/xml"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/event"
)

// psClient is the other half of a pool: what evil-winrm and pypsrp do.
type psClient struct {
	*client
	shell string
	sent  uint64
}

const psShell = psURI + "Microsoft.PowerShell"

// pack cuts a message in pieces of a size.
func (p *psClient) pack(kind uint32, pipeline, body string, size int) (out []byte) {
	b := binary.LittleEndian.AppendUint32([]byte{2, 0, 0, 0}, kind)
	b = append(append(append(b, guidBytes(p.shell)...), guidBytes(pipeline)...), "\xef\xbb\xbf"+body...)
	p.sent++
	for n := uint64(0); len(b) > 0; n++ {
		k := min(len(b), size)
		flags := byte(0)
		if n == 0 {
			flags = 1
		}
		if k == len(b) {
			flags |= 2
		}
		out = append(binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(out, p.sent), n), flags)[:len(out)+17]
		out = append(binary.BigEndian.AppendUint32(out, uint32(k)), b[:k]...)
		b = b[k:]
	}
	return out
}

func (p *psClient) ask(action, shell, body string) string {
	p.t.Helper()
	m := strings.ReplaceAll(message(action, shell, body), rsh+"/cmd", psShell)
	code, _, r := p.post(p.auth, "application/soap+xml;charset=UTF-8", m)
	if code != 200 && !strings.Contains(r, "2150858793") {
		p.t.Fatalf("%s: %d %s", action, code, r)
	}
	return r
}

func dialPS(t *testing.T) *psClient {
	p := &psClient{client: dial(t, service(t)), shell: "11111111-2222-3333-4444-555555555555"}
	first := append(p.pack(psCapability, "", `<Obj RefId="0"><MS><Version N="protocolversion">2.3</Version></MS></Obj>`, 1<<20), p.pack(psInit, "", `<Obj RefId="0"><MS><I32 N="MinRunspaces">1</I32></MS></Obj>`, 1<<20)...)
	p.ask(xfer+"/Create", "", `<rsp:Shell ShellId="`+p.shell+`"><rsp:InputStreams>stdin pr</rsp:InputStreams><rsp:OutputStreams>stdout</rsp:OutputStreams><creationXml xmlns="http://schemas.microsoft.com/powershell">`+base64.StdEncoding.EncodeToString(first)+`</creationXml></rsp:Shell>`)
	kinds := []uint32{}
	for len(kinds) < 3 {
		m, _ := p.collect("")
		for _, x := range m {
			kinds = append(kinds, x.kind)
		}
	}
	if !slices.Equal(kinds, []uint32{psCapability, psPrivate, psPoolState}) {
		t.Fatalf("the pool opens with %x", kinds)
	}
	return p
}

// collect gets what there is, and says whether that was all.
func (p *psClient) collect(id string) (out []psMessage, done bool) {
	p.t.Helper()
	who := ""
	if id != "" {
		who = ` CommandId="` + id + `"`
	}
	r := p.ask(rsh+"/Receive", p.shell, `<rsp:Receive><rsp:DesiredStream`+who+`>stdout</rsp:DesiredStream></rsp:Receive>`)
	in := &pieces{}
	for _, s := range strings.Split(r, "<rsp:Stream ")[1:] {
		_, s, _ = strings.Cut(s, ">")
		s, _, _ = strings.Cut(s, "<")
		b, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			p.t.Fatal(err)
		}
		if len(b) > 0 && len(b) != pieceHead+int(binary.BigEndian.Uint32(b[17:])) {
			p.t.Error("a stream holds more than one piece")
		}
		m, ok := in.add(b)
		if !ok {
			p.t.Fatalf("not a message: %q", b)
		}
		out = append(out, m...)
	}
	return out, strings.Contains(r, "CommandState/Done")
}

func pipeline(script string, input bool, args ...string) string {
	a := ""
	for _, v := range args {
		a += `<Obj RefId="9"><MS><Nil N="N"/><S N="V">` + psText(v) + `</S></MS></Obj>`
	}
	return fmt.Sprintf(`<Obj RefId="0"><MS><B N="NoInput">%t</B><Obj N="PowerShell" RefId="1"><MS><Obj N="Cmds" RefId="2"><TN RefId="0"><T>System.Object</T></TN><LST><Obj RefId="3"><MS><S N="Cmd">%s</S><B N="IsScript">true</B><Obj N="Args" RefId="4"><TNRef RefId="0"/><LST>%s</LST></Obj></MS></Obj></LST></Obj></MS></Obj></MS></Obj>`, !input, psText(script), a)
}

// run runs a script, fed with input, and returns its output, its errors and how it ended.
func (p *psClient) run(n int, script string, input []string, args ...string) (out, errs []string, state string) {
	p.t.Helper()
	id := fmt.Sprintf("AAAAAAAA-0000-0000-0000-%012d", n)
	b := p.pack(psCreate, id, pipeline(script, input != nil, args...), 200)
	at := 200 + pieceHead // the first piece makes the pipeline, the rest is sent after it
	at = min(at, len(b))
	p.ask(rsh+"/Command", p.shell, `<rsp:CommandLine CommandId="`+id+`"><rsp:Command></rsp:Command><rsp:Arguments>`+base64.StdEncoding.EncodeToString(b[:at])+`</rsp:Arguments></rsp:CommandLine>`)
	rest := b[at:]
	for _, s := range input {
		rest = append(rest, p.pack(psInput, id, "<S>"+s+"</S>", 32<<10)...)
	}
	if input != nil {
		rest = append(rest, p.pack(psInputEnd, id, "", 100)...)
	}
	for len(rest) > 0 { // cut anywhere
		k := min(len(rest), 100_001)
		p.ask(rsh+"/Send", p.shell, `<rsp:Send><rsp:Stream Name="stdin" CommandId="`+id+`">`+base64.StdEncoding.EncodeToString(rest[:k])+`</rsp:Stream></rsp:Send>`)
		rest = rest[k:]
	}
	for range 100 {
		list, done := p.collect(id)
		for _, m := range list {
			switch m.kind {
			case psOutput:
				out = append(out, string(m.raw))
			case psError:
				errs = append(errs, string(m.raw))
			case psState:
				state = m.body.at("PipelineState").Text
			}
		}
		if done {
			return out, errs, state
		}
	}
	p.t.Fatal("it does not end")
	return nil, nil, ""
}

func TestPowerShellFromAfar(t *testing.T) {
	p := dialPS(t)
	out, errs, state := p.run(1, "$x = 7; 'a<b'; 1; whoami", nil)
	if !slices.Equal(out[:min(2, len(out))], []string{"<S>a&lt;b</S>", "<I32>1</I32>"}) || len(out) != 3 || !strings.HasSuffix(strings.ToLower(out[2]), `\administrator</s>`) || len(errs) != 0 || state != "4" {
		t.Errorf("%q, %q, %s", out, errs, state)
	}
	// More pipelines than there may be at once, one after another, in the PowerShell that remembers.
	for i := range maxCommands + 2 {
		if out, _, _ = p.run(2+i, "$x", nil); !slices.Equal(out, []string{"<I32>7</I32>"}) {
			t.Fatalf("pipeline %d: %q", 2+i, out)
		}
	}
	if _, errs, _ = p.run(90, "nosuchthing", nil); len(errs) != 1 || !strings.Contains(errs[0], "CommandNotFoundException") {
		t.Errorf("errors: %q", errs)
	}
	for _, s := range slices.Concat(out, errs) {
		if xml.Unmarshal([]byte(s), new(elem)) != nil {
			t.Errorf("not XML: %s", s)
		}
	}
	n := 0
	for _, e := range p.events() {
		if e.Kind == event.Command && strings.Contains(e.Command, "nosuchthing") {
			n++
		}
	}
	if n == 0 {
		t.Error("what was run is not recorded")
	}
}

// pypsrp copies a file as the input of a pipeline, with its checksum last.
func TestFilesComeAsInput(t *testing.T) {
	p := dialPS(t)
	exe := append([]byte("MZ"), make([]byte, 300_000)...)
	sum := fmt.Sprintf("%x", sha256.Sum256(exe))
	var in []string
	for b := exe; len(b) > 0; b = b[min(len(b), 60_000):] {
		in = append(in, base64.StdEncoding.EncodeToString(b[:min(len(b), 60_000)]))
	}
	p.run(1, "param($path) begin { } process { [Convert]::FromBase64String($input) } end { }", append(in, base64.StdEncoding.EncodeToString([]byte(sum))), `C:\Windows\Temp\x.exe`)
	for _, e := range p.events() {
		if e.Kind == event.FileUpload && e.File == `C:\Windows\Temp\x.exe` && e.SHA256 == sum && e.Size == int64(len(exe)) {
			return
		}
	}
	t.Error("the file is not recorded as it was")
}

func FuzzPipeline(f *testing.F) {
	p := &psClient{shell: "11111111-2222-3333-4444-555555555555"}
	f.Add(append(p.pack(psCreate, "", pipeline("ls _x000D_", true, "a"), 50), p.pack(psInput, "", "<S>aGk=</S>", 50)...))
	f.Add(p.pack(psCreate, "", `<Obj><MS><Obj N="PowerShell"><MS><Obj N="ExtraCmds"><LST><Obj><MS><Obj N="Cmds"><LST><Obj><MS><S N="Cmd">x</S><Obj N="Args"><LST><Obj><MS><S N="N">-a:</S><Obj N="V"><LST><I32>1</I32><B>true</B></LST></Obj></MS></Obj></LST></Obj></MS></Obj></LST></Obj></MS></Obj></LST></Obj></MS></Obj></MS></Obj>`, 999))
	f.Fuzz(func(_ *testing.T, b []byte) {
		j := &job{}
		_, _ = j.feed(b)
		_, _ = (&pieces{}).add(b[:len(b)/2])
	})
}
