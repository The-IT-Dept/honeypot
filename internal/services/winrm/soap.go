package winrm

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/winshell"
)

const (
	soap   = "application/soap+xml;charset=UTF-8"
	xfer   = "http://schemas.xmlsoap.org/ws/2004/09/transfer"
	wsman  = "http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"
	psURI  = "http://schemas.microsoft.com/powershell/"
	conf   = "http://schemas.microsoft.com/wbem/wsman/1/config"
	rsh    = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell"
	nobody = "http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous"
)

// envelope is what is read of a request.
type envelope struct {
	Action    string `xml:"Header>Action"`
	ID        string `xml:"Header>MessageID"`
	URI       string `xml:"Header>ResourceURI"`
	Timeout   string `xml:"Header>OperationTimeout"`
	Selectors []struct {
		Name  string `xml:"Name,attr"`
		Value string `xml:",chardata"`
	} `xml:"Header>SelectorSet>Selector"`
	Body struct {
		Identify *struct{} `xml:"Identify"`
		Shell    struct {
			ID       string `xml:"ShellId,attr"`
			Creation string `xml:"creationXml"`
			Dir      string `xml:"WorkingDirectory"`
			Env      []struct {
				Name  string `xml:"Name,attr"`
				Value string `xml:",chardata"`
			} `xml:"Environment>Variable"`
		} `xml:"Shell"`
		Line struct {
			ID      string   `xml:"CommandId,attr"`
			Command string   `xml:"Command"`
			Args    []string `xml:"Arguments"`
		} `xml:"CommandLine"`
		Receive struct {
			ID string `xml:"CommandId,attr"`
		} `xml:"Receive>DesiredStream"`
		Streams []struct {
			ID   string `xml:"CommandId,attr"`
			End  string `xml:"End,attr"`
			Data string `xml:",chardata"`
		} `xml:"Send>Stream"`
		Signal struct {
			ID   string `xml:"CommandId,attr"`
			Code string `xml:"Code"`
		} `xml:"Signal"`
	} `xml:"Body"`
}

func parse(b []byte) (*envelope, error) {
	d := xml.NewDecoder(bytes.NewReader(bytes.TrimPrefix(b, []byte("\xef\xbb\xbf")))) //nolint:gosec // plain strings, and its size is bounded
	d.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil }
	e := &envelope{}
	if err := d.Decode(e); err != nil {
		return nil, err
	}
	e.Action, e.URI, e.ID = strings.TrimSpace(e.Action), strings.TrimSpace(e.URI), strings.TrimSpace(e.ID)
	return e, nil
}

func (e *envelope) shellID() string {
	for _, s := range e.Selectors {
		if strings.EqualFold(s.Name, "ShellId") {
			return strings.TrimSpace(s.Value)
		}
	}
	return ""
}

// wait is how long the client gives an operation, within reason.
func (e *envelope) wait() time.Duration {
	t := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(e.Timeout)), "pt")
	d, err := time.ParseDuration(t)
	if err != nil {
		return 20 * time.Second
	}
	return min(max(d, 500*time.Millisecond), 30*time.Second)
}

func esc(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func guid() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return fmt.Sprintf("%X-%X-%X-%X-%X", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}

func isGUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, c := range []byte(s) {
		if dash := i == 8 || i == 13 || i == 18 || i == 23; dash != (c == '-') || !dash && !strings.ContainsRune("0123456789abcdefABCDEF", rune(c)) {
			return false
		}
	}
	return true
}

// reply wraps a body. e is the request, or nil when it could not be read.
func reply(e *envelope, action, body string) string {
	to := ""
	if e != nil && e.ID != "" {
		to = "<a:RelatesTo>" + esc(e.ID[:min(len(e.ID), 256)]) + "</a:RelatesTo>"
	}
	return `<s:Envelope xml:lang="en-US" xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:x="` + xfer +
		`" xmlns:w="` + wsman + `" xmlns:rsp="` + rsh + `" xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wsman.xsd"><s:Header><a:Action>` + action +
		`</a:Action><a:MessageID>uuid:` + guid() + `</a:MessageID><a:To>` + nobody + `</a:To>` + to + `</s:Header><s:Body>` + body + `</s:Body></s:Envelope>`
}

func identify(version string) string {
	return `<s:Envelope xml:lang="en-US" xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Header/><s:Body><wsmid:IdentifyResponse xmlns:wsmid="http://schemas.dmtf.org/wbem/wsman/identity/1/wsmanidentity.xsd">` +
		`<wsmid:ProtocolVersion>` + wsman + `</wsmid:ProtocolVersion><wsmid:ProductVendor>Microsoft Corporation</wsmid:ProductVendor><wsmid:ProductVersion>` + version +
		`</wsmid:ProductVersion><wsmid:SecurityProfiles><wsmid:SecurityProfileName>http://schemas.dmtf.org/wbem/wsman/1/wsman/secprofile/http/spnego-kerberos</wsmid:SecurityProfileName></wsmid:SecurityProfiles></wsmid:IdentifyResponse></s:Body></s:Envelope>`
}

// fault is one of the service's errors.
type fault struct {
	who, kind string
	code      uint32
	text      string
}

var (
	timedOut  = fault{"Receiver", "w:TimedOut", 2150858793, "The WS-Management service cannot complete the operation within the time specified in OperationTimeout.  "}
	badXML    = fault{"Sender", "s:Sender", 2150858767, "The SOAP XML in the message does not match the corresponding XML schema definition. Change the XML and retry. "}
	noURI     = fault{"Sender", "a:DestinationUnreachable", 2150858752, "The WS-Management service cannot process the request. The service cannot find the resource identified by the resource URI and selectors. "}
	noAction  = fault{"Sender", "a:ActionNotSupported", 2150858770, "The action is not supported by the service. "}
	noCommand = fault{"Sender", "w:InvalidParameter", 2150858844, "The parameter is incorrect. "}
	tooMany   = fault{"Receiver", "w:QuotaLimit", 2150859173, "The WS-Management service cannot process the request. This user is allowed a maximum number of 5 concurrent shells, which has been exceeded. Close existing shells or raise the quota for this user. "}
)

func (x *conn) fail(w *httpx.Response, e *envelope, f fault) {
	body := fmt.Sprintf(`<s:Fault><s:Code><s:Value>s:%s</s:Value><s:Subcode><s:Value>%s</s:Value></s:Subcode></s:Code><s:Reason><s:Text xml:lang="en-US">%s</s:Text></s:Reason>`+
		`<s:Detail><f:WSManFault xmlns:f="http://schemas.microsoft.com/wbem/wsman/1/wsmanfault" Code="%d" Machine="%s"><f:Message>%[3]s</f:Message></f:WSManFault></s:Detail></s:Fault>`,
		f.who, f.kind, esc(f.text), f.code, winshell.FQDN(x.d.Machine))
	x.send(w, http.StatusInternalServerError, reply(e, "http://schemas.dmtf.org/wbem/wsman/1/wsman/fault", body))
}

// request does what a SOAP message asks.
func (x *conn) request(w *httpx.Response, r *http.Request, body []byte) {
	e, err := parse(body)
	if err != nil {
		x.log(r, "")
		x.fail(w, nil, badXML)
		return
	}
	if e.Body.Identify != nil {
		x.log(r, "Identify")
		x.send(w, http.StatusOK, identify("OS: "+winshell.Build+" SP: 0.0 Stack: 3.0"))
		return
	}
	verb := e.Action[strings.LastIndex(e.Action, "/")+1:]
	if verb != "Receive" {
		x.log(r, verb)
	}
	cmd, ps := strings.EqualFold(e.URI, rsh+"/cmd"), len(e.URI) > len(psURI) && strings.EqualFold(e.URI[:len(psURI)], psURI)
	switch {
	case verb == "Create" && (cmd || ps):
		x.create(w, e, ps)
		return
	case verb == "Get" && strings.EqualFold(e.URI, conf):
		x.send(w, http.StatusOK, reply(e, xfer+"/GetResponse", config))
		return
	case !cmd && !ps:
		x.fail(w, e, noURI)
		return
	}
	s := x.shells.get(e.shellID(), x.c.Sess)
	if s == nil || ps != (s.pool != nil) {
		x.fail(w, e, fault{"Sender", "w:InvalidSelectors", 2150858843, "The request for the Windows Remote Shell with ShellId " + clip(e.shellID()) +
			" failed because the shell was not found on the server. Possible causes are: the specified ShellId is incorrect or the shell no longer exists on the server. Provide the correct ShellId or create a new shell and retry the operation. "})
		return
	}
	send := func(what, body string) { x.send(w, http.StatusOK, reply(e, rsh+"/"+what+"Response", body)) }
	switch b := &e.Body; verb {
	case "Command":
		id := strings.ToUpper(b.Line.ID)
		if !isGUID(id) {
			id = guid()
		}
		if ps {
			first, err := base64.StdEncoding.DecodeString(strings.TrimSpace(strings.Join(b.Line.Args, "")))
			if err != nil || !s.pipeline(x.d, x.c.Sess, id, first) {
				x.fail(w, e, noCommand)
				return
			}
			send(verb, "<rsp:CommandResponse><rsp:CommandId>"+id+"</rsp:CommandId></rsp:CommandResponse>")
			return
		}
		line := strings.TrimSpace(strings.Join(append([]string{strings.TrimSpace(b.Line.Command)}, b.Line.Args...), " "))
		if line == "" || !s.start(x.d, x.c.Sess, id, line) {
			x.fail(w, e, noCommand)
			return
		}
		send(verb, "<rsp:CommandResponse><rsp:CommandId>"+id+"</rsp:CommandId></rsp:CommandResponse>")
	case "Receive":
		x.receive(r.Context(), w, e, s)
	case "Send":
		for _, d := range b.Streams {
			raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(d.Data))
			if err == nil && ps {
				if d.ID == "" && s.pool.feed(s.ctx, raw) || d.ID != "" && s.pipeline(x.d, x.c.Sess, strings.ToUpper(d.ID), raw) {
					continue
				}
			}
			c := s.command(d.ID)
			if c == nil || err != nil || ps || !c.typed(raw, strings.EqualFold(d.End, "true")) {
				x.fail(w, e, noCommand)
				return
			}
		}
		send(verb, "<rsp:SendResponse/>")
	case "Signal":
		s.signal(b.Signal.ID, strings.HasSuffix(strings.ToLower(strings.TrimSpace(b.Signal.Code)), "terminate"))
		send(verb, "<rsp:SignalResponse/>")
	case "Delete":
		x.shells.drop(s)
		x.send(w, http.StatusOK, reply(e, xfer+"/DeleteResponse", ""))
	default:
		x.fail(w, e, noAction)
	}
}

func clip(s string) string { return strings.ToValidUTF8(s[:min(len(s), 64)], "") }

func (x *conn) create(w *httpx.Response, e *envelope, ps bool) {
	r := &remote{id: guid(), user: x.user, dir: e.Body.Shell.Dir, env: map[string]string{}, source: x.c.Sess.Src.Addr().String(), last: x.c.Sess, commands: map[string]*command{}}
	for _, v := range e.Body.Shell.Env[:min(len(e.Body.Shell.Env), 64)] {
		if !strings.HasPrefix(strings.ToUpper(v.Name), "WINRS_") {
			r.env[v.Name] = v.Value
		}
	}
	uri, kinds := rsh+"/cmd", "<rsp:InputStreams>stdin</rsp:InputStreams><rsp:OutputStreams>stdout stderr</rsp:OutputStreams>"
	first, err := base64.StdEncoding.DecodeString(strings.TrimSpace(e.Body.Shell.Creation))
	if ps {
		if id := strings.ToUpper(e.Body.Shell.ID); isGUID(id) {
			r.id = id
		}
		uri, kinds = psURI+"Microsoft.PowerShell", "<rsp:InputStreams>stdin pr</rsp:InputStreams><rsp:OutputStreams>stdout</rsp:OutputStreams>"
		r.newPool(r.id)
	}
	// It lasts longer than this connection, and leave ends it when nobody comes back.
	ctx, hold := x.d.Budget.Open(context.Background(), x.c.Sess.Src.Addr())
	r.ctx, r.cancel = context.WithTimeout(ctx, shellLife)
	context.AfterFunc(r.ctx, hold.Close)
	if ps && (err != nil || !r.pool.feed(r.ctx, first)) {
		r.cancel()
		x.fail(w, e, noCommand)
		return
	}
	if !x.shells.add(r) {
		r.cancel()
		x.fail(w, e, tooMany)
		return
	}
	scheme, port := "http", 5985
	if x.tls {
		scheme, port = "https", 5986
	}
	x.send(w, http.StatusOK, reply(e, xfer+"/CreateResponse", fmt.Sprintf(`<x:ResourceCreated><a:Address>%s://%s:%d/wsman</a:Address><a:ReferenceParameters><w:ResourceURI>%s</w:ResourceURI>`+
		`<w:SelectorSet><w:Selector Name="ShellId">%s</w:Selector></w:SelectorSet></a:ReferenceParameters></x:ResourceCreated><rsp:Shell xmlns:rsp="%s"><rsp:ShellId>%[5]s</rsp:ShellId>`+
		`<rsp:ResourceUri>%[4]s</rsp:ResourceUri><rsp:Owner>%[7]s</rsp:Owner><rsp:ClientIP>%[8]s</rsp:ClientIP><rsp:IdleTimeOut>PT7200.000S</rsp:IdleTimeOut>%[9]s`+
		`<rsp:MaxIdleTimeOut>PT2147483.647S</rsp:MaxIdleTimeOut><rsp:Locale>en-US</rsp:Locale><rsp:DataLocale>en-US</rsp:DataLocale><rsp:CompressionMode>NoCompression</rsp:CompressionMode>`+
		`<rsp:ProfileLoaded>Yes</rsp:ProfileLoaded><rsp:Encoding>UTF8</rsp:Encoding><rsp:BufferMode>Block</rsp:BufferMode><rsp:State>Connected</rsp:State><rsp:ShellRunTime>P0DT0H0M0S</rsp:ShellRunTime><rsp:ShellInactivity>P0DT0H0M0S</rsp:ShellInactivity></rsp:Shell>`,
		scheme, winshell.FQDN(x.d.Machine), port, uri, r.id, rsh, esc(x.owner()), r.source, kinds)))
}

// owner is the user as Windows writes it.
func (x *conn) owner() string {
	if strings.ContainsAny(x.user, `\@`) {
		return x.user
	}
	return x.d.Machine.WinHostname + `\` + x.user
}

func (x *conn) receive(ctx context.Context, w *httpx.Response, e *envelope, s *remote) {
	id := strings.ToUpper(strings.TrimSpace(e.Body.Receive.ID))
	c := s.command(id)
	if c == nil {
		x.fail(w, e, noCommand)
		return
	}
	ctx, cancel := context.WithTimeout(ctx, e.wait())
	defer cancel()
	out, errs, done := c.take(ctx, 64<<10)
	if len(out)+len(errs) == 0 && !done {
		x.fail(w, e, timedOut)
		return
	}
	if done && c.whole {
		s.signal(id, true) // clients do not say that they are done with a pipeline
	}
	who := ` CommandId="` + id + `"`
	if id == "" {
		who = ""
	}
	streams := []string{"stdout", "stderr"}
	var b strings.Builder
	b.WriteString("<rsp:ReceiveResponse>")
	stream := func(name string, data []byte) {
		fmt.Fprintf(&b, `<rsp:Stream Name="%s"%s>%s</rsp:Stream>`, name, who, base64.StdEncoding.EncodeToString(data))
	}
	if c.whole {
		streams = streams[:1]
		for len(out) > 0 { // each piece by itself, which some clients count on
			n := pieceHead + int(binary.BigEndian.Uint32(out[17:]))
			stream("stdout", out[:n])
			out = out[n:]
		}
	}
	if len(out) > 0 {
		stream("stdout", out)
	}
	if len(errs) > 0 {
		stream("stderr", errs)
	}
	switch {
	case done:
		for _, n := range streams {
			fmt.Fprintf(&b, `<rsp:Stream Name="%s"%s End="true"/>`, n, who)
		}
		code := fmt.Sprintf("<rsp:ExitCode>%d</rsp:ExitCode>", uint32(c.code)) //nolint:gosec // as Windows shows a negative one
		if c.whole {
			code = ""
		}
		fmt.Fprintf(&b, `<rsp:CommandState%s State="%s/CommandState/Done">%s</rsp:CommandState>`, who, rsh, code)
	case id != "":
		fmt.Fprintf(&b, `<rsp:CommandState%s State="%s/CommandState/Running"/>`, who, rsh)
	}
	b.WriteString("</rsp:ReceiveResponse>")
	x.send(w, http.StatusOK, reply(e, rsh+"/ReceiveResponse", b.String()))
}

// config is what the service says about itself.
const config = `<cfg:Config xmlns:cfg="` + conf + `"><cfg:MaxEnvelopeSizekb>500</cfg:MaxEnvelopeSizekb><cfg:MaxTimeoutms>60000</cfg:MaxTimeoutms><cfg:MaxBatchItems>32000</cfg:MaxBatchItems>` +
	`<cfg:MaxProviderRequests>4294967295</cfg:MaxProviderRequests><cfg:Client><cfg:NetworkDelayms>5000</cfg:NetworkDelayms><cfg:URLPrefix>wsman</cfg:URLPrefix><cfg:AllowUnencrypted>false</cfg:AllowUnencrypted>` +
	`<cfg:Auth><cfg:Basic>true</cfg:Basic><cfg:Digest>true</cfg:Digest><cfg:Kerberos>true</cfg:Kerberos><cfg:Negotiate>true</cfg:Negotiate><cfg:Certificate>true</cfg:Certificate><cfg:CredSSP>false</cfg:CredSSP></cfg:Auth>` +
	`<cfg:DefaultPorts><cfg:HTTP>5985</cfg:HTTP><cfg:HTTPS>5986</cfg:HTTPS></cfg:DefaultPorts><cfg:TrustedHosts></cfg:TrustedHosts></cfg:Client></cfg:Config>`
