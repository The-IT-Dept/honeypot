package accounts

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"hash/crc32"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/world"
)

// This file is how the operations look on the wire: each of Amazon's services speaks one of four protocols.

func compact(v any) string { return web.Compact.JSON(plain(v, nil)) }

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// plain makes what the encoders know of an answer. at says how a time is written, and is a fraction of the second for nil.
func plain(v any, at func(time.Time) any) any {
	switch t := v.(type) {
	case O:
		o := make(O, len(t))
		for i := range t {
			if i%2 == 1 {
				o[i] = plain(t[i], at)
			} else {
				o[i] = t[i]
			}
		}
		return o
	case policyDoc:
		return plain(O(t), at)
	case A:
		l := make(A, len(t))
		for i := range t {
			l[i] = plain(t[i], at)
		}
		return l
	case time.Time:
		if at == nil {
			return json.RawMessage(strconv.FormatFloat(float64(t.UnixMilli())/1000, 'f', -1, 64))
		}
		return at(t)
	case float64:
		return json.RawMessage(strconv.FormatFloat(t, 'f', max(1, len(strconv.FormatFloat(t, 'f', -1, 64))-1-strings.IndexByte(strconv.FormatFloat(t, 'f', -1, 64)+".", '.')), 64))
	}
	return v
}

// ForClient writes an answer as the command line shows it, with times in ISO 8601.
func ForClient(o O) O {
	x, _ := plain(o, func(t time.Time) any {
		s := t.UTC().Format("2006-01-02T15:04:05")
		if ms := t.Nanosecond() / 1e6; ms > 0 {
			s += fmt.Sprintf(".%03d000", ms)
		}
		return s + "+00:00"
	}).(O)
	return x
}

// Payload is the body of an answer that has one of its own.
func Payload(o O) (string, bool) { s, ok := o.Get(payload).(string); return s, ok }

// Without gives an answer without its body.
func Without(o O) (l O) {
	for i := 0; i+1 < len(o); i += 2 {
		if o[i] != payload {
			l = append(l, o[i], o[i+1])
		}
	}
	return l
}

func (v *Visitor) requestID(what string) string {
	return v.M.Seed.UUID("aws/request/" + what + v.Src + v.Now.Format(time.RFC3339Nano))
}

func (v *Visitor) awsHTTP(host, service, bucket string, q *http.Request, body []byte) (Answer, bool) {
	s, ok := signed(q)
	path := q.URL.Path
	if service == "s3" && bucket == "" {
		rest := strings.TrimPrefix(path, "/")
		bucket, path, _ = strings.Cut(rest, "/")
		path = "/" + path
	}
	if service == "bedrock" && (!ok || WhoseKey(v.M, s.id) == Theirs) {
		return v.bedrockStranger(host, q, body), true
	}
	if !ok {
		if service == "s3" && bucket != "" && slices.Contains(world.BucketNames(v.M), bucket) { // nobody else has it, so nobody else is asked
			return v.s3Fault(q, bucket, path, fault(403, "AccessDenied", "Access Denied")), true
		}
		return Answer{}, false
	}
	whose := WhoseKey(v.M, s.id)
	if whose == Theirs && s.id != world.Bait(v.M).S3ID {
		if service != "s3" || !slices.Contains(world.BucketNames(v.M), bucket) {
			v.call("aws", service, s.id, Theirs, "left alone")
			return Answer{}, false
		}
	}
	c := Call{Service: service, Region: Region(host), In: map[string]any{}, Body: body, Keys: world.Keys{ID: s.id, Secret: SecretOf(v.M, s.id)}}
	if c.Region == "" {
		c.Region = pick(s.region == "" || len(s.region) > 20, "us-east-1", s.region)
	}
	kind := protocol(service, q)
	var f *Fault
	switch {
	case whose == Theirs:
		f = unknownKey(service)
	case !s.valid(c.Keys.Secret, q, body):
		f = WrongSecret(service)
	case s.late(v.Now):
		f = fault(403, "AccessDenied", "Request has expired")
	case strings.HasPrefix(s.id, "ASIA") && !s.hasToken(v, q):
		f = wrongToken(service)
	}
	if f != nil {
		v.call("aws", service, s.id, whose, f.Code)
	}
	if service == "s3" {
		return v.s3(c, q, bucket, path, body, f), true
	}
	switch kind {
	case "json":
		t := q.Header.Get("X-Amz-Target")
		c.Op = t[strings.LastIndexByte(t, '.')+1:]
		if in := parse(body); in != nil {
			c.In = in
		}
	case "query":
		form := q.URL.Query()
		if len(body) > maxForm || bytes.Count(body, []byte("&")) > maxFields {
			f = pick(f == nil, fault(413, "RequestEntityTooLarge", "Request Entity Too Large"), f)
		} else if p, err := url.ParseQuery(string(body)); err == nil {
			for k, x := range p {
				form[k] = append(form[k], x...)
			}
		}
		c.Op, c.In = form.Get("Action"), nested(form)
	case "rest", "xml":
		c.Op = route(&c, q, body)
	}
	if c.Op == "" && f == nil {
		f = pick(kind == "query", fault(400, "MissingAction", "The request must contain the parameter Action"), fault(404, "UnknownOperationException", ""))
	}
	var out O
	if f == nil {
		out, f = v.AWS(c)
	}
	return v.write(kind, c, out, f), true
}

func (s signature) hasToken(v *Visitor, q *http.Request) bool {
	t := q.Header.Get("X-Amz-Security-Token")
	if t == "" {
		t = q.URL.Query().Get("X-Amz-Security-Token")
	}
	return t == tokenOf(v.M, s.id)
}

// What a request in the form of a web page may be: more than any client sends. Taken apart it is many times as large.
const (
	maxForm   = 1 << 20
	maxFields = 5000
)

// protocol is how a request to a service is written.
func protocol(service string, q *http.Request) string {
	switch {
	case service == "s3":
		return "s3"
	case q.Header.Get("X-Amz-Target") != "":
		return "json"
	case service == "lambda" || service == "bedrock" || service == "eks" || service == "ses" && strings.HasPrefix(q.URL.Path, "/v2/") || service == "batch" || service == "cloudfront" || service == "apigateway" || service == "amplify":
		return "rest"
	}
	if service == "route53" {
		return "xml"
	}
	return "query"
}

// nested makes a tree of names such as Filter.1.Value.2.
func nested(form url.Values) map[string]any {
	keys := make([]string, 0, len(form))
	for k := range form {
		if k != "Action" && k != "Version" && !strings.HasPrefix(k, "X-Amz-") {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	type node struct {
		leaf string
		m    map[string]*node
	}
	root := &node{m: map[string]*node{}}
	for _, k := range keys[:min(len(keys), 2000)] {
		at := root
		parts := strings.Split(k, ".")
		for _, p := range parts[:min(len(parts), 12)] {
			if p == "member" {
				continue
			}
			if at.m == nil {
				at.m = map[string]*node{}
			}
			if at.m[p] == nil {
				at.m[p] = &node{}
			}
			at = at.m[p]
		}
		at.leaf = form.Get(k)
	}
	var tree func(n *node) any
	tree = func(n *node) any {
		if n.m == nil {
			return n.leaf
		}
		var nums []int
		for k := range n.m {
			i, err := strconv.Atoi(k)
			if err != nil {
				o := map[string]any{}
				for k, x := range n.m {
					o[k] = tree(x)
				}
				return o
			}
			nums = append(nums, i)
		}
		slices.Sort(nums)
		l := []any{}
		for _, i := range nums {
			if x := n.m[strconv.Itoa(i)]; x != nil {
				l = append(l, tree(x))
			}
		}
		return l
	}
	o, _ := tree(root).(map[string]any)
	if o == nil {
		o = map[string]any{}
	}
	return o
}

var routes = []struct {
	service, method string
	path            *regexp.Regexp
	op              string
	names           []string
}{
	{"lambda", "GET", regexp.MustCompile(`^/2015-03-31/functions/?$`), "ListFunctions", nil}, {"lambda", "POST", regexp.MustCompile(`^/2015-03-31/functions/?$`), "CreateFunction", nil}, {"lambda", "GET", regexp.MustCompile(`^/2015-03-31/functions/([^/]+)$`), "GetFunction", []string{"FunctionName"}},
	{"lambda", "GET", regexp.MustCompile(`^/2015-03-31/functions/([^/]+)/configuration$`), "GetFunctionConfiguration", []string{"FunctionName"}}, {"lambda", "GET", regexp.MustCompile(`^/2015-03-31/functions/([^/]+)/policy$`), "GetPolicy", []string{"FunctionName"}}, {"lambda", "POST", regexp.MustCompile(`^/2015-03-31/functions/([^/]+)/invocations$`), "Invoke", []string{"FunctionName"}},
	{"bedrock", "GET", regexp.MustCompile(`^/foundation-models$`), "ListFoundationModels", nil}, {"bedrock", "GET", regexp.MustCompile(`^/foundation-models/(.+)$`), "GetFoundationModel", []string{"modelIdentifier"}}, {"bedrock", "GET", regexp.MustCompile(`^/foundation-model-availability/(.+)$`), "GetFoundationModelAvailability", []string{"modelId"}},
	{"bedrock", "GET", regexp.MustCompile(`^/inference-profiles$`), "ListInferenceProfiles", nil}, {"bedrock", "GET", regexp.MustCompile(`^/logging/modelinvocations$`), "GetModelInvocationLoggingConfiguration", nil}, {"bedrock", "GET", regexp.MustCompile(`^/use-case-for-model-access$`), "GetUseCaseForModelAccess", nil}, {"bedrock", "GET", regexp.MustCompile(`^/custom-models$`), "ListCustomModels", nil},
	{"bedrock", "GET", regexp.MustCompile(`^/provisioned-model-throughputs$`), "ListProvisionedModelThroughputs", nil}, {"bedrock", "GET", regexp.MustCompile(`^/guardrails$`), "ListGuardrails", nil},
	{"bedrock", "POST", regexp.MustCompile(`^/model/(.+)/invoke$`), "InvokeModel", []string{"modelId"}}, {"bedrock", "POST", regexp.MustCompile(`^/model/(.+)/converse$`), "Converse", []string{"modelId"}}, {"bedrock", "POST", regexp.MustCompile(`^/model/(.+)/invoke-with-response-stream$`), "InvokeModelWithResponseStream", []string{"modelId"}}, {"bedrock", "POST", regexp.MustCompile(`^/model/(.+)/converse-stream$`), "ConverseStream", []string{"modelId"}},
	{"bedrock", "PUT", regexp.MustCompile(`^/logging/modelinvocations$`), "PutModelInvocationLoggingConfiguration", nil}, {"bedrock", "DELETE", regexp.MustCompile(`^/logging/modelinvocations$`), "DeleteModelInvocationLoggingConfiguration", nil}, {"bedrock", "POST", regexp.MustCompile(`^/use-case-for-model-access$`), "PutUseCaseForModelAccess", nil},
	{"bedrock", "GET", regexp.MustCompile(`^/list-foundation-model-agreement-offers/(.+)$`), "ListFoundationModelAgreementOffers", []string{"modelId"}}, {"bedrock", "POST", regexp.MustCompile(`^/create-foundation-model-agreement$`), "CreateFoundationModelAgreement", nil}, {"bedrock", "POST", regexp.MustCompile(`^/foundation-model-entitlement$`), "PutFoundationModelEntitlement", nil},
	{"lambda", "DELETE", regexp.MustCompile(`^/2015-03-31/functions/([^/]+)$`), "DeleteFunction", []string{"FunctionName"}}, {"lambda", "PUT", regexp.MustCompile(`^/2015-03-31/functions/([^/]+)/code$`), "UpdateFunctionCode", []string{"FunctionName"}}, {"lambda", "PUT", regexp.MustCompile(`^/2015-03-31/functions/([^/]+)/configuration$`), "UpdateFunctionConfiguration", []string{"FunctionName"}},
	{"route53", "GET", regexp.MustCompile(`^/2013-04-01/hostedzone$`), "ListHostedZones", nil}, {"route53", "GET", regexp.MustCompile(`^/2013-04-01/hostedzonecount$`), "GetHostedZoneCount", nil}, {"route53", "POST", regexp.MustCompile(`^/2013-04-01/hostedzone$`), "CreateHostedZone", nil},
	{"ses", "GET", regexp.MustCompile(`^/v2/email/account$`), "GetAccount", nil}, {"ses", "GET", regexp.MustCompile(`^/v2/email/identities$`), "ListEmailIdentities", nil}, {"ses", "POST", regexp.MustCompile(`^/v2/email/outbound-emails$`), "SendEmail", nil}, {"eks", "GET", regexp.MustCompile(`^/clusters$`), "ListClusters", nil},
}

// route finds the operation of a request to a service whose operations are paths.
func route(c *Call, q *http.Request, body []byte) string {
	for k, x := range q.URL.Query() {
		c.In[k] = x[0]
	}
	if in := parse(body); in != nil {
		for k, x := range in {
			c.In[k] = x
		}
	}
	for _, r := range routes {
		if r.service != c.Service || r.method != q.Method {
			continue
		}
		if m := r.path.FindStringSubmatch(q.URL.Path); m != nil {
			for i, n := range r.names {
				c.In[n] = m[i+1]
			}
			return r.op
		}
	}
	return ""
}

var spaces = map[string]string{"sts": "https://sts.amazonaws.com/doc/2011-06-15/", "iam": "https://iam.amazonaws.com/doc/2010-05-08/", "ec2": "http://ec2.amazonaws.com/doc/2016-11-15/", "ses": "http://ses.amazonaws.com/doc/2010-12-01/", "sns": "http://sns.amazonaws.com/doc/2010-03-31/", "rds": "http://rds.amazonaws.com/doc/2014-10-31/", "s3": "http://s3.amazonaws.com/doc/2006-03-01/", "route53": "https://route53.amazonaws.com/doc/2013-04-01/"}

// write is the answer of any service but S3.
func (v *Visitor) write(kind string, c Call, out O, f *Fault) Answer {
	id := v.requestID(c.Op)
	head := []string{"x-amzn-RequestId: " + id, v.date()}
	switch {
	case kind == "query" && c.Service == "ec2":
		head[0] = "x-amzn-requestid: " + id
		head = append(head, "Cache-Control: no-cache, no-store", "Strict-Transport-Security: max-age=31536000; includeSubDomains", "Content-Type: text/xml;charset=UTF-8", "Server: AmazonEC2")
		if f != nil {
			return Answer{Code: f.Status, Head: head, Body: []byte("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Response><Errors><Error><Code>" + f.Code + "</Code><Message>" + text(f.Message) + "</Message></Error></Errors><RequestID>" + id + "</RequestID></Response>")}
		}
		x := tree{indent: "    ", item: "item", name: ec2Name}
		x.b.WriteString("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<" + c.Op + "Response xmlns=\"" + spaces["ec2"] + "\">\n    <requestId>" + id + "</requestId>\n")
		if len(out) == 0 {
			out = O{"Return", true}
		}
		x.members(out, c.Op, "    ")
		x.b.WriteString("</" + c.Op + "Response>")
		return Answer{Code: 200, Head: head, Body: x.b.Bytes()}
	case kind == "query" || kind == "xml":
		head = append(head, "Content-Type: text/xml")
		if f != nil {
			return Answer{Code: f.Status, Head: head, Body: []byte("<ErrorResponse xmlns=\"" + spaces[c.Service] + "\">\n  <Error>\n    <Type>Sender</Type>\n    <Code>" + f.Code + "</Code>\n    <Message>" + text(f.Message) + "</Message>\n  </Error>\n  <RequestId>" + id + "</RequestId>\n</ErrorResponse>\n")}
		}
		x := tree{indent: "  ", item: "member", name: func(_, s string) string { return s }}
		x.b.WriteString("<" + c.Op + "Response xmlns=\"" + spaces[c.Service] + "\">\n")
		if c.Op == "GetCallerIdentity" {
			out = O{"Arn", out.Get("Arn"), "UserId", out.Get("UserId"), "Account", out.Get("Account")}
		}
		if len(out) > 0 {
			if c.Service == "iam" && (strings.HasPrefix(c.Op, "List") || c.Op == "GetGroup") {
				out = O{"IsTruncated", false}.With(out...)
			}
			if kind == "xml" { // which says it without a wrapping
				x.members(out.With("IsTruncated", false, "MaxItems", 100), "", "  ")
				x.b.WriteString("</" + c.Op + "Response>\n")
				return Answer{Code: 200, Head: head, Body: x.b.Bytes()}
			}
			x.b.WriteString("  <" + c.Op + "Result>\n")
			x.members(out, "", "    ")
			x.b.WriteString("  </" + c.Op + "Result>\n")
		}
		x.b.WriteString("  <ResponseMetadata>\n    <RequestId>" + id + "</RequestId>\n  </ResponseMetadata>\n</" + c.Op + "Response>\n")
		return Answer{Code: 200, Head: head, Body: x.b.Bytes()}
	}
	ctype := pick(kind == "json", "application/x-amz-json-1.1", "application/json")
	if f != nil {
		head = append(head, "Content-Type: "+ctype)
		if kind == "rest" {
			head = append(head, "x-amzn-ErrorType: "+f.Code)
			return Answer{Code: f.Status, Head: head, Body: []byte(compact(O{pick(c.Service == "lambda", "Message", "message"), f.Message}))}
		}
		return Answer{Code: f.Status, Head: head, Body: []byte(compact(O{"__type", f.Code, pick(strings.HasPrefix(f.Code, "Access"), "Message", "message"), f.Message}))}
	}
	if strings.HasSuffix(c.Op, "Stream") {
		return Answer{Code: 200, Head: append(head, "Content-Type: application/vnd.amazon.eventstream"), Body: stream(c, out)}
	}
	if s, ok := Payload(out); ok {
		return Answer{Code: 200, Head: append(head, "Content-Type: application/json"), Body: []byte(s)}
	}
	return Answer{Code: 200, Head: append(head, "Content-Type: "+ctype), Body: []byte(compact(out))}
}

func text(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return strings.ReplaceAll(b.String(), "&#39;", "'")
}

// tree writes an answer as XML.
type tree struct {
	b            bytes.Buffer
	indent, item string
	name         func(in, s string) string
}

func (x *tree) members(o O, in, at string) {
	for i := 0; i+1 < len(o); i += 2 {
		k, _ := o[i].(string)
		x.one(x.name(in, k), k, o[i+1], at)
	}
}

func (x *tree) one(tag, in string, v any, at string) {
	open := func() { x.b.WriteString(at + "<" + tag + ">\n") }
	end := func() { x.b.WriteString(at + "</" + tag + ">\n") }
	switch t := v.(type) {
	case nil:
	case O:
		if len(t) == 0 {
			x.b.WriteString(at + "<" + tag + "/>\n")
			return
		}
		if tag == "SummaryMap" || tag == "attributes" { // the two that are maps
			open()
			for i := 0; i+1 < len(t); i += 2 {
				x.b.WriteString(at + x.indent + "<entry>\n" + at + x.indent + x.indent + "<key>" + text(fmt.Sprint(t[i])) + "</key>\n" + at + x.indent + x.indent + "<value>" + text(fmt.Sprint(t[i+1])) + "</value>\n" + at + x.indent + "</entry>\n")
			}
			end()
			return
		}
		open()
		x.members(t, in, at+x.indent)
		end()
	case policyDoc:
		x.b.WriteString(at + "<" + tag + ">" + t.text() + "</" + tag + ">\n")
	case A:
		if len(t) == 0 {
			x.b.WriteString(at + "<" + tag + "/>\n")
			return
		}
		open()
		for _, y := range t {
			x.one(x.item, in, y, at+x.indent)
		}
		end()
	case time.Time:
		x.b.WriteString(at + "<" + tag + ">" + t.UTC().Format(pick(x.item == "item", "2006-01-02T15:04:05.000Z", "2006-01-02T15:04:05Z")) + "</" + tag + ">\n")
	case json.RawMessage:
		x.b.WriteString(at + "<" + tag + ">" + strings.ReplaceAll(url.QueryEscape(string(t)), "+", "%20") + "</" + tag + ">\n")
	default:
		x.b.WriteString(at + "<" + tag + ">" + text(fmt.Sprint(t)) + "</" + tag + ">\n")
	}
}

var ec2Names = map[string]string{"Reservations": "reservationSet", "Groups": "groupSet", "Instances": "instancesSet", "TerminatingInstances": "instancesSet", "StoppingInstances": "instancesSet", "StartingInstances": "instancesSet", "Tags": "tagSet", "BlockDeviceMappings": "blockDeviceMapping", "NetworkInterfaces": "networkInterfaceSet",
	"Regions": "regionInfo", "Endpoint": "regionEndpoint", "AvailabilityZones": "availabilityZoneInfo", "KeyPairs": "keySet", "Images": "imagesSet", "Attachments": "attachmentSet", "InstanceStatuses": "instanceStatusSet", "IpPermissions": "ipPermissions", "IpPermissionsEgress": "ipPermissionsEgress", "IpRanges": "ipRanges", "Ipv6Ranges": "ipv6Ranges",
	"PrefixListIds": "prefixListIds", "UserIdGroupPairs": "groups", "Messages": "messageSet", "StateTransitionReason": "reason", "PublicDnsName": "dnsName", "CurrentState": "currentState", "Details": "details"}

func ec2Name(in, s string) string {
	switch in + "/" + s {
	case "DescribeSecurityGroups/SecurityGroups":
		return "securityGroupInfo"
	case "Instances/SecurityGroups":
		return "groupSet"
	case "Instances/State":
		return "instanceState"
	case "SecurityGroups/Description":
		return "groupDescription"
	case "AvailabilityZones/State":
		return "zoneState"
	case "Images/State":
		return "imageState"
	case "Images/OwnerId":
		return "imageOwnerId"
	case "Images/Public":
		return "isPublic"
	case "Volumes/State", "Attachments/State":
		return "status"
	}
	if n := ec2Names[s]; n != "" {
		return n
	}
	low := strings.ToLower(s[:1]) + s[1:]
	if n := strings.TrimSuffix(low, "s"); n != low && in != "" && (strings.HasPrefix(in, "Describe") || s == "AttributeValues" || s == "SecurityGroupRules") {
		return n + "Set"
	}
	return low
}

// stream is the answer of a model in the frames that it comes in.
func stream(c Call, out O) []byte {
	var b []byte
	frame := func(kind string, v O) {
		body := []byte(compact(v))
		var h []byte
		for _, x := range [][2]string{{":event-type", kind}, {":content-type", "application/json"}, {":message-type", "event"}} {
			h = append(append(h, byte(len(x[0]))), x[0]...)
			h = append(append(h, 7, 0, byte(len(x[1]))), x[1]...)
		}
		f := binary.BigEndian.AppendUint32(nil, uint32(16+len(h)+len(body))) //nolint:gosec // an answer is short
		f = binary.BigEndian.AppendUint32(f, uint32(len(h)))                 //nolint:gosec // and so is this
		f = binary.BigEndian.AppendUint32(f, crc32.ChecksumIEEE(f))
		f = append(append(f, h...), body...)
		b = append(b, binary.BigEndian.AppendUint32(f, crc32.ChecksumIEEE(f))...)
	}
	for _, e := range Events(c.Op, out) {
		if c.Op == "ConverseStream" {
			frame(e[0].(string), e[1].(O))
		} else {
			frame("chunk", O{"bytes", base64.StdEncoding.EncodeToString([]byte(compact(e[1])))})
		}
	}
	return b
}

// Events are the pieces that a streamed answer comes in: the kind of each, and what is in it.
func Events(op string, out O) (l []O) {
	pieces := func(s string) (l []string) {
		f := strings.SplitAfter(s, " ")
		for i := 0; i < len(f); i += 6 {
			l = append(l, strings.Join(f[i:min(len(f), i+6)], ""))
		}
		return l
	}
	if op == "ConverseStream" {
		m, _ := out.Get("output").(O).Get("message").(O)
		l = append(l, O{"messageStart", O{"role", "assistant"}})
		all, _ := m.Get("content").(A)
		for i, b := range all {
			if use, _ := b.(O).Get("toolUse").(O); use != nil {
				l = append(l, O{"contentBlockStart", O{"start", O{"toolUse", O{"toolUseId", use.Get("toolUseId"), "name", use.Get("name")}}, "contentBlockIndex", i}}, O{"contentBlockDelta", O{"delta", O{"toolUse", O{"input", compact(use.Get("input"))}}, "contentBlockIndex", i}})
			}
			s, _ := b.(O).Get("text").(string)
			for _, p := range pieces(s) {
				l = append(l, O{"contentBlockDelta", O{"delta", O{"text", p}, "contentBlockIndex", i}})
			}
			l = append(l, O{"contentBlockStop", O{"contentBlockIndex", i}})
		}
		return append(l, O{"messageStop", O{"stopReason", out.Get("stopReason")}}, O{"metadata", O{"usage", out.Get("usage"), "metrics", out.Get("metrics")}})
	}
	s, _ := Payload(out)
	in := parse([]byte(s))
	c := list(in["content"])
	if len(c) == 0 {
		return []O{{"chunk", O{"generation", in["generation"], "output", in["output"], "choices", in["choices"]}}}
	}
	return claudeEvents(in, pieces)
}

// claudeEvents are those of Anthropic's API.
func claudeEvents(in map[string]any, pieces func(string) []string) (l []O) {
	l = append(l, O{"message_start", O{"type", "message_start", "message", O{"model", in["model"], "id", in["id"], "type", "message", "role", "assistant", "content", A{}, "stop_reason", nil, "stop_sequence", nil, "usage", O{"input_tokens", field(in["usage"], "input_tokens"), "output_tokens", 1}}}})
	for i, b := range list(in["content"]) {
		add := func(kind, name string, v O) {
			l = append(l, O{kind, O{"type", kind, "index", i, name, v}})
		}
		if field(b, "type") == "tool_use" {
			add("content_block_start", "content_block", O{"type", "tool_use", "id", field(b, "id"), "name", field(b, "name"), "input", O{}})
			add("content_block_delta", "delta", O{"type", "input_json_delta", "partial_json", compact(field(b, "input"))})
		} else {
			add("content_block_start", "content_block", O{"type", "text", "text", ""})
			said, _ := field(b, "text").(string)
			for _, p := range pieces(said) {
				add("content_block_delta", "delta", O{"type", "text_delta", "text", p})
			}
		}
		l = append(l, O{"content_block_stop", O{"type", "content_block_stop", "index", i}})
	}
	return append(l, O{"message_delta", O{"type", "message_delta", "delta", O{"stop_reason", in["stop_reason"], "stop_sequence", nil}, "usage", O{"output_tokens", field(in["usage"], "output_tokens")}}}, O{"message_stop", O{"type", "message_stop"}})
}

// Stranger is what a service of Amazon's says to somebody without a key, or with one that nobody here knows, where the
// honeypot does not ask the real one.
func (v *Visitor) Stranger(host string, q *http.Request, body []byte) (Answer, bool) {
	service, bucket, ok := awsHost(strings.ToLower(host))
	if !ok {
		return Answer{}, false
	}
	path := q.URL.Path
	_, had := signed(q)
	if service == "s3" {
		if bucket == "" {
			bucket, path, _ = strings.Cut(strings.TrimPrefix(path, "/"), "/")
			path = "/" + path
		}
		f := fault(403, "AccessDenied", "Access Denied")
		if had {
			f = unknownKey(service)
		} else if bucket == "" {
			return Answer{Code: http.StatusTemporaryRedirect, Head: v.s3Head("Location: https://aws.amazon.com/s3/")}, true
		}
		return v.s3Fault(q, bucket, path, f), true
	}
	kind, c := protocol(service, q), Call{Service: service, Op: "Unknown"}
	switch {
	case had:
		return v.write(kind, c, nil, unknownKey(service)), true
	case kind == "query" && q.URL.Query().Get("Action") == "" && len(body) == 0:
		return Answer{Code: http.StatusFound, Head: []string{v.date(), "Location: https://aws.amazon.com/" + pick(service == "sts", "iam", service), "Content-Length: 0"}}, true
	case kind == "query" && service == "ec2":
		return v.write(kind, c, nil, fault(400, "MissingParameter", "The request must contain the parameter AWSAccessKeyId")), true
	case kind == "rest" || kind == "xml":
		return v.write(kind, c, nil, fault(403, "MissingAuthenticationTokenException", "Missing Authentication Token")), true
	}
	return v.write(kind, c, nil, fault(403, "MissingAuthenticationToken", "Request is missing Authentication Token")), true
}
