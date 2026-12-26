package accounts

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/story"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/world"
)

func machine(all bool) *identity.Machine {
	return identity.Named(identity.Seed("accounts-test"), "b300", netip.MustParseAddr("203.0.113.10"), testkit.Now.Add(-48*time.Hour), story.Options{AllBait: all})
}

// visitor is somebody who has made nothing yet, and the events of what they do.
func visitor(m *identity.Machine) (*Visitor, *[]event.Event) {
	kept, log := map[string][]byte{}, &[]event.Event{}
	return &Visitor{M: m, Now: testkit.Now, Src: "198.51.100.7",
		Load: func(k string, v any) { _ = json.Unmarshal(kept[k], v) },
		Save: func(k string, v any) { kept[k], _ = json.Marshal(v) },
		Log:  func(e event.Event) { *log = append(*log, e) },
		Keep: func(b []byte) string { return Digest(b) }}, log
}

func keys(m *identity.Machine) world.Keys {
	b := world.Bait(m)
	return world.Keys{ID: b.AWSID, Secret: b.AWSSecret}
}

// signed sends a request that is signed as the clients sign theirs.
func (v *Visitor) signed(k world.Keys, service, region, method, u, body string, head ...string) Answer {
	q := httptest.NewRequest(method, u, strings.NewReader(body))
	for i := 0; i < len(head); i += 2 {
		q.Header.Set(head[i], head[i+1])
	}
	when := v.Now.UTC().Format("20060102T150405Z")
	q.Header.Set("X-Amz-Date", when)
	q.Header.Set("X-Amz-Content-Sha256", Digest([]byte(body)))
	value := func(h string) string {
		if h == "host" {
			return q.Host
		}
		return q.Header.Get(h)
	}
	names := []string{"host", "x-amz-content-sha256", "x-amz-date"}
	sig := Sign(k.Secret, when, region, service, method, q.URL.EscapedPath(), q.URL.RawQuery, names, value, Digest([]byte(body)))
	q.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+k.ID+"/"+when[:8]+"/"+region+"/"+service+"/aws4_request, SignedHeaders="+strings.Join(names, ";")+", Signature="+sig)
	a, ok := v.HTTP(q.Host, q, []byte(body))
	if !ok {
		a, _ = v.Stranger(q.Host, q, []byte(body))
	}
	return a
}

func TestSignedRequests(t *testing.T) {
	m := machine(false)
	v, log := visitor(m)
	k, r, acc := keys(m), m.Region(), world.AWSAccount(m)
	bucket := world.CheckpointBucket(m)
	form := []string{"Content-Type", "application/x-www-form-urlencoded; charset=utf-8"}
	const who = "Action=GetCallerIdentity&Version=2011-06-15"
	sts := "https://sts." + r + ".amazonaws.com/"
	for _, c := range []struct {
		name string
		a    Answer
		code int
		has  string
	}{
		{"xml", v.signed(k, "sts", r, "POST", sts, who, form...), 200, "<Account>" + acc + "</Account>"},
		{"another secret", v.signed(world.Keys{ID: k.ID, Secret: "x"}, "sts", r, "POST", sts, who, form...), 403, "<Code>SignatureDoesNotMatch</Code>"},
		{"another's key", v.signed(world.Keys{ID: "AKIAIOSFODNN7EXAMPLE", Secret: "x"}, "sts", r, "POST", sts, who, form...), 403, "<Code>InvalidClientTokenId</Code>"},
		{"json", v.signed(k, "secretsmanager", r, "POST", "https://secretsmanager."+r+".amazonaws.com/", "{}", "X-Amz-Target", "secretsmanager.ListSecrets", "Content-Type", "application/x-amz-json-1.1"), 200, `"SecretList"`},
		{"forbidden", v.signed(k, "organizations", "us-east-1", "POST", "https://organizations.us-east-1.amazonaws.com/", "{}", "X-Amz-Target", "AWSOrganizationsV20161128.ListAccounts", "Content-Type", "application/x-amz-json-1.1"), 400, "AccessDeniedException"},
		{"buckets", v.signed(k, "s3", r, "GET", "https://s3."+r+".amazonaws.com/", ""), 200, "<Name>" + bucket + "</Name>"},
		{"put", v.signed(k, "s3", r, "PUT", "https://"+bucket+".s3."+r+".amazonaws.com/a%20b", "hello"), 200, ""},
		{"get", v.signed(k, "s3", r, "GET", "https://"+bucket+".s3."+r+".amazonaws.com/a%20b", ""), 200, "hello"},
		{"list", v.signed(k, "s3", r, "GET", "https://"+bucket+".s3."+r+".amazonaws.com/?list-type=2&prefix=a", ""), 200, "<Key>a b</Key>"},
		{"another's bucket", v.signed(k, "s3", r, "GET", "https://elsewhere.s3."+r+".amazonaws.com/?list-type=2", ""), 403, "<Code>AccessDenied</Code>"},
	} {
		if c.a.Code != c.code || !strings.Contains(string(c.a.Body), c.has) {
			t.Errorf("%s: %d %s", c.name, c.a.Code, c.a.Body)
		}
	}
	whose := map[any]int{}
	for _, e := range *log {
		whose[e.Data["whose"]]++
	}
	if whose["bait"] < 7 || whose["unknown"] != 1 {
		t.Errorf("whose the keys were: %v", whose)
	}
	other, _ := visitor(m)
	if a := other.signed(k, "s3", r, "GET", "https://"+bucket+".s3."+r+".amazonaws.com/a%20b", ""); a.Code != 404 {
		t.Errorf("another visitor finds what the first one put there: %d", a.Code)
	}
}

func TestAddressesForAWhile(t *testing.T) {
	m := machine(false)
	v, _ := visitor(m)
	host := world.CheckpointBucket(m) + ".s3." + m.Region() + ".amazonaws.com"
	v.signed(keys(m), "s3", m.Region(), "PUT", "https://"+host+"/x", "hello")
	u := Presign(keys(m), "GET", host, "/x", m.Region(), v.Now, 60)
	get := func(method, u string) (int, string) {
		a, _ := v.HTTP(host, httptest.NewRequest(method, u, nil), nil)
		return a.Code, string(a.Body)
	}
	if code, s := get("GET", u); code != 200 || s != "hello" {
		t.Errorf("%d %s", code, s)
	}
	if code, s := get("GET", strings.Replace(u, "/x?", "/y?", 1)); code != 403 || !strings.Contains(s, "SignatureDoesNotMatch") {
		t.Errorf("another path: %d %s", code, s)
	}
	v.Now = v.Now.Add(2 * time.Minute)
	if code, s := get("GET", u); code != 403 || !strings.Contains(s, "Request has expired") {
		t.Errorf("too late: %d %s", code, s)
	}
}

// Of whatever somebody makes there is an end.
func TestTheAccountIsNotEndless(t *testing.T) {
	m := machine(false)
	v, _ := visitor(m)
	var f *Fault
	n := 0
	for ; n < 3*most && f == nil; n++ {
		_, f = v.AWS(Call{Service: "iam", Op: "CreateUser", Region: "us-east-1", Keys: keys(m), In: map[string]any{"UserName": "u" + itoa(int64(n))}})
	}
	if f == nil || f.Code != "LimitExceeded" || n > most+1 {
		t.Errorf("%d users, %v", n, f)
	}
}

func TestMetadata(t *testing.T) {
	ask := func(m *identity.Machine, method, path string, head ...string) (Answer, bool) {
		q := httptest.NewRequest(method, "http://169.254.169.254"+path, nil)
		for i := 0; i < len(head); i += 2 {
			q.Header.Set(head[i], head[i+1])
		}
		return Metadata(m, testkit.Now, "169.254.169.254", q)
	}
	if _, ok := ask(machine(false), "GET", "/latest/meta-data/"); ok {
		t.Error("a server in a rack has metadata")
	}
	m := machine(true)
	const roles = "/latest/meta-data/iam/security-credentials/"
	role, _ := ask(m, "GET", roles)
	a, _ := ask(m, "GET", roles+string(role.Body))
	var k struct{ AccessKeyId, SecretAccessKey, Token string } //nolint:revive,staticcheck // as the service has it
	if err := json.Unmarshal(a.Body, &k); err != nil || world.NodeKeys(m).ID != k.AccessKeyId {
		t.Fatalf("the keys of the role: %s", a.Body)
	}
	v, _ := visitor(m)
	if _, f := v.AWS(Call{Service: "sts", Op: "GetCallerIdentity", Region: m.Region(), Keys: world.Keys{ID: k.AccessKeyId, Secret: k.SecretAccessKey, Token: k.Token}}); f != nil {
		t.Errorf("the keys of the role do not work: %v", f)
	}
	const ttl, token = "X-Aws-Ec2-Metadata-Token-Ttl-Seconds", "X-Aws-Ec2-Metadata-Token"
	s, _ := ask(m, "PUT", "/latest/api/token", ttl, "60")
	for _, c := range []struct {
		name   string
		method string
		path   string
		head   []string
		code   int
	}{
		{"with a token", "GET", "/latest/meta-data/instance-id", []string{token, string(s.Body)}, 200},
		{"with a wrong one", "GET", "/latest/meta-data/instance-id", []string{token, "x"}, 401},
		{"a token without an age", "PUT", "/latest/api/token", nil, 400},
		{"a token through a proxy", "PUT", "/latest/api/token", []string{ttl, "60", "X-Forwarded-For", "192.0.2.1"}, 403},
		{"what is not there", "GET", "/latest/meta-data/nothing", nil, 404},
	} {
		if a, _ := ask(m, c.method, c.path, c.head...); a.Code != c.code {
			t.Errorf("%s: %d, not %d", c.name, a.Code, c.code)
		}
	}
}

func TestOurs(t *testing.T) {
	m := machine(false)
	b := world.Bait(m)
	for _, c := range []struct {
		url, head, body string
		want            bool
	}{
		{"https://huggingface.co/api/whoami-v2", "Bearer " + b.HF, "", true},
		{"https://huggingface.co/api/whoami-v2", "Bearer hf_somebodyelses", "", false},
		{"https://example.com/?k=" + b.AWSID, "", "", true},
		{"https://example.com/", "", "found " + b.WandB, true},
		{"https://example.com/", "", "nothing", false},
	} {
		q := httptest.NewRequest(http.MethodGet, c.url, nil)
		q.Header.Set("Authorization", c.head)
		if got := Ours(m, q.URL, q.Header, []byte(c.body)); got != c.want {
			t.Errorf("%+v: %v", c, got)
		}
	}
}

// Of another's token the log has no more than tells it from the rest.
func TestAnothersTokenIsNotKept(t *testing.T) {
	v, log := visitor(machine(false))
	const token = "hf_AbCdEfGhIjKlMnOpQrStUvWxYz01234567"
	q := httptest.NewRequest(http.MethodGet, "https://huggingface.co/api/whoami-v2", nil)
	q.Header.Set("Authorization", "Bearer "+token)
	if _, ok := v.HTTP("huggingface.co", q, nil); ok {
		t.Error("another's token opens the pretend account")
	}
	v.Tried("huggingface", "whoami", token, "refused")
	b, _ := json.Marshal(*log)
	if len(*log) != 1 || strings.Contains(string(b), token) || !strings.Contains(string(b), "4567") {
		t.Errorf("%s", b)
	}
}

func TestGraphQL(t *testing.T) {
	data := O{"viewer", O{"login", "ada", "id", 7}, "list", A{O{"n", 1}, O{"n", 2}}}
	for _, c := range []struct{ ask, want string }{
		{"{viewer{login}}", `{"viewer":{"login":"ada"}}`},
		{"query Q($a: Int = 1) { me: viewer { ...F } } fragment F on User { id nothing }", `{"me":{"id":7,"nothing":null}}`},
		{`{ list(first: 2, by: {a: "}"}) { n } }`, `{"list":[{"n":1},{"n":2}]}`},
		{"{viewer{", ""}, {"", ""}, {"hello", ""}, {strings.Repeat("{a", 100), ""},
	} {
		out, ok := chosen(c.ask, data)
		if got := compact(out); ok != (c.want != "") || ok && got != c.want {
			t.Errorf("%s: %v %s", c.ask, ok, got)
		}
	}
}

func FuzzGraphQL(f *testing.F) {
	data := O{"a", O{"a", A{O{"a", 1, "b", 2}, O{"b", 3}}, "b", nil}}
	for _, s := range []string{"{a{a{b}}}", "query($x:[Int!]=[1]){a@skip(if:true){...F}}fragment F on X{a{...F}}", `{a(x:"\"")#c`, "fragment", "{...F}fragment F{...F ...F}"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		began := time.Now()
		out, _ := chosen(s, data)
		if n := len(compact(out)); n > 100*maxGraphOut {
			t.Errorf("%d bytes", n)
		}
		if d := time.Since(began); d > 5*time.Second {
			t.Errorf("it took %s", d)
		}
	})
}

// Nothing in what two installations say of themselves is the same.
func TestTwoAccountsDiffer(t *testing.T) {
	a := machine(false)
	b := identity.New(identity.Seed("another"), "b300", netip.MustParseAddr("203.0.113.10"), testkit.Now.Add(-48*time.Hour))
	id := regexp.MustCompile(`[0-9]{12}`)
	who := func(m *identity.Machine) string {
		v, _ := visitor(m)
		o, f := v.AWS(Call{Service: "sts", Op: "GetCallerIdentity", Region: m.Region(), Keys: keys(m)})
		if f != nil {
			t.Fatal(f)
		}
		return id.FindString(compact(o))
	}
	if x, y := who(a), who(b); x == "" || x == y {
		t.Errorf("%q and %q", x, y)
	}
}

// The administrator of an account that belongs to an organisation may do everything but what that keeps to itself, and what
// he looks for is there: the function that is listed has left a log, the report has the root of the account.
func TestTheAdministratorLooksRound(t *testing.T) {
	m := machine(false)
	v, _ := visitor(m)
	ask := func(service, op string, in map[string]any) O {
		t.Helper()
		o, f := v.AWS(Call{Service: service, Op: op, Region: m.Region(), Keys: keys(m), In: in})
		if f != nil {
			t.Fatalf("%s %s: %v", service, op, f)
		}
		return o
	}
	group := ask("logs", "DescribeLogGroups", nil).Get("logGroups").(A)[0].(O).Get("logGroupName")
	streams := ask("logs", "DescribeLogStreams", map[string]any{"LogGroupName": group}).Get("logStreams").(A)
	if len(streams) < 10 {
		t.Fatalf("%d streams", len(streams))
	}
	name := streams[3].(O).Get("logStreamName")
	l := ask("logs", "GetLogEvents", map[string]any{"LogGroupName": group, "LogStreamName": name}).Get("events").(A)
	all := ask("logs", "FilterLogEvents", map[string]any{"LogGroupName": group, "FilterPattern": `"REPORT RequestId"`}).Get("events").(A)
	if len(l) != 4 || len(all) != len(streams) || !strings.HasPrefix(all[3].(O).Get("message").(string), "REPORT RequestId: ") {
		t.Errorf("%d lines of a stream, %d reports of %d streams", len(l), len(all), len(streams))
	}
	for i := range all { // the numbers go up with the time
		if a, b := all[max(i-1, 0)].(O).Get("eventId").(string), all[i].(O).Get("eventId").(string); len(b) != 56 || a > b {
			t.Errorf("event %s after %s", b, a)
		}
	}
	if _, f := v.AWS(Call{Service: "logs", Op: "DescribeLogStreams", Region: m.Region(), Keys: keys(m), In: map[string]any{"LogGroupName": "/aws/lambda/none"}}); f == nil || f.Code != "ResourceNotFoundException" {
		t.Errorf("a group that is not there: %v", f)
	}
	for _, g := range groupNames(m) {
		if l := ask("iam", "ListGroupPolicies", map[string]any{"GroupName": g}).Get("PolicyNames").(A); len(l) > 0 {
			t.Errorf("%s has %v", g, l)
		}
	}
	org := ask("organizations", "DescribeOrganization", nil).Get("Organization").(O)
	if id := org.Get("MasterAccountId"); id == world.AWSAccount(m) || len(id.(string)) != 12 {
		t.Errorf("the organisation belongs to %v", id)
	}
	if _, f := v.AWS(Call{Service: "organizations", Op: "ListAccounts", Region: "us-east-1", Keys: keys(m)}); f == nil || f.Message != "You don't have permissions to access this resource." {
		t.Errorf("the accounts of the organisation: %v", f)
	}
	report, _ := base64.StdEncoding.DecodeString(ask("iam", "GetCredentialReport", nil).Get("Content").(string))
	rows := strings.Split(strings.TrimSpace(string(report)), "\n")
	if n := len(ask("iam", "ListUsers", nil).Get("Users").(A)); len(rows) != n+2 || !strings.HasPrefix(rows[1], "<root_account>,") {
		t.Errorf("%d users, and\n%s", n, report)
	}
	for _, r := range rows {
		if strings.Count(r, ",") != 21 {
			t.Errorf("%d columns: %s", strings.Count(r, ",")+1, r)
		}
	}
	if n := len(ask("ec2", "DescribeRegions", map[string]any{"AllRegions": true}).Get("Regions").(A)); n < 30 {
		t.Errorf("%d regions", n)
	}
	if _, f := v.AWS(Call{Service: "ec2", Op: "DescribeSnapshots", Region: m.Region(), Keys: keys(m), In: map[string]any{"SnapshotIds": []any{"snap-0123456789abcdef0"}}}); f == nil || f.Code != "InvalidSnapshot.NotFound" {
		t.Errorf("a snapshot of nobody's: %v", f)
	}
	ask("resourcegroupstaggingapi", "GetResources", nil)
	ask("sso-admin", "ListInstances", nil)
}
