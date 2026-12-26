package accounts

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/world"
)

// This file is Amazon's cloud: who a key belongs to, what he may do, and what is asked of it. An operation is a function
// from the parameters to the answer, both as the JSON of the command line has them. How they look on the wire is in
// wire.go.

// Call is an operation being asked for.
type Call struct {
	Service, Op, Region string
	In                  map[string]any // by the names of the API: {"UserName": "x"}
	Body                []byte         // of those that take one: an object, a prompt
	Size                int64          // of the body, where it is longer than what there is of it
	Keys                world.Keys     // that it is asked with
	Parts               int            // that a client sends the body in, where it is more than one

	found *Object // where to put what is read
}

// payload is the member of an answer that is the body of it, where that is not the answer itself.
const payload = "\x00payload"

// Fault is an error of an AWS service's.
type Fault struct {
	Code, Message string
	Status        int
}

func fault(status int, code, f string, a ...any) *Fault {
	return &Fault{code, fmt.Sprintf(f, a...), status}
}

// caller is who a key belongs to.
type caller struct {
	whose     Whose
	user      string // of an IAM user
	role      string // or a role, and the name of its session
	as        string
	id        string // AIDA…, or AROA…:session
	arn       string
	allowed   func(action string) bool
	temporary bool
}

// awsState is what a visitor changed in the account.
type awsState struct {
	Users     map[string]*madeUser `json:",omitempty"` // those he made, and what he did to the others
	Keys      []madeKey            `json:",omitempty"`
	Gone      []string             `json:",omitempty"` // "user/x", "key/AKIA…", "bucket/x", "object/x/y"
	Buckets   []madeBucket         `json:",omitempty"`
	Objects   map[string]madeObject
	Instances []madeInstance        `json:",omitempty"`
	Groups    []madeGroup           `json:",omitempty"`
	Pairs     []madePair            `json:",omitempty"`
	Kept      map[string]madeSecret `json:",omitempty"` // secrets and parameters, by "secret/x" and "parameter/x"
	Uploads   map[string]madeUpload `json:",omitempty"`
	Held      int                   // bytes of the objects
	N         int                   // a number for the next thing
}

type madeUser struct {
	At       time.Time
	Made     bool              // he is the visitor's own
	Policies []string          `json:",omitempty"` // the ARNs of those that were attached
	Inline   map[string]string `json:",omitempty"`
	Login    time.Time
	Groups   []string `json:",omitempty"`
}

type madeKey struct {
	ID, User string // or "role/x" for those of a session
	As       string `json:",omitempty"`
	At, Ends time.Time
	Off      bool `json:",omitempty"`
}

// most is how many of each thing a visitor may make.
const most = 40

func (v *Visitor) state() *awsState {
	s := &awsState{}
	v.Load("aws", s)
	if s.Users == nil {
		s.Users = map[string]*madeUser{}
	}
	if s.Objects == nil {
		s.Objects = map[string]madeObject{}
	}
	if s.Kept == nil {
		s.Kept = map[string]madeSecret{}
	}
	if s.Uploads == nil {
		s.Uploads = map[string]madeUpload{}
	}
	return s
}

func (v *Visitor) keep(s *awsState) { v.Save("aws", s) }

func (s *awsState) gone(what string) bool { return slices.Contains(s.Gone, what) }

func (s *awsState) drop(what string) {
	if len(s.Gone) < 400 && !s.gone(what) {
		s.Gone = append(s.Gone, what)
	}
}

func (s *awsState) back(what string) {
	s.Gone = slices.DeleteFunc(s.Gone, func(x string) bool { return x == what })
}

// ask is one operation on its way.
type ask struct {
	*Visitor
	Call
	who caller
	st  *awsState
	m   *identity.Machine
	acc string
}

// str is a parameter that is one value.
func (a *ask) str(k string) string {
	switch x := a.In[k].(type) {
	case string:
		return x
	case json.Number:
		return x.String()
	case bool:
		return strconv.FormatBool(x)
	case []any:
		if len(x) > 0 {
			s, _ := x[0].(string)
			return s
		}
	case map[string]any:
		b, _ := json.Marshal(x)
		return string(b)
	}
	return ""
}

func (a *ask) num(k string, or, least, top int) int {
	n, err := strconv.Atoi(a.str(k))
	if err != nil {
		n = or
	}
	return min(max(n, least), top)
}

// list is a parameter that is several. The command line calls InstanceIds what is InstanceId on the wire.
func (a *ask) list(k string) (l []string) {
	for _, x := range a.items(k) {
		switch s := x.(type) {
		case string:
			l = append(l, s)
		case json.Number:
			l = append(l, s.String())
		}
	}
	return l
}

func (a *ask) items(k string) []any {
	x := a.In[k]
	if x == nil {
		x = a.In[strings.TrimSuffix(k, "s")]
	}
	switch t := x.(type) {
	case []any:
		return t[:min(len(t), 1000)]
	case nil:
		return nil
	}
	return []any{x}
}

// field is a member of a parameter that has some, by either of the names it may have.
func field(x any, names ...string) any {
	m, _ := x.(map[string]any)
	for _, n := range names {
		if y, ok := m[n]; ok {
			return y
		}
	}
	return nil
}

func words(x any) (l []string) {
	switch t := x.(type) {
	case string:
		return []string{t}
	case []any:
		for _, y := range t {
			if s, ok := y.(string); ok {
				l = append(l, s)
			}
		}
	}
	return l
}

func (a *ask) arn(service, rest string) string {
	region := a.Region
	if service == "iam" || service == "s3" {
		region = ""
	}
	if service == "s3" {
		return "arn:aws:s3:::" + rest
	}
	return "arn:aws:" + service + ":" + region + ":" + a.acc + ":" + rest
}

// seed makes a number of n hexadecimal digits for something of the account's.
func (a *ask) hex(what string, n int) string { return hex(a.m, "aws/"+what, n) }

func (a *ask) next() string { // for something that this visitor makes
	a.st.N++
	return a.Src + "/" + strconv.Itoa(a.st.N) + "/" + strconv.FormatInt(a.Now.Unix(), 36)
}

// op is an operation: what the policies call the right to it, what it is done to, and how it is done.
type op struct {
	action string // where that is not the name of the operation
	on     func(a *ask) string
	do     func(a *ask) (O, *Fault)
}

var ops = map[string]op{}

// services are those that the account knows of, by the names that the command line has for them, and what they are
// called in policies and addresses.
var services = map[string]string{"s3api": "s3", "cognito-identity": "cognito-identity", "ce": "ce", "service-quotas": "servicequotas", "servicequotas": "servicequotas", "bedrock-runtime": "bedrock", "elbv2": "elasticloadbalancing", "elb": "elasticloadbalancing", "logs": "logs", "cloudwatch": "monitoring", "sesv2": "ses", "email": "ses", "opensearch": "es", "stepfunctions": "states", "resourcegroupstaggingapi": "tag", "tagging": "tag", "sso-admin": "sso", "configservice": "config", "accessanalyzer": "access-analyzer"}

// Alias is the name that a service has in policies.
func Alias(service string) string {
	if s := services[service]; s != "" {
		return s
	}
	return service
}

// AWS does what is asked for and records it. unsigned is for a call without a key.
func (v *Visitor) AWS(c Call) (O, *Fault) {
	if !goodRegion.MatchString(c.Region) { // which somebody made up, and which much is read out of below
		c.Region = "us-east-1"
	}
	a := &ask{Visitor: v, Call: c, st: v.state(), m: v.M, acc: world.AWSAccount(v.M)}
	a.Service = Alias(a.Service)
	name := a.Service + ":" + a.Op
	who, bad := a.caller()
	a.who = who
	var out O
	f := bad
	x, known := ops[name]
	action := name
	if x.action != "" {
		action = x.action
	}
	on := "*"
	if known && x.on != nil {
		on = x.on(a)
	}
	if f == nil {
		switch {
		case !known || !who.allowed(action):
			f = a.denied(action, on, !known && who.allowed(action))
		default:
			out, f = x.do(a)
		}
	}
	outcome := "ok"
	if f != nil {
		outcome = f.Code
	}
	more := []any{"region", c.Region}
	if on != "*" {
		more = append(more, "resource", on)
	}
	if who.arn != "" {
		more = append(more, "as", who.arn)
	}
	v.call("aws", name, c.Keys.ID, who.whose, outcome, more...)
	return out, f
}

// WhoseKey says whose an AWS key is, by its ID alone.
func WhoseKey(m *identity.Machine, id string) Whose {
	if id == "" {
		return Theirs
	}
	if id == world.Bait(m).AWSID || id == world.NodeKeys(m).ID && m.Story.AllBait() {
		return Bait
	}
	if _, ok := world.Known(m, id); ok {
		return Made
	}
	return Theirs
}

// SecretOf is the secret that goes with one of our keys.
func SecretOf(m *identity.Machine, id string) string {
	if b := world.Bait(m); id == b.AWSID {
		return b.AWSSecret
	}
	if k := world.NodeKeys(m); id == k.ID {
		return k.Secret
	}
	k, _ := world.Known(m, id)
	return k.Secret
}

// Unfit is what a service says to one of our keys that came with another's secret, or without the token that goes with it;
// nothing, for one that is as it was made and for one that is not ours.
func Unfit(m *identity.Machine, service string, k world.Keys) *Fault {
	switch {
	case WhoseKey(m, k.ID) == Theirs:
		return nil
	case SecretOf(m, k.ID) != k.Secret:
		return WrongSecret(service)
	case strings.HasPrefix(k.ID, "ASIA") && tokenOf(m, k.ID) != k.Token:
		return wrongToken(service)
	}
	return nil
}

func tokenOf(m *identity.Machine, id string) string {
	if n := world.NodeKeys(m); n.ID == id {
		return n.Token
	}
	k, _ := world.Known(m, id)
	return k.Token
}

func wrongToken(service string) *Fault {
	if service == "s3" {
		return fault(400, "InvalidToken", "The provided token is malformed or otherwise invalid.")
	}
	return unknownKey(service)
}

// caller finds who asks. The wrong secret is found out before: see Verify.
func (a *ask) caller() (c caller, f *Fault) {
	id := a.Keys.ID
	c.whose = WhoseKey(a.m, id)
	if c.whose == Theirs || !slices.Contains(a.regions(), a.Region) { // one that is not switched on knows nobody
		return c, unknownKey(a.Service)
	}
	switch id {
	case world.Bait(a.m).AWSID:
		if a.st.gone("key/" + id) {
			return c, unknownKey(a.Service)
		}
		return a.asUser(world.Staff(a.m)[2], c), nil
	case world.NodeKeys(a.m).ID:
		return a.asRole(world.NodeRole(a.m), InstanceID(a.m), c), nil
	}
	i := slices.IndexFunc(a.st.Keys, func(k madeKey) bool { return k.ID == id })
	if i < 0 || a.st.Keys[i].Off {
		return c, unknownKey(a.Service)
	}
	k := a.st.Keys[i]
	if id[:4] == "ASIA" {
		if a.Now.After(k.Ends) {
			return c, fault(pick(a.Service == "s3", 400, 403), pick(a.Service == "s3", "ExpiredToken", "ExpiredTokenException"), "%s", pick(a.Service == "s3", "The provided token has expired.", "The security token included in the request is expired"))
		}
		c.temporary = true
	}
	if role, ok := strings.CutPrefix(k.User, "role/"); ok {
		return a.asRole(role, k.As, c), nil
	}
	if _, ok := a.userAt(k.User); !ok {
		return c, unknownKey(a.Service)
	}
	return a.asUser(k.User, c), nil
}

// unknownKey is what each service says to a key that is nobody's.
func unknownKey(service string) *Fault {
	switch service {
	case "s3":
		return fault(403, "InvalidAccessKeyId", "The AWS Access Key Id you provided does not exist in our records.")
	case "ec2":
		return fault(401, "AuthFailure", "AWS was not able to validate the provided access credentials")
	case "sts", "iam", "ses", "sns", "rds", "monitoring", "cloudformation", "autoscaling", "elasticloadbalancing":
		return fault(403, "InvalidClientTokenId", "The security token included in the request is invalid.")
	}
	return fault(pick(service == "lambda" || service == "bedrock" || service == "eks", 403, 400), "UnrecognizedClientException", "The security token included in the request is invalid.")
}

// WrongSecret is what each service says to a request that was signed with another secret.
func WrongSecret(service string) *Fault {
	switch service {
	case "s3":
		return fault(403, "SignatureDoesNotMatch", "The request signature we calculated does not match the signature you provided. Check your key and signing method.")
	case "ec2":
		return fault(401, "AuthFailure", "AWS was not able to validate the provided access credentials")
	case "sts", "iam":
		return fault(403, "SignatureDoesNotMatch", "The request signature we calculated does not match the signature you provided. Check your AWS Secret Access Key and signing method. Consult the service documentation for details.")
	}
	return fault(pick(service == "lambda" || service == "bedrock", 403, 400), "InvalidSignatureException", "The request signature we calculated does not match the signature you provided. Check your AWS Secret Access Key and signing method. Consult the service documentation for details.")
}

func (a *ask) asUser(name string, c caller) caller {
	c.user, c.id, c.arn = name, iamID(a.m, "AIDA", name), "arn:aws:iam::"+a.acc+":user/"+name
	c.allowed = a.rights(name)
	return c
}

func (a *ask) asRole(name, session string, c caller) caller {
	c.role, c.as, c.id, c.temporary = name, session, iamID(a.m, "AROA", name)+":"+session, true
	c.arn = "arn:aws:sts::" + a.acc + ":assumed-role/" + name + "/" + session
	if name == world.NodeRole(a.m) {
		c.allowed = nodeMay
	} else {
		c.allowed = func(s string) bool { return strings.HasPrefix(s, "sts:") || reads(s) }
	}
	return c
}

// iamID is the number of a user, role, group or policy.
func iamID(m *identity.Machine, kind, name string) string {
	return kind + world.Token(m.Seed, "aws/id/"+kind+"/"+name, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 17)
}

func reads(action string) bool {
	_, op, _ := strings.Cut(action, ":")
	for _, p := range []string{"Get", "List", "Describe", "Head", "Batch"} {
		if strings.HasPrefix(op, p) {
			return true
		}
	}
	return false
}

// nodeMay is the policy of the instances: they read models, write checkpoints and are looked after by SSM.
func nodeMay(action string) bool {
	service, op, _ := strings.Cut(action, ":")
	switch service {
	case "sts":
		return true
	case "s3":
		return reads(action) || op == "PutObject"
	case "ssm", "ecr", "logs", "bedrock":
		return reads(action) || op == "InvokeModel" || op == "InvokeModelWithResponseStream"
	case "ec2":
		return strings.HasPrefix(op, "Describe")
	}
	return false
}

// managed are the policies of the organisation's users: that of the deployment user is far too much, as they are.
func (a *ask) policies(user string) (l []string) {
	s := world.Staff(a.m)
	const aws = "arn:aws:iam::aws:policy/"
	switch user {
	case s[0]:
		l = []string{aws + "AdministratorAccess"}
	case s[1]:
		l = []string{aws + "AmazonS3ReadOnlyAccess"}
	case s[2]:
		l = []string{aws + "PowerUserAccess", aws + "IAMReadOnlyAccess", "arn:aws:iam::" + a.acc + ":policy/" + ownPolicy(a.m)}
	}
	if u := a.st.Users[user]; u != nil {
		l = append(l, u.Policies...)
		l = slices.DeleteFunc(l, func(p string) bool { return a.st.gone("policy/" + user + "/" + p) })
	}
	slices.Sort(l)
	return slices.Compact(l)
}

// ownPolicy is the one that lets the deployment user make others, for the tests of theirs that want one.
func ownPolicy(m *identity.Machine) string {
	return m.Story.Short + "-" + m.Pick("aws/policy", "automation", "ci-users", "provisioning", "ephemeral-users", "bootstrap", "ci-iam")
}

const ownPolicyAllows = " CreateUser DeleteUser TagUser CreateAccessKey DeleteAccessKey UpdateAccessKey CreateLoginProfile UpdateLoginProfile DeleteLoginProfile AttachUserPolicy DetachUserPolicy PutUserPolicy DeleteUserPolicy AddUserToGroup RemoveUserFromGroup "

// rights gives what a user may do.
func (a *ask) rights(user string) func(action string) bool {
	l := a.policies(user)
	inline := map[string]string{}
	if u := a.st.Users[user]; u != nil {
		inline = u.Inline
		for _, g := range u.Groups {
			if g == groupNames(a.m)[0] {
				l = append(l, "/AdministratorAccess")
			}
		}
	}
	return func(action string) bool {
		service, op, _ := strings.Cut(action, ":")
		if action == "sts:GetCallerIdentity" || action == "sts:GetSessionToken" {
			return true
		}
		if service == "organizations" && op != "DescribeOrganization" {
			return false // the account belongs to another, which keeps these
		}
		for _, p := range l {
			switch name := p[strings.LastIndexByte(p, '/')+1:]; {
			case name == "AdministratorAccess":
				return true
			case name == "PowerUserAccess" && service != "iam", name == "ReadOnlyAccess" && reads(action), name == "IAMFullAccess" && service == "iam", name == "SecurityAudit" && reads(action) && service != "s3":
				return true
			case name == "IAMReadOnlyAccess" && service == "iam" && (reads(action) || strings.HasPrefix(op, "Simulate") || strings.HasPrefix(op, "Generate")):
				return true
			case name == ownPolicy(a.m) && service == "iam" && strings.Contains(ownPolicyAllows, " "+op+" "):
				return true
			case strings.HasPrefix(name, "Amazon"+strings.ToUpper(service)) && (strings.HasSuffix(name, "FullAccess") || reads(action)), service == "bedrock" && strings.HasPrefix(name, "AmazonBedrock"):
				return true
			}
		}
		for _, d := range inline {
			if strings.Contains(d, `"*"`) || strings.Contains(d, `"`+service+`:*"`) || strings.Contains(d, `"`+action+`"`) {
				return true
			}
		}
		return false
	}
}

// denied is a refusal, in the words of the service. by is for what no policy of the user's stands against: the
// organisation that the account belongs to lets nobody do it.
func (a *ask) denied(action, on string, by bool) *Fault {
	if a.Service == "organizations" { // the master account keeps its things to itself, whoever asks
		return fault(400, "AccessDeniedException", "You don't have permissions to access this resource.")
	}
	why := "because no identity-based policy allows the " + action + " action"
	if by {
		why = "with an explicit deny in a service control policy"
	}
	if on == "*" && (a.Service == "iam" || a.Service == "sts") {
		on = "arn:aws:iam::" + a.acc + ":*"
	}
	if b := a.str("Bucket"); on == "*" && a.Service == "s3" && b != "" {
		on = `"arn:aws:s3:::` + b + `"`
	}
	s := "User: " + a.who.arn + " is not authorized to perform: " + action + " on resource: " + on + " " + why
	switch a.Service {
	case "ec2":
		return fault(403, "UnauthorizedOperation", "You are not authorized to perform this operation. %s", s+pick(by, "", "."))
	case "s3", "iam", "sts", "ses", "sns", "rds", "monitoring", "cloudformation", "autoscaling", "elasticloadbalancing":
		return fault(403, "AccessDenied", "%s", s)
	}
	return fault(pick(a.Service == "lambda" || a.Service == "bedrock" || a.Service == "eks", 403, 400), "AccessDeniedException", "%s", s)
}

// stays records something that lets the visitor in later.
func (a *ask) stays(what string, more ...any) {
	d := map[string]any{"cloud": "aws", "action": a.Service + ":" + a.Op, "what": what, "key": a.Keys.ID}
	for i := 0; i+1 < len(more); i += 2 {
		d[more[i].(string)] = more[i+1]
	}
	a.Log(event.Event{Kind: Stays, Data: d})
}

// nothing are operations that find nothing, and the member that is empty then.
var nothing = map[string]string{
	"rds:DescribeDBInstances": "DBInstances", "rds:DescribeDBClusters": "DBClusters", "rds:DescribeDBSnapshots": "DBSnapshots", "dynamodb:ListTables": "TableNames", "eks:ListClusters": "clusters", "ecs:ListClusters": "clusterArns", "ecs:ListTaskDefinitions": "taskDefinitionArns",
	"sagemaker:ListNotebookInstances": "NotebookInstances", "sagemaker:ListEndpoints": "Endpoints", "sagemaker:ListTrainingJobs": "TrainingJobSummaries", "sagemaker:ListModels": "Models", "sns:ListTopics": "Topics", "sns:ListSubscriptions": "Subscriptions", "sqs:ListQueues": "QueueUrls",
	"guardduty:ListDetectors": "DetectorIds", "cloudformation:DescribeStacks": "Stacks", "cloudformation:ListStacks": "StackSummaries", "autoscaling:DescribeAutoScalingGroups": "AutoScalingGroups", "autoscaling:DescribeLaunchConfigurations": "LaunchConfigurations", "kms:ListAliases": "Aliases",
	"elasticloadbalancing:DescribeLoadBalancers": "LoadBalancers", "lightsail:GetInstances": "instances", "batch:DescribeComputeEnvironments": "computeEnvironments", "batch:DescribeJobQueues": "jobQueues", "elasticache:DescribeCacheClusters": "CacheClusters", "redshift:DescribeClusters": "Clusters",
	"route53:ListHostedZones": "HostedZones", "route53domains:ListDomains": "Domains", "cloudfront:ListDistributions": "DistributionList", "codebuild:ListProjects": "projects", "amplify:ListApps": "apps", "apprunner:ListServices": "ServiceSummaryList", "states:ListStateMachines": "stateMachines", "elasticbeanstalk:DescribeEnvironments": "Environments",
	"ec2:DescribeAddresses": "Addresses", "ec2:DescribeNatGateways": "NatGateways", "ec2:DescribeLaunchTemplates": "LaunchTemplates", "ec2:DescribeSpotInstanceRequests": "SpotInstanceRequests", "ec2:DescribeSpotFleetRequests": "SpotFleetRequestConfigs", "ec2:DescribeReservedInstances": "ReservedInstances",
	"ec2:DescribeVpcEndpoints": "VpcEndpoints", "ec2:DescribeVpcPeeringConnections": "VpcPeeringConnections", "ec2:DescribeVpnConnections": "VpnConnections", "ec2:DescribeCapacityReservations": "CapacityReservations", "ec2:DescribeTags": "Tags", "ec2:DescribeFlowLogs": "FlowLogs",
	"ses:ListIdentities": "Identities", "ses:ListEmailIdentities": "EmailIdentities", "ses:ListConfigurationSets": "ConfigurationSets", "bedrock:ListCustomModels": "modelSummaries", "bedrock:ListProvisionedModelThroughputs": "provisionedModelSummaries", "bedrock:ListGuardrails": "guardrails", "bedrock:ListImportedModels": "modelSummaries", "bedrock:ListMarketplaceModelEndpoints": "marketplaceModelEndpoints",
	"access-analyzer:ListAnalyzers": "analyzers", "config:DescribeConfigurationRecorders": "ConfigurationRecorders", "securityhub:DescribeHub": "", "transfer:ListServers": "Servers", "workmail:ListOrganizations": "OrganizationSummaries", "glue:GetDatabases": "DatabaseList", "sso:ListInstances": "Instances", "athena:ListWorkGroups": "WorkGroups",
}

func init() {
	for name, member := range nothing {
		if member == "" {
			continue
		}
		ops[name] = op{do: func(*ask) (O, *Fault) { return O{member, A{}}, nil }}
	}
}

// awsHost takes an address of Amazon's apart: the service, and the bucket where the name has one.
func awsHost(host string) (service, bucket string, ok bool) {
	name, ok := strings.CutSuffix(host, ".amazonaws.com")
	if !ok {
		if name, ok = strings.CutSuffix(host, ".api.aws"); !ok {
			return "", "", false
		}
	}
	l := strings.Split(name, ".")
	if i := slices.IndexFunc(l, func(s string) bool { return s == "s3" || strings.HasPrefix(s, "s3-") || s == "s3-accelerate" }); i >= 0 {
		return "s3", strings.Join(l[:i], "."), true
	}
	if len(l) > 3 || l[0] == "checkip" || l[0] == "compute" || strings.HasPrefix(l[0], "ec2-") {
		return "", "", false
	}
	if l[0] == "api" && len(l) > 1 {
		l = l[1:]
	}
	return Alias(l[0]), "", true
}

// Regions are those that an account has from the start.
var Regions = []string{"ap-south-1", "eu-north-1", "eu-west-3", "eu-west-2", "eu-west-1", "ap-northeast-3", "ap-northeast-2", "ap-northeast-1", "ca-central-1", "sa-east-1", "ap-southeast-1", "ap-southeast-2", "eu-central-1", "us-east-1", "us-east-2", "us-west-1", "us-west-2"}

// later are the other regions, which somebody has to switch on.
var later = []string{"af-south-1", "ap-east-1", "ap-east-2", "ap-south-2", "ap-southeast-3", "ap-southeast-4", "ap-southeast-5", "ap-southeast-6", "ap-southeast-7", "ca-west-1", "eu-central-2", "eu-south-1", "eu-south-2", "il-central-1", "me-central-1", "me-south-1", "mx-central-1"}

// regions are those that this account may use: the one that the organisation is in may be one of the later ones.
func (a *ask) regions() []string {
	if r := a.m.Region(); !slices.Contains(Regions, r) {
		return append(slices.Clone(Regions), r)
	}
	return Regions
}

var goodRegion = regexp.MustCompile(`^[a-z]{2}(-[a-z]{3,12}){1,3}-\d$`)

// Region finds the region in an address of Amazon's, or "".
func Region(host string) string {
	for _, l := range strings.Split(host, ".") {
		l = strings.TrimPrefix(l, "s3-")
		if f := strings.Split(l, "-"); len(f) >= 3 && len(f[0]) == 2 && len(f[len(f)-1]) == 1 {
			return l
		}
	}
	return ""
}
