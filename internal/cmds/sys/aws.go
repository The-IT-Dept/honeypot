package sys

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/accounts"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/jmes"
	"github.com/the-it-dept/honeypot/internal/jsonsize"
	aijson "github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world"
)

func init() { add(aws, "/usr/local/bin/aws") }

const awsUsage = "usage: aws [options] <command> <subcommand> [<subcommand> ...] [parameters]\nTo see help text, you can run:\n\n  aws help\n  aws <command> help\n  aws <command> <subcommand> help"

var (
	awsName = regexp.MustCompile(`^[a-z][a-z0-9-]{1,40}$`)
	awsVerb = regexp.MustCompile(`^(?:accept|activate|add|admin|allocate|assign|associate|assume|attach|authorize|batch|cancel|change|check|complete|confirm|converse|copy|count|create|deactivate|decode|decrypt|delete|deregister|describe|detach|disable|disassociate|enable|encrypt|execute|export|filter|generate|get|head|import|initiate|invoke|list|lookup|modify|publish|purge|put|query|reboot|receive|register|reject|release|remove|replace|request|reset|restore|resume|revoke|rotate|run|scan|schedule|search|select|send|set|sign|simulate|start|stop|subscribe|suspend|tag|terminate|test|transact|unassign|unsubscribe|untag|update|upload|validate|verify|wait|abort)(?:-|$)`)
)

// awsServices are the commands that there are, besides those that internal/accounts has operations for.
var awsServices = strings.Fields("accessanalyzer account acm amplify apigateway apigatewayv2 application-autoscaling apprunner appsync athena autoscaling backup batch bedrock bedrock-agent bedrock-agent-runtime bedrock-runtime budgets ce chime cloudformation cloudfront cloudhsmv2 cloudtrail cloudwatch codeartifact codebuild codecommit codedeploy codepipeline cognito-identity cognito-idp comprehend configservice configure connect datapipeline dax detective directconnect dlm dms docdb ds dynamodb dynamodbstreams ec2 ec2-instance-connect ecr ecr-public ecs efs eks elasticache elasticbeanstalk elb elbv2 emr es events firehose fms fsx gamelift glacier glue greengrass guardduty health iam imagebuilder inspector2 iot ivs kafka kendra kinesis kms lakeformation lambda lightsail logs macie2 marketplace-catalog mediaconvert memorydb mq neptune network-firewall opensearch organizations outposts personalize pinpoint polly pricing quicksight ram rds redshift rekognition resource-groups resourcegroupstaggingapi route53 route53domains route53resolver s3 s3api s3control sagemaker sagemaker-runtime scheduler secretsmanager securityhub serverlessrepo service-quotas servicecatalog servicediscovery ses sesv2 shield signin sns sqs ssm sso sso-admin sso-oidc stepfunctions storagegateway sts support swf synthetics textract transcribe transfer translate waf wafv2 workmail workspaces xray")

// awsCLI is one run of the command.
type awsCLI struct {
	ctx  context.Context
	p    *shell.Proc
	v    *accounts.Visitor
	opts map[string]string // --region and the like
	keys world.Keys
	at   string // the region
	told int    // operations that are in the log
	file string // that the next operation sends
}

func (c *awsCLI) failed(status int, f string, a ...any) int {
	warn(c.p, "\naws: [ERROR]: "+f, a...)
	return status
}

// awsOptions are those that every command takes. The value says whether something follows.
var awsOptions = map[string]bool{"--region": true, "--profile": true, "--endpoint-url": true, "--output": true, "--query": true, "--ca-bundle": true, "--color": true, "--cli-read-timeout": true, "--cli-connect-timeout": true, "--cli-binary-format": true, "--cli-error-format": true,
	"--debug": false, "--no-cli-pager": false, "--no-paginate": false, "--no-verify-ssl": false, "--no-sign-request": false, "--v2-debug": false, "--cli-auto-prompt": false, "--no-cli-auto-prompt": false}

// aws is the command line of Amazon's cloud, version 2.
func aws(ctx context.Context, p *shell.Proc) int {
	c := &awsCLI{ctx: ctx, p: p, opts: map[string]string{}, v: visits(p, "aws")}
	log := c.v.Log
	c.v.Log = func(e event.Event) { // of a directory of files the first few will do
		if e.Kind != accounts.Used || c.told < 25 {
			log(e)
		}
		if e.Kind == accounts.Used {
			c.told++
		}
	}
	var args []string
	for i := 0; i < len(p.Args); i++ {
		name, v, given := strings.Cut(p.Args[i], "=")
		follows, known := awsOptions[name]
		switch {
		case !known:
			args = append(args, p.Args[i])
			continue
		case follows && !given && i+1 < len(p.Args):
			i++
			v = p.Args[i]
		case follows && !given:
			return c.failed(252, "An error occurred (ParamValidation): argument %s: expected one argument\n%s", name, awsUsage)
		case !follows:
			v = "true"
		}
		c.opts[name] = clip(v, 4096)
	}
	set := settingsOf(p, c.opts["--profile"])
	if c.opts["--profile"]+p.Getenv("AWS_PROFILE") != "" && !set.there() && word1(args) != "configure" && word1(args) != "" {
		return c.failed(255, "The config profile (%s) could not be found", clip(set.profile, 200))
	}
	// value finds a setting: in the environment, or in the files of the profile.
	value := func(env, file, name string) (v, kind, at string) {
		for _, e := range strings.Fields(env) {
			if v = p.Getenv(e); v != "" {
				return v, "env", ""
			}
		}
		if v = set.get(file, name); v != "" {
			return v, pick(file == "config", "config-file", "shared-credentials-file"), pick(file == "config", "~/.aws/config", "")
		}
		return "", "None", "None"
	}
	id, idKind, _ := value("AWS_ACCESS_KEY_ID", "credentials", "aws_access_key_id")
	secret, secretKind, _ := value("AWS_SECRET_ACCESS_KEY", "credentials", "aws_secret_access_key")
	token, _, _ := value("AWS_SESSION_TOKEN AWS_SECURITY_TOKEN", "credentials", "aws_session_token")
	region, regionKind, regionAt := value("AWS_REGION AWS_DEFAULT_REGION", "config", "region")
	if r := c.opts["--region"]; r != "" {
		region, regionKind, regionAt = r, "manual", "--region"
	}
	if region == "" && p.Deps.Machine.Story.AllBait() { // the instance knows where it is
		region, regionKind = p.Deps.Machine.Region(), "imds"
	}
	if id == "" && p.Deps.Machine.Story.AllBait() { // those of the instance
		k := world.NodeKeys(p.Deps.Machine)
		id, secret, token, idKind, secretKind = k.ID, k.Secret, k.Token, "iam-role", "iam-role"
	}
	if c.opts["--output"] == "" {
		c.opts["--output"], _, _ = value("AWS_DEFAULT_OUTPUT", "config", "output")
	}
	c.keys, c.at = world.Keys{ID: clip(id, 256), Secret: secret, Token: token}, clip(region, 60)
	service, op := word1(args), word1(after1(args))
	switch {
	case slices.Contains(args, "--version"):
		say(p, "aws-cli/2.44.8 Python/3.14.10 Linux/%s exe/x86_64.ubuntu.24\n", p.Deps.Machine.Versions.Kernel)
		return 0
	case service == "":
		return c.failed(252, "An error occurred (ParamValidation): the following arguments are required: command\n%s", awsUsage)
	case service == "help" || op == "help" || slices.Contains(args, "help"):
		put(p, usage(p, "usage: aws [options] <command> <subcommand> [<subcommand> ...] [parameters]\n"))
		return 0
	case !awsName.MatchString(service) || !slices.Contains(awsServices, service):
		return c.failed(252, "An error occurred (ParamValidation): argument command: Found invalid choice '%s'\n\n%s", clip(service, 200), awsUsage)
	case service == "configure" && op == "list":
		hide := func(s string) string {
			if s == "" {
				return "<not set>"
			}
			return "****************" + s[max(0, len(s)-4):]
		}
		row := func(name, v, kind, at string) { say(p, "%-10s : %-24s : %-16s : %s\n", name, v, kind, at) }
		row("NAME", "VALUE", "TYPE", "LOCATION")
		profile := c.opts["--profile"]
		row("profile", pick(profile == "", "<not set>", profile), pick(profile == "", "None", "manual"), pick(profile == "", "None", "--profile"))
		row("access_key", hide(id), idKind, pick(id == "", "None", ""))
		row("secret_key", hide(secret), secretKind, pick(secret == "", "None", ""))
		row("region", pick(region == "", "<not set>", region), regionKind, regionAt)
		return 0
	case service == "configure":
		return set.configure(p, args[1:])
	case op == "":
		return c.failed(252, "An error occurred (ParamValidation): the following arguments are required: operation\n%s", awsUsage)
	case (id == "" || secret == "") && c.opts["--no-sign-request"] == "" && (service != "s3" || op != "presign" || id == ""):
		return c.failed(pick(service == "s3" && op != "ls", 1, 255), "%s", pick(service == "s3" && op != "ls" && op != "mb" && op != "rb", "fatal error: Unable to locate credentials", "An error occurred (NoCredentials): Unable to locate credentials. You can configure credentials by running \"aws login\"."))
	case region == "" && !slices.Contains([]string{"s3", "s3api", "iam", "sts", "ce", "route53", "cloudfront", "organizations"}, service):
		return c.failed(255, "An error occurred (NoRegion): You must specify a region. You can also configure your region by running \"aws configure\".")
	}
	if c.at == "" {
		c.at = "us-east-1"
	}
	if service == "s3" {
		return c.files(op, args[2:])
	}
	if service == "ecr" && op == "get-login-password" {
		out, st := c.do("ecr", "GetAuthorizationToken", nil, nil)
		if st != 0 {
			return st
		}
		b, _ := base64.StdEncoding.DecodeString(fmt.Sprint(out.Get("authorizationData").(accounts.A)[0].(accounts.O).Get("authorizationToken")))
		put(p, strings.TrimPrefix(string(b), "AWS:")+"\n")
		return 0
	}
	if service == "logs" && op == "tail" {
		return c.tail(args[2:])
	}
	if service == "ec2" && op == "wait" || op == "wait" {
		pause(ctx, p, 15*time.Second)
		return 0
	}
	if !awsVerb.MatchString(op) {
		return c.failed(252, "An error occurred (ParamValidation): argument operation: Found invalid choice '%s'\n\n%s", clip(op, 200), awsUsage)
	}
	in, loose, bad := c.parameters(service, args[2:])
	if bad != "" {
		return c.failed(252, "An error occurred (ParamValidation): %s", bad)
	}
	return c.operation(service, op, in, loose)
}

// awsSettings are the two files that aws keeps its settings in, for one profile.
type awsSettings struct {
	p       *shell.Proc
	profile string
}

func settingsOf(p *shell.Proc, profile string) awsSettings {
	if profile == "" {
		profile = p.Getenv("AWS_PROFILE")
	}
	return awsSettings{p, pick(profile == "", "default", clip(profile, 200))}
}

// file gives the lines of a file, and what the section of the profile is headed there.
func (s awsSettings) file(name string) (at string, l []string, head string) {
	at = s.p.Path(s.p.User.Home + "/.aws/" + name)
	if f := s.p.Getenv(pick(name == "config", "AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE")); f != "" {
		at = s.p.Path(f)
	}
	b, _ := s.p.FS.ReadFile(at)
	if t := strings.TrimRight(string(b[:min(len(b), 64<<10)]), "\n"); t != "" {
		l = strings.Split(t, "\n")
	}
	return at, l, "[" + pick(name == "config" && s.profile != "default", "profile ", "") + s.profile + "]"
}

// find gives the place of a setting in its section, and that of the section: -1 when there is none.
func (s awsSettings) find(l []string, head, name string) (at, section int) {
	at, section = -1, -1
	in := false
	for i, x := range l {
		if x = strings.TrimSpace(x); strings.HasPrefix(x, "[") {
			if in = x == head; in {
				section = i
			}
		} else if k, _, ok := strings.Cut(x, "="); ok && in && strings.TrimSpace(k) == name {
			at = i
		}
	}
	return at, section
}

func (s awsSettings) get(file, name string) string {
	_, l, head := s.file(file)
	if i, _ := s.find(l, head, name); i >= 0 {
		_, v, _ := strings.Cut(l[i], "=")
		return strings.TrimSpace(v)
	}
	return ""
}

func (s awsSettings) there() bool {
	for _, f := range []string{"config", "credentials"} {
		_, l, head := s.file(f)
		if _, i := s.find(l, head, ""); i >= 0 {
			return true
		}
	}
	return false
}

func (s awsSettings) set(name, v string) {
	at, l, head := s.file(awsFile(name))
	i, section := s.find(l, head, name)
	line := name + " = " + v
	if i >= 0 {
		l[i] = line
	} else if section >= 0 {
		for i = section + 1; i < len(l) && !strings.HasPrefix(l[i], "["); i++ { // it goes to the end of the section
		}
		l = slices.Insert(l, i, line)
	} else {
		l = append(l, head, line)
	}
	_ = s.p.FS.MkdirAll(path.Dir(at), 0o755)
	_ = s.p.FS.WriteFile(at, []byte(strings.Join(l, "\n")+"\n"), 0o600)
}

func awsFile(name string) string {
	return pick(slices.Contains([]string{"aws_access_key_id", "aws_secret_access_key", "aws_session_token"}, name), "credentials", "config")
}

// configure sets and reads the settings, which may be keys somebody brought.
func (s awsSettings) configure(p *shell.Proc, words []string) int {
	switch word1(words) {
	case "", "sso":
		for _, q := range [][2]string{{"AWS Access Key ID", "aws_access_key_id"}, {"AWS Secret Access Key", "aws_secret_access_key"}, {"Default region name", "region"}, {"Default output format", "output"}} {
			now := s.get(awsFile(q[1]), q[1])
			if awsFile(q[1]) == "credentials" && now != "" {
				now = "****************" + now[max(0, len(now)-4):]
			}
			put(p, q[0]+" ["+pick(now == "", "None", now)+"]: ")
			l, err := p.ReadLine()
			if l = clip(strings.TrimSpace(l), 512); l != "" {
				s.set(q[1], l)
			}
			if err != nil {
				return 0
			}
		}
	case "set", "get":
		if len(words) < pick(words[0] == "set", 3, 2) {
			warn(p, "\naws: [ERROR]: An error occurred (ParamValidation): the following arguments are required: %s", pick(words[0] == "get", "varname", pick(len(words) < 2, "varname, value", "value")))
			return 252
		}
		name := clip(words[1], 100)
		if f := strings.Split(name, "."); len(f) == 2 {
			s.profile, name = f[0], f[1]
		} else if len(f) == 3 && f[0] == "profile" {
			s.profile, name = f[1], f[2]
		}
		if words[0] == "set" {
			s.set(name, clip(words[2], 512))
			return 0
		}
		v := s.get(awsFile(name), name)
		if v == "" {
			return 1
		}
		put(p, v+"\n")
	case "list-profiles":
		var l []string
		for _, f := range []string{"credentials", "config"} {
			_, lines, _ := s.file(f)
			for _, x := range lines {
				if x = strings.TrimSpace(x); strings.HasPrefix(x, "[") && strings.HasSuffix(x, "]") {
					if x = strings.TrimPrefix(x[1:len(x)-1], "profile "); !slices.Contains(l, x) {
						l = append(l, x)
					}
				}
			}
		}
		for _, x := range l {
			put(p, x+"\n")
		}
	case "export-credentials":
		if s.get("credentials", "aws_access_key_id") == "" {
			warn(p, "\naws: [ERROR]: Unable to retrieve credentials: no credentials found")
			return 255
		}
		o := accounts.O{"Version", 1, "AccessKeyId", s.get("credentials", "aws_access_key_id"), "SecretAccessKey", s.get("credentials", "aws_secret_access_key")}
		put(p, aijson.Format{Comma: ",", Colon: ": ", Indent: "  ", End: "\n"}.JSON(o))
	}
	return 0
}

// host is where a service is.
func (c *awsCLI) host(service string) string {
	if e := c.opts["--endpoint-url"]; e != "" {
		if u, err := url.Parse(e); err == nil && u.Hostname() != "" {
			return u.Hostname()
		}
	}
	switch service {
	case "iam", "organizations", "route53", "cloudfront", "ce":
		return service + pick(service == "ce", ".us-east-1", "") + ".amazonaws.com"
	case "s3api":
		service = "s3"
	case "ses", "sesv2":
		service = "email"
	case "service-quotas":
		service = "servicequotas"
	case "cloudwatch":
		service = "monitoring"
	case "elb", "elbv2":
		service = "elasticloadbalancing"
	case "ecr":
		service = "api.ecr"
	case "resourcegroupstaggingapi":
		service = "tagging"
	case "sso-admin":
		service = "sso"
	case "stepfunctions":
		service = "states"
	case "configservice":
		service = "config"
	case "accessanalyzer":
		service = "access-analyzer"
	}
	return service + "." + c.at + ".amazonaws.com"
}

// ask puts an operation to the account, which is reached first like any other place. down is what the client says when it
// is not.
func (c *awsCLI) ask(call accounts.Call) (out accounts.O, f *accounts.Fault, down string) {
	base, file := c.opts["--endpoint-url"], c.file
	c.file = ""
	host := c.host(call.Service)
	if base == "" {
		base = "https://" + host
	}
	at := "/"
	if b, _ := call.In["Bucket"].(string); b != "" && accounts.Alias(call.Service) == "s3" {
		k, _ := call.In["Key"].(string)
		at = "/" + clip(b, 63) + "/" + (&url.URL{Path: clip(k, 300)}).EscapedPath()
	}
	if c.told == 0 {
		why := ""
		for range 3 { // it tries that often
			if why = far(c.ctx, c.p, "aws", base); why == "" || !pause(c.ctx, c.p, 400*time.Millisecond) {
				break
			}
		}
		if why != "" {
			c.told = 0
			return nil, nil, pick(strings.HasPrefix(why, "[Errno 110]"), "Connect timeout on", "Could not connect to the") + " endpoint URL: \"" + strings.TrimSuffix(base, "/") + at + "\""
		}
	}
	m := c.v.M
	call.Region, call.Keys = c.at, c.keys
	if u := c.store(); u != nil && accounts.Alias(call.Service) == "s3" {
		if file != "" {
			b, size, done, err := lend(c.ctx, c.p, file)
			if err != nil {
				return nil, &accounts.Fault{Message: "cancelled"}, ""
			}
			defer done()
			call.Body, call.Size = b, size
		}
		out, _, f, down = c.siteS3(u, call)
		return out, f, down
	}
	if c.opts["--endpoint-url"] != "" && !accounts.Hosts(host) { // another's, which has none of these
		return nil, &accounts.Fault{Code: "InvalidAccessKeyId", Message: "The Access Key Id you provided does not exist in our records.", Status: 403}, ""
	}
	if c.opts["--no-sign-request"] != "" {
		return nil, &accounts.Fault{Code: "AccessDenied", Message: "Access Denied", Status: 403}, ""
	}
	if f := accounts.Unfit(m, accounts.Alias(call.Service), c.keys); f != nil {
		c.told++
		return nil, f, ""
	}
	pause(c.ctx, c.p, time.Duration(60+len(call.Op)*3)*time.Millisecond)
	if file != "" {
		b, size, done, err := lend(c.ctx, c.p, file)
		if err != nil {
			return nil, &accounts.Fault{Message: "cancelled"}, ""
		}
		defer done()
		call.Body, call.Size = b, size
	}
	out, f = c.v.AWS(call)
	return out, f, ""
}

// do is ask for an operation whose failure ends the command.
func (c *awsCLI) do(service, op string, in map[string]any, body []byte) (accounts.O, int) {
	if in == nil {
		in = map[string]any{}
	}
	out, f, down := c.ask(accounts.Call{Service: service, Op: op, In: in, Body: body})
	if down != "" {
		return nil, c.failed(255, "%s", down)
	}
	if f != nil {
		return nil, c.failed(254, "An error occurred (%s) when calling the %s operation: %s", f.Code, op, f.Message)
	}
	return out, 0
}

// awsNeeds are the parameters that an operation is nothing without.
var awsNeeds = map[string]string{"iam create-user": "user-name", "iam delete-user": "user-name", "iam attach-user-policy": "user-name policy-arn", "iam put-user-policy": "user-name policy-name policy-document", "iam create-login-profile": "user-name", "iam get-role": "role-name", "iam get-policy": "policy-arn", "iam get-policy-version": "policy-arn version-id", "iam list-attached-user-policies": "user-name", "iam list-user-policies": "user-name", "iam list-groups-for-user": "user-name", "iam simulate-principal-policy": "policy-source-arn action-names", "sts assume-role": "role-arn role-session-name", "sts get-federation-token": "name",
	"s3api list-objects-v2": "bucket", "s3api list-objects": "bucket", "s3api get-object": "bucket key", "s3api put-object": "bucket key", "s3api head-object": "bucket key", "s3api delete-object": "bucket key", "s3api create-bucket": "bucket", "s3api get-bucket-location": "bucket", "s3api get-bucket-acl": "bucket", "s3api get-bucket-policy": "bucket", "s3api head-bucket": "bucket",
	"secretsmanager get-secret-value": "secret-id", "secretsmanager describe-secret": "secret-id", "ssm get-parameter": "name", "ssm get-parameters-by-path": "path", "ssm get-parameters": "names", "lambda get-function": "function-name", "ec2 create-key-pair": "key-name", "ec2 import-key-pair": "key-name", "ec2 create-security-group": "group-name description", "ec2 terminate-instances": "instance-ids", "ec2 start-instances": "instance-ids", "ec2 stop-instances": "instance-ids", "bedrock-runtime converse": "model-id", "bedrock-runtime invoke-model": "model-id", "service-quotas list-service-quotas": "service-code", "service-quotas get-service-quota": "service-code quota-code"}

// parameters reads the options of an operation: file:// is what is in the file, and what looks like JSON is.
func (c *awsCLI) parameters(service string, args []string) (in map[string]any, loose []string, bad string) {
	in = map[string]any{}
	for i := 0; i < len(args); i++ {
		name, ok := strings.CutPrefix(args[i], "--")
		if !ok {
			loose = append(loose, args[i])
			continue
		}
		name, one, given := strings.Cut(name, "=")
		var l []any
		read := func(s string) bool {
			for _, f := range []string{"file://", "fileb://"} {
				if at, ok := strings.CutPrefix(s, f); ok {
					b, err := c.p.FS.ReadFile(c.p.Path(at))
					if err != nil {
						bad = fmt.Sprintf("Error parsing parameter '--%s': Unable to load paramfile %s: [Errno 2] No such file or directory: '%s'", name, s, at)
						return false
					}
					s = string(b[:min(len(b), maxSent)])
				}
			}
			l = append(l, shorthand(name, s))
			return true
		}
		if given && !read(one) {
			return in, nil, bad
		}
		for !given && i+1 < len(args) && !strings.HasPrefix(args[i+1], "--") {
			if len(l) == 1 && single(name) {
				break
			}
			i++
			if !read(args[i]) {
				return in, nil, bad
			}
		}
		k := pascal(name)
		if s := accounts.Alias(service); s == "bedrock" || s == "eks" {
			k = strings.ToLower(k[:min(1, len(k))]) + k[min(1, len(k)):]
		}
		switch {
		case len(l) == 0 && strings.HasPrefix(name, "no-"):
			in[pascal(name[3:])] = "false"
		case len(l) == 0:
			in[k] = "true"
		case len(l) == 1:
			in[k] = l[0]
		default:
			in[k] = l
		}
	}
	if s, ok := in["CliInputJson"].(map[string]any); ok {
		maps.Copy(in, s)
	}
	return in, loose, ""
}

// single reports whether an option takes one value, so that what stands behind that is for the command.
func single(name string) bool {
	return !strings.HasSuffix(name, "s") || strings.HasSuffix(name, "ss") || strings.HasSuffix(name, "-keys") || strings.HasSuffix(name, "-items") || name == "duration-seconds"
}

// pascal makes InstanceIds of instance-ids.
func pascal(s string) (out string) {
	for w := range strings.SplitSeq(clip(s, 80), "-") {
		if w != "" {
			out += strings.ToUpper(w[:1]) + w[1:]
		}
	}
	return out
}

// shorthand reads JSON, or Name=x,Values=a,b as it stands for it, for the options that take more than a word.
func shorthand(name, s string) any {
	if t := strings.TrimSpace(s); strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[") {
		var x any
		d := json.NewDecoder(strings.NewReader(t))
		d.UseNumber()
		if n := jsonsize.Of([]byte(t), 0); n.Values <= jsonsize.MaxValues && n.Depth <= jsonsize.MaxDepth && d.Decode(&x) == nil && name != "policy-document" && name != "assume-role-policy-document" && name != "body" && name != "secret-string" && name != "user-data" && name != "payload" && name != "value" {
			return x
		}
	}
	if !slices.Contains([]string{"filters", "filter", "tags", "tag-specifications", "instance-market-options", "inference-config", "launch-specification", "launch-template", "parameters", "time-period", "environment", "code", "ip-permissions", "messages", "system", "delete", "parameter-filters"}, name) || !strings.Contains(s, "=") {
		return s
	}
	i := 0
	x := shortObject(s, &i, 0)
	return x
}

// shortObject reads name=value pairs up to the end or a closing bracket. A value without a name belongs to the list of the
// one before.
func shortObject(s string, i *int, depth int) map[string]any {
	o := map[string]any{}
	last := ""
	for *i < len(s) && s[*i] != '}' && depth < 8 {
		from := *i
		for *i < len(s) && strings.IndexByte("=,}", s[*i]) < 0 {
			*i++
		}
		if *i < len(s) && s[*i] == '=' {
			last = s[from:*i]
			*i++
			o[last] = shortValue(s, i, depth+1)
		} else if w := s[from:*i]; last != "" && w != "" {
			switch t := o[last].(type) {
			case []any:
				o[last] = append(t, w)
			default:
				o[last] = []any{t, w}
			}
		}
		if *i < len(s) && s[*i] == ',' {
			*i++
		} else if from == *i {
			break
		}
	}
	return o
}

func shortValue(s string, i *int, depth int) any {
	if *i >= len(s) {
		return ""
	}
	switch s[*i] {
	case '{':
		*i++
		o := shortObject(s, i, depth)
		if *i < len(s) {
			*i++
		}
		return o
	case '[':
		*i++
		l := []any{}
		for *i < len(s) && s[*i] != ']' && depth < 8 {
			from := *i
			l = append(l, shortValue(s, i, depth+1))
			if *i < len(s) && s[*i] == ',' {
				*i++
			} else if *i == from {
				break
			}
		}
		if *i < len(s) {
			*i++
		}
		return l
	case '\'', '"':
		q := s[*i]
		if end := strings.IndexByte(s[*i+1:], q); end >= 0 {
			v := s[*i+1 : *i+1+end]
			*i += end + 2
			return v
		}
	}
	from := *i
	for *i < len(s) && strings.IndexByte(",}]", s[*i]) < 0 {
		*i++
	}
	return s[from:*i]
}

// operation runs one of the services' own operations and shows the answer.
func (c *awsCLI) operation(service, name string, in map[string]any, loose []string) int {
	p := c.p
	var missing []string
	for _, n := range strings.Fields(awsNeeds[service+" "+name]) {
		k := pascal(n)
		if service == "bedrock-runtime" {
			k = "modelId"
		}
		if in[k] == nil {
			missing = append(missing, "--"+n)
		}
	}
	if len(missing) > 0 {
		return c.failed(252, "An error occurred (ParamValidation): the following arguments are required: %s\n%s", strings.Join(missing, ", "), awsUsage)
	}
	op := strings.ReplaceAll(pascal(name), "Db", "DB")
	if service == "bedrock-runtime" && (op == "InvokeModelWithResponseStream" || op == "ConverseStream") { // it has no command for these
		return c.failed(252, "An error occurred (ParamValidation): argument operation: Found invalid choice '%s'\n\n%s", name, awsUsage)
	}
	call := accounts.Call{Service: service, Op: op, In: in}
	text := func(k string) string { s, _ := in[k].(string); return s }
	file := "" // where the body of the answer goes
	switch service + " " + op {
	case "bedrock-runtime InvokeModel":
		call.Body = []byte(text("body"))
		if c.opts["--cli-binary-format"] != "raw-in-base64-out" {
			b, err := base64.StdEncoding.DecodeString(text("body"))
			if err != nil {
				return c.failed(252, "An error occurred (ParamValidation): Invalid base64: \"%s\"", clip(text("body"), 2000))
			}
			call.Body = b
		}
		file = word1(loose)
	case "s3api PutObject", "s3api UploadPart":
		if f := text("Body"); f != "" {
			if _, err := p.FS.Open(p.Path(f)); err != nil {
				return c.failed(252, "An error occurred (ParamValidation): Error parsing parameter '--body': Blob values must be a path to a file.")
			}
			c.file = p.Path(f)
		}
	case "s3api GetObject", "lambda Invoke":
		if file = word1(loose); file == "" {
			return c.failed(252, "An error occurred (ParamValidation): the following arguments are required: outfile\n%s", awsUsage)
		}
	case "lambda CreateFunction":
		if z := text("ZipFile"); z != "" {
			in["Code"] = map[string]any{"ZipFile": base64.StdEncoding.EncodeToString([]byte(z))}
		}
	}
	if service == "s3api" && op == "GetObject" {
		return c.getObject(call, file)
	}
	most, from, bad := awsPage(in)
	if bad != "" {
		return c.failed(252, "An error occurred (ParamValidation): %s", bad)
	}
	out, f, down := c.ask(call)
	if down != "" {
		return c.failed(255, "%s", down)
	}
	if f != nil {
		return c.failed(254, "An error occurred (%s) when calling the %s operation: %s", f.Code, op, f.Message)
	}
	if most > 0 || from > 0 {
		out = awsCut(out, accounts.Alias(service), most, from)
	}
	if body, ok := accounts.Payload(out); ok {
		if file == "" {
			return c.failed(252, "An error occurred (ParamValidation): the following arguments are required: outfile\n%s", awsUsage)
		}
		if err := save(p, file, []byte(body)); err != nil {
			return c.failed(255, "[Errno 2] No such file or directory: '%s'", clip(file, 300))
		}
		out = accounts.Without(out)
	}
	return c.show(op, accounts.ForClient(out))
}

var awsSince = regexp.MustCompile(`^(\d{1,6})([smhdw])$`)

// tail is what the client makes of FilterLogEvents. What it would follow, it says once: nothing comes while it waits.
func (c *awsCLI) tail(args []string) int {
	in, loose, bad := c.parameters("logs", args)
	if bad != "" {
		return c.failed(252, "An error occurred (ParamValidation): %s", bad)
	}
	if len(loose) == 0 {
		return c.failed(252, "An error occurred (ParamValidation): the following arguments are required: group_name\n%s", awsUsage)
	}
	now := c.p.Now()
	when := func(k, or string) string {
		v, _ := in[k].(string)
		if v = cmp.Or(v, or); v == "" {
			return ""
		}
		at, err := time.Parse(time.RFC3339, v)
		if m := awsSince.FindStringSubmatch(v); m != nil {
			n, _ := strconv.Atoi(m[1])
			at = now.Add(-time.Duration(n) * map[string]time.Duration{"s": time.Second, "m": time.Minute, "h": time.Hour, "d": 24 * time.Hour, "w": 7 * 24 * time.Hour}[m[2]])
		} else if err != nil {
			return ""
		}
		return strconv.FormatInt(at.UnixMilli(), 10)
	}
	call := map[string]any{"LogGroupName": loose[0]}
	for k, v := range map[string]any{"StartTime": when("Since", "10m"), "LogStreamNames": in["LogStreamNames"], "LogStreamNamePrefix": in["LogStreamNamePrefix"], "FilterPattern": in["FilterPattern"]} {
		if v != nil && v != "" {
			call[k] = v
		}
	}
	out, st := c.do("logs", "FilterLogEvents", call, nil)
	if st != 0 {
		return st
	}
	l, _ := out.Get("events").(accounts.A)
	for _, x := range l {
		o, _ := x.(accounts.O)
		at, _ := o.Get("timestamp").(int64)
		text := fmt.Sprintln(strings.TrimSuffix(fmt.Sprint(o.Get("message")), "\n"))
		if t := time.UnixMilli(at).UTC(); in["Format"] == "short" {
			text = t.Format("2006-01-02T15:04:05 ") + text
		} else {
			text = t.Format("2006-01-02T15:04:05.000000+00:00 ") + fmt.Sprint(o.Get("logStreamName")) + " " + text
		}
		put(c.p, text)
	}
	return 0
}

// awsPage takes out what the client itself does with a long list: how many of it to show, and from where on.
func awsPage(in map[string]any) (most, from int, bad string) {
	for _, k := range []string{"MaxItems", "PageSize"} {
		s, given := in[k].(string)
		if !given {
			continue
		}
		n, err := strconv.Atoi(s)
		if err != nil {
			return 0, 0, "argument --" + pick(k == "MaxItems", "max-items", "page-size") + ": invalid int value: '" + clip(s, 100) + "'"
		}
		if delete(in, k); k == "MaxItems" {
			most = n
		}
	}
	if s, given := in["StartingToken"].(string); given {
		delete(in, "StartingToken")
		b, err := base64.StdEncoding.DecodeString(s)
		var at struct {
			From int `json:"boto_truncate_amount"`
		}
		if err != nil || json.Unmarshal(b, &at) != nil || at.From < 0 {
			return 0, 0, "Bad starting token: " + clip(s, 300)
		}
		from = at.From
	}
	return most, from, ""
}

// awsCut shows a part of the first list in an answer, with a token for the rest of it.
func awsCut(out accounts.O, service string, most, from int) accounts.O {
	for i := 1; i < len(out); i += 2 {
		l, ok := out[i].(accounts.A)
		if !ok {
			continue
		}
		out = slices.Clone(out)
		l = l[min(from, len(l)):]
		if most > 0 && len(l) > most {
			l = l[:most]
			key := "NextToken"
			switch service {
			case "iam":
				key = "Marker"
			case "s3":
				key = "ContinuationToken"
			case "logs", "ecs", "eks", "lambda":
				key = pick(service == "lambda", "Marker", "nextToken")
			}
			out = append(out, "NextToken", base64.StdEncoding.EncodeToString([]byte(`{"`+key+`": null, "boto_truncate_amount": `+strconv.Itoa(from+most)+`}`)))
		}
		out[i] = l
		break
	}
	return out
}

func (c *awsCLI) getObject(call accounts.Call, file string) int {
	if _, f, down := c.ask(accounts.Call{Service: "s3", Op: "HeadObject", In: maps.Clone(call.In)}); down != "" {
		return c.failed(255, "%s", down)
	} else if f != nil && f.Status != 404 {
		return c.failed(254, "An error occurred (AccessDenied) when calling the GetObject operation: Access Denied")
	}
	call.Region, call.Keys = c.at, c.keys
	o, f := c.get(call)
	if f != nil {
		return c.failed(254, "An error occurred (%s) when calling the GetObject operation: %s", f.Code, f.Message)
	}
	if err := keepSized(c.p, file, o.Head(), o.Size); err != nil {
		return c.failed(255, "%s", errnoOf(err, file))
	}
	return c.show("GetObject", accounts.ForClient(o.Meta()))
}

// show writes an answer in the form that was asked for.
func (c *awsCLI) show(op string, out accounts.O) int {
	var v any = out
	if q := c.opts["--query"]; q != "" {
		x, err := jmes.Query(q, out)
		if err != nil {
			return c.failed(252, "An error occurred (ParamValidation): Bad value for --query %s: %s", clip(q, 300), "invalid token")
		}
		v = x
	} else if len(out) == 0 {
		return 0
	}
	switch c.opts["--output"] {
	case "", "json":
		s, err := (aijson.Format{Comma: ",", Colon: ": ", Indent: "    ", End: "\n"}).Text(c.ctx, v)
		if err != nil {
			return 255
		}
		put(c.p, s)
	case "yaml", "yaml-stream":
		put(c.p, yamlText(v, "", false))
	case "text":
		var b strings.Builder
		textOut(&b, "", v)
		put(c.p, b.String())
	case "table":
		cols := 80
		if c.p.IsTTY(1) {
			cols, _ = c.p.Size()
		}
		put(c.p, tableOut(op, v, max(cols, 40)))
	case "off", "none":
	default:
		return c.failed(252, "An error occurred (ParamValidation): argument --output: Found invalid choice '%s'\n\n%s", clip(c.opts["--output"], 100), awsUsage)
	}
	return 0
}
