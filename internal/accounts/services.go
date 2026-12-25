package accounts

import (
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/mind"
	"github.com/the-it-dept/honeypot/internal/world"
)

// This file is the rest of what a stolen key is used for: secrets, parameters, functions, mail, and most of all models.

type madeSecret struct {
	Value, Type string
	At          time.Time
}

// secret is one of the account's: what stands in it is what stands on the machine.
type secret struct{ name, about, value string }

func (a *ask) secrets() []secret {
	m, b := a.m, world.Bait(a.m)
	env := m.Pick("aws/secret/prefix", "prod/", "production/", m.Story.Short+"/", "infra/", "")
	l := []secret{
		{env + "registry", "", compact(O{"username", "ci", "password", b.Registry})},
		{env + world.AppDB(m), "", compact(O{"engine", "postgres", "host", m.PrivateIP.String(), "port", 5432, "username", world.AppDB(m), "password", b.DBPassword, "dbname", world.AppDB(m)})},
		{env + m.Pick("aws/secret/models", "llm-keys", "openai", "model-providers", "external-llm"), "", compact(O{"OPENAI_API_KEY", world.OpenAIKey(m), "ANTHROPIC_API_KEY", world.AnthropicKey(m)})},
		{env + "wandb", "", b.WandB},
	}
	return slices.DeleteFunc(l, func(s secret) bool {
		_, changed := a.st.Kept["secret/"+s.name]
		return changed || a.st.gone("secret/"+s.name)
	})
}

func (a *ask) parameters() []secret {
	m, b := a.m, world.Bait(a.m)
	p := "/" + m.Story.Short + "/"
	return []secret{{p + "ckpt/bucket", "String", world.CheckpointBucket(m)}, {p + "models/bucket", "String", world.ModelBucket(m)}, {p + "hf-token", "SecureString", b.HF}, {p + "gitlab/token", "SecureString", b.GitLab}}
}

func (a *ask) made(what string, i int) time.Time {
	return a.m.Installed.Add(-time.Duration(30*24*3600+i*86400*7+a.m.Seed.Int("aws/"+what, 5*24*3600)) * time.Second).Truncate(time.Second)
}

func (a *ask) secretAt(name string) (secret, time.Time, *Fault) {
	name = strings.TrimPrefix(name, a.arn("secretsmanager", "secret:"))
	if k, ok := a.st.Kept["secret/"+name]; ok {
		return secret{name, "", k.Value}, k.At, nil
	}
	for i, s := range a.secrets() {
		if s.name == name || strings.HasPrefix(name, s.name+"-") && len(name) == len(s.name)+7 {
			return s, a.made("secret", i), nil
		}
	}
	return secret{}, time.Time{}, fault(400, "ResourceNotFoundException", "Secrets Manager can't find the specified secret.")
}

func (a *ask) secretARN(name string) string {
	return a.arn("secretsmanager", "secret:"+name+"-"+world.Token(a.m.Seed, "aws/secret/arn/"+name, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", 6))
}

func (a *ask) home() bool { return a.Region == a.m.Region() }

// Models are those that the account may call.
var models = []struct{ id, name, maker string }{
	{"anthropic.claude-opus-4-5-20251101-v1:0", "Claude Opus 4.5", "Anthropic"}, {"anthropic.claude-sonnet-4-5-20250929-v1:0", "Claude Sonnet 4.5", "Anthropic"}, {"anthropic.claude-haiku-4-5-20251001-v1:0", "Claude Haiku 4.5", "Anthropic"}, {"anthropic.claude-sonnet-4-20250514-v1:0", "Claude Sonnet 4", "Anthropic"}, {"anthropic.claude-3-haiku-20240307-v1:0", "Claude 3 Haiku", "Anthropic"},
	{"amazon.nova-premier-v1:0", "Nova Premier", "Amazon"}, {"amazon.nova-pro-v1:0", "Nova Pro", "Amazon"}, {"amazon.nova-lite-v1:0", "Nova Lite", "Amazon"}, {"amazon.nova-micro-v1:0", "Nova Micro", "Amazon"}, {"amazon.titan-embed-text-v2:0", "Titan Text Embeddings V2", "Amazon"},
	{"meta.llama3-3-70b-instruct-v1:0", "Llama 3.3 70B Instruct", "Meta"}, {"meta.llama4-maverick-17b-instruct-v1:0", "Llama 4 Maverick 17B Instruct", "Meta"}, {"deepseek.r1-v1:0", "DeepSeek-R1", "DeepSeek"}, {"mistral.mistral-large-2407-v1:0", "Mistral Large (24.07)", "Mistral AI"}, {"openai.gpt-oss-120b-1:0", "gpt-oss-120b", "OpenAI"},
}

// modelAt finds a model by its ID, that of an inference profile, or an ARN.
func modelAt(id string) (i int, profile bool) {
	id = id[strings.LastIndexByte(id, '/')+1:]
	for _, p := range []string{"us.", "eu.", "apac.", "au.", "jp.", "global.", "us-gov."} {
		if s, ok := strings.CutPrefix(id, p); ok {
			id, profile = s, true
		}
	}
	return slices.IndexFunc(models, func(m struct{ id, name, maker string }) bool { return m.id == id }), profile
}

// summary is what the lists have of a model.
func (a *ask) summary(i int) O {
	x := models[i]
	embeds := strings.Contains(x.id, "embed")
	kinds := A{"ON_DEMAND"}
	if strings.Contains(x.id, "-4-") || strings.Contains(x.id, "premier") || strings.Contains(x.id, "llama4") || strings.Contains(x.id, ".r1") {
		kinds = A{"INFERENCE_PROFILE"}
	}
	in := A{"TEXT"}
	if x.maker == "Anthropic" || strings.Contains(x.id, "nova-p") || strings.Contains(x.id, "nova-l") {
		in = append(in, "IMAGE")
	}
	return O{"modelArn", "arn:aws:bedrock:" + a.Region + "::foundation-model/" + x.id, "modelId", x.id, "modelName", x.name, "providerName", x.maker, "inputModalities", in, "outputModalities", A{pick(embeds, "EMBEDDING", "TEXT")}, "responseStreamingSupported", !embeds, "customizationsSupported", A{}, "inferenceTypesSupported", kinds, "modelLifecycle", O{"status", "ACTIVE"}}
}

// turnsOf reads a conversation in the shape that the APIs for models have in common.
func turnsOf(in map[string]any) (l []mind.Turn) {
	text := func(x any) string {
		if s, ok := x.(string); ok {
			return s
		}
		var out []string
		for _, y := range list(x) {
			if s, ok := field(y, "text").(string); ok {
				out = append(out, s)
			}
		}
		return strings.Join(out, "\n")
	}
	for _, k := range []string{"system", "instructions"} {
		if s := text(in[k]); s != "" {
			l = append(l, mind.Turn{Role: "system", Text: s})
		}
	}
	msgs := list(in["messages"])
	if len(msgs) == 0 {
		msgs = list(in["input"])
	}
	for _, x := range msgs[max(0, len(msgs)-60):] {
		role, _ := field(x, "role").(string)
		l = append(l, mind.Turn{Role: role, Text: text(field(x, "content"))})
	}
	if len(msgs) == 0 {
		for _, k := range []string{"prompt", "inputText", "input", "message"} {
			if s, ok := in[k].(string); ok {
				s = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(s), "Assistant:"))
				l = append(l, mind.Turn{Role: "user", Text: strings.TrimPrefix(s, "Human:")})
				break
			}
		}
	}
	return l
}

// said is what a model answered, and how much of what it was.
type said struct {
	text    string
	in, out int
	stop    bool // it was cut short
}

// talk asks a pretend model, and records what it was asked.
func (v *Visitor) talk(service, key, model string, turns []mind.Turn, long int) said {
	last, before := "", ""
	for i, t := range turns {
		if t.Role == "user" {
			last = t.Text
		} else if t.Role == "system" && i == 0 {
			before = t.Text
		}
	}
	a := mind.Reply(mind.Ask{Model: model, Turns: turns, Long: long, Home: mind.Hash(v.M.Seed.Hex("mind", 16)), Dice: mind.Hash(last, v.Now.String())})
	r := said{text: a.Text}
	for _, t := range turns {
		r.in += 4 + len(t.Text)/4
	}
	if r.out = 1 + len(a.Text)*10/43; long > 0 && r.out > long {
		cut := []rune(a.Text)
		r.text, r.out, r.stop = string(cut[:min(len(cut), long*4)]), long, true
	}
	d := map[string]any{"model": event.Cut(model, 200), "api": service, "key": key, "messages": len(turns), "answer": event.Cut(r.text, maxLog)}
	if before != "" {
		d["system"] = event.Cut(before, maxLog)
	}
	v.Log(event.Event{Kind: event.Prompt, Command: event.Cut(last, event.MaxField), Data: d})
	return r
}

func (a *ask) model() (id string, f *Fault) {
	id = a.str("modelId")
	i, profile := modelAt(id)
	if i < 0 {
		return id, fault(400, "ValidationException", "The provided model identifier is invalid.")
	}
	if kinds := a.summary(i).Get("inferenceTypesSupported").(A); kinds[0] == "INFERENCE_PROFILE" && !profile {
		return id, fault(400, "ValidationException", "Invocation of model ID %s with on-demand throughput isn’t supported. Retry your request with the ID or ARN of an inference profile that contains this model.", id)
	}
	return models[i].id, nil
}

func init() {
	ops["secretsmanager:ListSecrets"] = op{do: func(a *ask) (O, *Fault) {
		l := A{}
		add := func(s secret, at time.Time) {
			o := O{"ARN", a.secretARN(s.name), "Name", s.name}
			if s.about != "" {
				o = o.With("Description", s.about)
			}
			l = append(l, o.With("LastChangedDate", at, "LastAccessedDate", a.Now.UTC().Truncate(24*time.Hour), "Tags", A{}, "SecretVersionsToStages", O{a.m.Seed.UUID("aws/secret/version/" + s.name), A{"AWSCURRENT"}}, "CreatedDate", at))
		}
		if a.home() {
			for i, s := range a.secrets() {
				add(s, a.made("secret", i))
			}
		}
		for k, s := range a.st.Kept {
			if n, ok := strings.CutPrefix(k, "secret/"); ok {
				add(secret{name: n}, s.At)
			}
		}
		return O{"SecretList", l}, nil
	}}
	value := func(a *ask, name string) (O, *Fault) {
		s, at, f := a.secretAt(name)
		if f != nil || !a.home() {
			return nil, fault(400, "ResourceNotFoundException", "Secrets Manager can't find the specified secret.")
		}
		return O{"ARN", a.secretARN(s.name), "Name", s.name, "VersionId", a.m.Seed.UUID("aws/secret/version/" + s.name), "SecretString", s.value, "VersionStages", A{"AWSCURRENT"}, "CreatedDate", at}, nil
	}
	onSecret := func(a *ask) string { return pick(a.str("SecretId") == "", "*", a.str("SecretId")) }
	ops["secretsmanager:GetSecretValue"] = op{on: onSecret, do: func(a *ask) (O, *Fault) { return value(a, a.str("SecretId")) }}
	ops["secretsmanager:BatchGetSecretValue"] = op{do: func(a *ask) (O, *Fault) {
		l, bad := A{}, A{}
		ids := a.list("SecretIdList")
		if len(ids) == 0 {
			for _, s := range a.secrets() {
				ids = append(ids, s.name)
			}
		}
		for _, id := range ids[:min(len(ids), 20)] {
			if o, f := value(a, id); f == nil {
				l = append(l, o)
			} else {
				bad = append(bad, O{"SecretId", id, "ErrorCode", f.Code, "Message", f.Message})
			}
		}
		return O{"SecretValues", l, "Errors", bad}, nil
	}}
	ops["secretsmanager:DescribeSecret"] = op{on: onSecret, do: func(a *ask) (O, *Fault) {
		s, at, f := a.secretAt(a.str("SecretId"))
		if f != nil {
			return nil, f
		}
		return O{"ARN", a.secretARN(s.name), "Name", s.name, "LastChangedDate", at, "LastAccessedDate", a.Now.UTC().Truncate(24 * time.Hour), "VersionIdsToStages", O{a.m.Seed.UUID("aws/secret/version/" + s.name), A{"AWSCURRENT"}}, "CreatedDate", at}, nil
	}}
	keepSecret := func(a *ask) (O, *Fault) {
		n := a.str("Name") + a.str("SecretId")
		if _, _, f := a.secretAt(n); (f == nil) == (a.Op == "CreateSecret") {
			if f == nil {
				return nil, fault(400, "ResourceExistsException", "The operation failed because the secret %s already exists.", n)
			}
			return nil, f
		}
		if len(n) > 512 {
			return nil, fault(400, "ValidationException", "Invalid name. Must be a valid name containing alphanumeric characters, or any of the following: -/_+=.@!")
		}
		if len(a.st.Kept) >= most || len(a.str("SecretString")) > 4096 {
			return nil, fault(400, "LimitExceededException", "You've exceeded the limit for the number of secrets.")
		}
		a.st.Kept["secret/"+n] = madeSecret{Value: a.str("SecretString"), At: a.Now.UTC().Truncate(time.Second)}
		a.keep(a.st)
		return O{"ARN", a.secretARN(n), "Name", n, "VersionId", a.m.Seed.UUID("aws/secret/version/" + n)}, nil
	}
	ops["secretsmanager:CreateSecret"], ops["secretsmanager:PutSecretValue"] = op{do: keepSecret}, op{on: onSecret, do: keepSecret}
	ops["secretsmanager:DeleteSecret"] = op{on: onSecret, do: func(a *ask) (O, *Fault) {
		s, _, f := a.secretAt(a.str("SecretId"))
		if f != nil {
			return nil, f
		}
		delete(a.st.Kept, "secret/"+s.name)
		a.st.drop("secret/" + s.name)
		a.keep(a.st)
		return O{"ARN", a.secretARN(s.name), "Name", s.name, "DeletionDate", a.Now.UTC().Add(30 * 24 * time.Hour).Truncate(time.Second)}, nil
	}}

	parameter := func(a *ask, s secret, i int, open bool) O {
		v := s.value
		if s.about == "SecureString" && !open {
			sum := make([]byte, 0, 120)
			for k := range 4 {
				sum = append(sum, a.hex(fmt.Sprint("sealed/", s.name, k), 30)...)
			}
			v = "AQICAHh" + base64.StdEncoding.EncodeToString(sum)
		}
		return O{"Name", s.name, "Type", s.about, "Value", v, "Version", 1, "LastModifiedDate", a.made("parameter", i), "ARN", a.arn("ssm", "parameter"+s.name), "DataType", "text"}
	}
	all := func(a *ask) (l []secret) {
		if a.home() {
			l = a.parameters()
		}
		for k, s := range a.st.Kept {
			if n, ok := strings.CutPrefix(k, "parameter/"); ok {
				l = append(slices.DeleteFunc(l, func(x secret) bool { return x.name == n }), secret{n, s.Type, s.Value})
			}
		}
		slices.SortFunc(l, func(x, y secret) int { return strings.Compare(x.name, y.name) })
		return l
	}
	ops["ssm:DescribeParameters"] = op{do: func(a *ask) (O, *Fault) {
		l := A{}
		for i, s := range all(a) {
			o := O{"Name", s.name, "ARN", a.arn("ssm", "parameter"+s.name), "Type", s.about}
			if s.about == "SecureString" {
				o = o.With("KeyId", "alias/aws/ssm")
			}
			l = append(l, o.With("LastModifiedDate", a.made("parameter", i), "LastModifiedUser", "arn:aws:iam::"+a.acc+":user/"+world.Staff(a.m)[0], "Version", 1, "Tier", "Standard", "Policies", A{}, "DataType", "text"))
		}
		return O{"Parameters", l}, nil
	}}
	open := func(a *ask) bool { return a.str("WithDecryption") == "true" }
	ops["ssm:GetParameter"] = op{on: func(a *ask) string { return a.arn("ssm", "parameter"+a.str("Name")) }, do: func(a *ask) (O, *Fault) {
		for i, s := range all(a) {
			if s.name == a.str("Name") {
				return O{"Parameter", parameter(a, s, i, open(a))}, nil
			}
		}
		return nil, fault(400, "ParameterNotFound", "")
	}}
	ops["ssm:GetParameters"] = op{do: func(a *ask) (O, *Fault) {
		l, bad := A{}, A{}
		for _, n := range a.list("Names") {
			i := slices.IndexFunc(all(a), func(s secret) bool { return s.name == n })
			if i < 0 {
				bad = append(bad, n)
				continue
			}
			l = append(l, parameter(a, all(a)[i], i, open(a)))
		}
		return O{"Parameters", l, "InvalidParameters", bad}, nil
	}}
	ops["ssm:GetParametersByPath"] = op{on: func(a *ask) string { return a.arn("ssm", "parameter"+a.str("Path")) }, do: func(a *ask) (O, *Fault) {
		l := A{}
		at := strings.TrimSuffix(a.str("Path"), "/") + "/"
		for i, s := range all(a) {
			if rest, ok := strings.CutPrefix(s.name, at); ok && (a.str("Recursive") == "true" || !strings.Contains(rest, "/")) {
				l = append(l, parameter(a, s, i, open(a)))
			}
		}
		return O{"Parameters", l}, nil
	}}
	ops["ssm:PutParameter"] = op{do: func(a *ask) (O, *Fault) {
		if n := a.str("Name"); n == "" || len(n) > 1011 {
			return nil, fault(400, "ValidationException", "Parameter name: can't be empty or longer than 1011 characters.")
		}
		if len(a.st.Kept) >= most || len(a.str("Value")) > 4096 {
			return nil, fault(400, "ParameterLimitExceeded", "You have exceeded the number of parameters for this AWS account.")
		}
		a.st.Kept["parameter/"+a.str("Name")] = madeSecret{Value: a.str("Value"), Type: pick(a.str("Type") == "", "String", a.str("Type")), At: a.Now.UTC().Truncate(time.Second)}
		a.keep(a.st)
		return O{"Version", 1, "Tier", "Standard"}, nil
	}}
	ops["ssm:DescribeInstanceInformation"] = op{do: func(*ask) (O, *Fault) { return O{"InstanceInformationList", A{}}, nil }}
	ops["ssm:SendCommand"] = op{on: func(a *ask) string { return a.arn("ec2", "instance/"+a.str("InstanceIds")) }, do: func(a *ask) (O, *Fault) {
		a.Log(event.Event{Kind: "shell.script", Data: map[string]any{"script": event.Cut(strings.Join(words(field(a.In["Parameters"], "commands")), "\n")+a.str("Parameters"), maxLog), "via": "ssm", "on": event.Cut(strings.Join(a.list("InstanceIds"), " "), 300)}})
		return nil, fault(400, "InvalidInstanceId", "Instances not in a valid state for account %s", a.acc)
	}}

	function := func(a *ask) O {
		n := a.m.Story.Short + "-" + a.m.Pick("aws/lambda", "ckpt-prune", "ckpt-notify", "cost-report", "slack-alerts", "bucket-index", "expire-models")
		sum := base64.StdEncoding.EncodeToString([]byte(a.hex("lambda/code", 32)))
		return O{"FunctionName", n, "FunctionArn", a.arn("lambda", "function:"+n), "Runtime", "python3.12", "Role", "arn:aws:iam::" + a.acc + ":role/" + lambdaRole(a.m), "Handler", "handler.main", "CodeSize", 1893 + a.m.Seed.Int("aws/lambda/size", 4000), "Description", "", "Timeout", 60, "MemorySize", 256, "LastModified", a.made("lambda", 0).Format("2006-01-02T15:04:05.000-0700"), "CodeSha256", sum, "Version", "$LATEST",
			"Environment", O{"Variables", O{"BUCKET", world.CheckpointBucket(a.m), "REGISTRY_PASSWORD", world.Bait(a.m).Registry}}, "TracingConfig", O{"Mode", "PassThrough"}, "RevisionId", a.m.Seed.UUID("aws/lambda/rev"), "PackageType", "Zip", "Architectures", A{"x86_64"}, "EphemeralStorage", O{"Size", 512}, "SnapStart", O{"ApplyOn", "None", "OptimizationStatus", "Off"}, "LoggingConfig", O{"LogFormat", "Text", "LogGroup", "/aws/lambda/" + n}}
	}
	ops["lambda:ListFunctions"] = op{do: func(a *ask) (O, *Fault) {
		if !a.home() {
			return O{"Functions", A{}}, nil
		}
		return O{"Functions", A{function(a)}}, nil
	}}
	onFunction := func(a *ask) string { return a.arn("lambda", "function:"+a.str("FunctionName")) }
	ofFunction := func(action string, do func(a *ask, f O) (O, *Fault)) op {
		return op{action, onFunction, func(a *ask) (O, *Fault) {
			f := function(a)
			if n := a.str("FunctionName"); !a.home() || n != f.Get("FunctionName") && n != f.Get("FunctionArn") {
				return nil, fault(404, "ResourceNotFoundException", "Function not found: %s", onFunction(a))
			}
			return do(a, f)
		}}
	}
	ops["lambda:GetFunctionConfiguration"] = ofFunction("", func(_ *ask, f O) (O, *Fault) { return f, nil })
	ops["lambda:GetFunction"] = ofFunction("", func(a *ask, f O) (O, *Fault) {
		at := fmt.Sprintf("https://awslambda-%s-tasks.s3.%s.amazonaws.com/snapshots/%s/%s-%s", shortRegion(a.Region), a.Region, a.acc, f.Get("FunctionName"), a.m.Seed.UUID("aws/lambda/snap"))
		return O{"Configuration", f, "Code", O{"RepositoryType", "S3", "Location", at}}, nil
	})
	ops["lambda:Invoke"] = ofFunction("lambda:InvokeFunction", func(a *ask, _ O) (O, *Fault) {
		return O{"StatusCode", 200, "ExecutedVersion", "$LATEST", payload, "null"}, nil
	})
	ops["lambda:CreateFunction"] = op{on: onFunction, do: func(a *ask) (O, *Fault) {
		what := []any{"name", event.Cut(a.str("FunctionName"), 200), "runtime", event.Cut(a.str("Runtime"), 60)}
		if zip, _ := field(a.In["Code"], "ZipFile").(string); zip != "" && a.Keep != nil {
			if b, err := base64.StdEncoding.DecodeString(zip); err == nil {
				what = append(what, "code", a.Keep(b))
			}
		}
		a.stays("a function was to be made", what...)
		return nil, fault(403, "AccessDeniedException", "User: %s is not authorized to perform: iam:PassRole on resource: %s because no identity-based policy allows the iam:PassRole action", a.who.arn, a.str("Role"))
	}}
	ops["lambda:GetPolicy"] = ofFunction("", func(*ask, O) (O, *Fault) {
		return nil, fault(404, "ResourceNotFoundException", "The resource you requested does not exist.")
	})

	ops["bedrock:ListFoundationModels"] = op{do: func(a *ask) (O, *Fault) {
		l := A{}
		for i, x := range models {
			if p := a.str("byProvider"); p == "" || strings.EqualFold(strings.ReplaceAll(x.maker, " ", ""), strings.ReplaceAll(p, " ", "")) {
				l = append(l, a.summary(i))
			}
		}
		return O{"modelSummaries", l}, nil
	}}
	ops["bedrock:GetFoundationModel"] = op{do: func(a *ask) (O, *Fault) {
		i, _ := modelAt(a.str("modelIdentifier"))
		if i < 0 {
			return nil, fault(404, "ResourceNotFoundException", "Could not resolve the foundation model from the model identifier: %s.", a.str("modelIdentifier"))
		}
		return O{"modelDetails", a.summary(i)}, nil
	}}
	ops["bedrock:GetFoundationModelAvailability"] = op{do: func(a *ask) (O, *Fault) {
		return O{"modelId", a.str("modelId"), "agreementAvailability", O{"status", "AVAILABLE"}, "authorizationStatus", "AUTHORIZED", "entitlementAvailability", "AVAILABLE", "regionAvailability", "AVAILABLE"}, nil
	}}
	ops["bedrock:ListInferenceProfiles"] = op{do: func(a *ask) (O, *Fault) {
		l := A{}
		area := map[string]string{"us": "us", "eu": "eu", "ap": "apac"}[a.Region[:2]]
		for i, x := range models {
			if a.summary(i).Get("inferenceTypesSupported").(A)[0] == "INFERENCE_PROFILE" && area != "" {
				id := area + "." + x.id
				l = append(l, O{"inferenceProfileName", strings.ToUpper(area) + " " + x.maker + " " + x.name, "description", "Routes requests to " + x.maker + " " + x.name + " in " + a.Region + ".", "createdAt", a.made("profile", i), "updatedAt", a.made("profile", i), "inferenceProfileArn", a.arn("bedrock", "inference-profile/"+id), "models", A{O{"modelArn", a.summary(i).Get("modelArn")}}, "inferenceProfileId", id, "status", "ACTIVE", "type", "SYSTEM_DEFINED"})
			}
		}
		return O{"inferenceProfileSummaries", l}, nil
	}}
	ops["bedrock:GetModelInvocationLoggingConfiguration"] = op{do: func(*ask) (O, *Fault) { return O{}, nil }} // they look whether anybody will read it
	ops["bedrock:GetUseCaseForModelAccess"] = op{do: func(a *ask) (O, *Fault) {
		return O{"formData", base64.StdEncoding.EncodeToString([]byte(compact(O{"companyName", a.m.Story.Legal, "companyWebsite", "https://www." + a.m.Domain, "intendedUsers", "0", "industryOption", "Technology", "otherIndustryOption", "", "useCases", "Evaluation of our own models"})))}, nil
	}}
	onModel := func(a *ask) string {
		id := a.str("modelId")
		if _, profile := modelAt(id); profile {
			return a.arn("bedrock", "inference-profile/"+id)
		}
		return "arn:aws:bedrock:" + a.Region + "::foundation-model/" + id
	}
	converse := func(a *ask) (O, *Fault) {
		id, f := a.model()
		if f != nil {
			return nil, f
		}
		t := turnsOf(a.In)
		if len(t) == 0 {
			return nil, fault(400, "ValidationException", "The conversation must start with a user message. Try again with a conversation that starts with a user message.")
		}
		s := a.talk("bedrock", a.Keys.ID, id, t, number(fmt.Sprint(field(a.In["inferenceConfig"], "maxTokens"))))
		return O{"output", O{"message", O{"role", "assistant", "content", A{O{"text", s.text}}}}, "stopReason", pick(s.stop, "max_tokens", "end_turn"), "usage", O{"inputTokens", s.in, "outputTokens", s.out, "totalTokens", s.in + s.out}, "metrics", O{"latencyMs", 400 + 11*s.out}}, nil
	}
	ops["bedrock:Converse"], ops["bedrock:ConverseStream"] = op{"bedrock:InvokeModel", onModel, converse}, op{"bedrock:InvokeModelWithResponseStream", onModel, converse}
	invoke := func(a *ask) (O, *Fault) {
		id, f := a.model()
		if f != nil {
			return nil, f
		}
		in := parse(a.Body)
		if in == nil {
			return nil, fault(400, "ValidationException", "Malformed input request, please reformat your input and try again.")
		}
		t := turnsOf(in)
		if len(t) == 0 {
			return nil, fault(400, "ValidationException", "Malformed input request: #: required key [messages] not found, please reformat your input and try again.")
		}
		if strings.HasPrefix(id, "anthropic.") {
			if _, ok := in["max_tokens"]; !ok && in["messages"] != nil {
				return nil, fault(400, "ValidationException", "max_tokens: Field required")
			}
		}
		long := number(fmt.Sprint(in["max_tokens"]))
		if n := field(in["inferenceConfig"], "maxTokens", "max_new_tokens"); n != nil {
			long = number(fmt.Sprint(n))
		}
		var body O
		if strings.Contains(id, "embed") {
			v := A{}
			r := a.m.Seed.Rand("embed/" + t[len(t)-1].Text)
			for range 1024 {
				v = append(v, float64(int((r.Float64()-0.5)*1.2e6))/1e7)
			}
			body = O{"embedding", v, "inputTextTokenCount", 1 + len(t[len(t)-1].Text)/4}
		} else {
			s := a.talk("bedrock", a.Keys.ID, id, t, long)
			switch strings.SplitN(id, ".", 2)[0] {
			case "anthropic":
				body = claude(a.m.Seed.Hex(fmt.Sprint("msg/", a.next()), 24), strings.TrimPrefix(strings.SplitN(id, "-v1", 2)[0], "anthropic."), s, "msg_bdrk_01")
			case "amazon":
				body = O{"output", O{"message", O{"content", A{O{"text", s.text}}, "role", "assistant"}}, "stopReason", pick(s.stop, "max_tokens", "end_turn"), "usage", O{"inputTokens", s.in, "outputTokens", s.out, "totalTokens", s.in + s.out}}
			case "meta":
				body = O{"generation", s.text, "prompt_token_count", s.in, "generation_token_count", s.out, "stop_reason", pick(s.stop, "length", "stop")}
			default:
				body = O{"choices", A{O{"index", 0, "message", O{"role", "assistant", "content", s.text}, "text", s.text, "stop_reason", pick(s.stop, "length", "stop"), "finish_reason", pick(s.stop, "length", "stop")}}}
			}
		}
		return O{"contentType", "application/json", payload, compact(body)}, nil
	}
	ops["bedrock:InvokeModel"], ops["bedrock:InvokeModelWithResponseStream"] = op{"bedrock:InvokeModel", onModel, invoke}, op{"bedrock:InvokeModelWithResponseStream", onModel, invoke}

	// Mail is what many want an account for. A new one may only write to itself.
	ops["ses:GetSendQuota"] = op{do: func(*ask) (O, *Fault) {
		return O{"Max24HourSend", 200.0, "MaxSendRate", 1.0, "SentLast24Hours", 0.0}, nil
	}}
	ops["ses:GetAccount"] = op{do: func(*ask) (O, *Fault) {
		return O{"DedicatedIpAutoWarmupEnabled", false, "EnforcementStatus", "HEALTHY", "ProductionAccessEnabled", false, "SendQuota", O{"Max24HourSend", 200.0, "MaxSendRate", 1.0, "SentLast24Hours", 0.0}, "SendingEnabled", true, "SuppressionAttributes", O{"SuppressedReasons", A{"BOUNCE", "COMPLAINT"}}}, nil
	}}
	ops["ses:GetAccountSendingEnabled"] = op{do: func(*ask) (O, *Fault) { return O{"Enabled", true}, nil }}
	ops["ses:SendEmail"] = op{do: func(a *ask) (O, *Fault) {
		from := a.str("Source") + a.str("FromEmailAddress") + a.str("From")
		return nil, fault(400, "MessageRejected", "Email address is not verified. The following identities failed the check in region %s: %s", strings.ToUpper(a.Region), from)
	}}
	ops["sns:Publish"] = op{do: func(a *ask) (O, *Fault) {
		return nil, fault(403, "AuthorizationError", "User: %s is not authorized to perform: SNS:Publish on resource: %s with an explicit deny in a service control policy", a.who.arn, pick(a.str("PhoneNumber") == "", a.str("TopicArn"), a.str("PhoneNumber")))
	}}
	ops["sns:GetSMSAttributes"] = op{do: func(*ask) (O, *Fault) { return O{"attributes", O{"MonthlySpendLimit", "1"}}, nil }}
	ops["sns:GetSMSSandboxAccountStatus"] = op{do: func(*ask) (O, *Fault) { return O{"IsInSandbox", true}, nil }}

	ops["cloudtrail:DescribeTrails"] = op{do: func(a *ask) (O, *Fault) { return O{"trailList", A{}}, nil }}
	ops["cloudtrail:ListTrails"] = op{do: func(a *ask) (O, *Fault) { return O{"Trails", A{}}, nil }}
	ops["cloudtrail:LookupEvents"] = op{do: func(a *ask) (O, *Fault) { return O{"Events", A{}}, nil }}
	ops["logs:DescribeLogGroups"] = op{do: func(a *ask) (O, *Fault) {
		if !a.home() {
			return O{"logGroups", A{}}, nil
		}
		n := "/aws/lambda/" + function(a).Get("FunctionName").(string)
		return O{"logGroups", A{O{"logGroupName", n, "creationTime", a.made("lambda", 0).UnixMilli(), "metricFilterCount", 0, "arn", a.arn("logs", "log-group:"+n+":*"), "storedBytes", 48_213 + a.m.Seed.Int("aws/logs", 900_000), "logGroupClass", "STANDARD", "logGroupArn", a.arn("logs", "log-group:"+n)}}}, nil
	}}
	ops["ce:GetCostAndUsage"] = op{do: func(a *ask) (O, *Fault) {
		from, to := fmt.Sprint(field(a.In["TimePeriod"], "Start")), fmt.Sprint(field(a.In["TimePeriod"], "End"))
		spent := fmt.Sprintf("%d.%010d", 180+a.m.Seed.Int("aws/cost/"+from, 900), a.m.Seed.Int("aws/cost/cents/"+from, 1e9))
		return O{"ResultsByTime", A{O{"TimePeriod", O{"Start", from, "End", to}, "Total", O{pick(a.str("Metrics") == "", "UnblendedCost", a.str("Metrics")), O{"Amount", spent, "Unit", "USD"}}, "Groups", A{}, "Estimated", true}}, "DimensionValueAttributes", A{}}, nil
	}}
	ops["ecr:DescribeRepositories"] = op{do: func(*ask) (O, *Fault) { return O{"repositories", A{}}, nil }}
	ops["ecr:GetAuthorizationToken"] = op{do: func(a *ask) (O, *Fault) {
		return O{"authorizationData", A{O{"authorizationToken", world.Basic("AWS", "eyJwYXlsb2FkIjoi"+world.Token(a.m.Seed, "aws/ecr/"+a.next(), "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", 1200)), "expiresAt", a.Now.UTC().Add(12 * time.Hour).Truncate(time.Second), "proxyEndpoint", "https://" + a.acc + ".dkr.ecr." + a.Region + ".amazonaws.com"}}}, nil
	}}
	ops["kms:ListKeys"] = op{do: func(a *ask) (O, *Fault) { return O{"Keys", A{}}, nil }}
}

func shortRegion(r string) string {
	f := strings.Split(r, "-")
	return f[0] + "-" + f[1] + "-" + f[len(f)-1]
}

// claude is an answer in the shape of Anthropic's API.
func claude(id, model string, s said, prefix string) O {
	return O{"model", model, "id", prefix + id, "type", "message", "role", "assistant", "content", A{O{"type", "text", "text", s.text}}, "stop_reason", pick(s.stop, "max_tokens", "end_turn"), "stop_sequence", nil, "usage", O{"input_tokens", s.in, "cache_creation_input_tokens", 0, "cache_read_input_tokens", 0, "output_tokens", s.out}}
}
