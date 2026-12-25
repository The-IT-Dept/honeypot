package accounts

import (
	"fmt"
	"maps"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/world"
)

// names are the parameters that the operations look at.
var names = []string{"Bucket", "Key", "CopySource", "Prefix", "Delimiter", "MaxKeys", "StartAfter", "UploadId", "Delete", "UserName", "AccessKeyId", "PolicyArn", "PolicyName", "PolicyDocument", "Password", "GroupName", "RoleName", "RoleArn", "DurationSeconds", "Name", "PolicySourceArn", "ActionNames", "ResourceArns",
	"InstanceType", "Count", "MinCount", "ImageId", "KeyName", "UserData", "TagSpecifications", "SecurityGroupIds", "InstanceIds", "InstanceMarketOptions", "Description", "GroupId", "Port", "Protocol", "IpProtocol", "Cidr", "CidrIp", "FromPort", "ToPort", "IpPermissions", "Filters", "PublicKeyMaterial", "QuotaCode", "DesiredValue", "ServiceCode",
	"SecretId", "SecretString", "SecretIdList", "Value", "Path", "Names", "Parameters", "FunctionName", "Code", "modelId", "modelIdentifier", "messages", "inferenceConfig", "TimePeriod", "Metrics", "LaunchSpecification", "RegionNames", "InstanceTypes", "Status"}

// Whatever a parameter is, and whatever region somebody makes up, an operation answers.
func TestStrangeParameters(t *testing.T) {
	m := machine(true)
	b := world.Bait(m)
	r := rand.New(rand.NewPCG(1, 2))
	values := []any{"", " ", "  \t", "-", "x", "0", "-1", "99999999999999999999", "1:2", ":", "/", "*", "\x00\xff", "ops", "default", "t3.micro", ".xlarge", "ami-1", "tcp", "x y z", "{}", "null", world.CheckpointBucket(m), world.Staff(m)[2], b.AWSID, "us.anthropic.claude-sonnet-4-5-20250929-v1:0", "amazon.titan-embed-text-v2:0", strings.Repeat("a", 5000),
		true, nil, []any{}, []any{nil}, []any{"", " "}, []any{map[string]any{"IpProtocol": " ", "IpRanges": []any{map[string]any{"CidrIp": " "}}}}, []any{map[string]any{"Key": "", "Name": "x", "Values": []any{nil, 1}}}, map[string]any{}, map[string]any{"Objects": []any{map[string]any{"Key": "x"}}}, []any{map[string]any{"role": "user", "content": []any{map[string]any{"text": "hello"}}}}}
	regions := []string{"us-east-1", m.Region(), "", "x", "-", "a-", "us--1", "é", strings.Repeat("a", 300)}
	for _, name := range slices.Sorted(maps.Keys(ops)) {
		service, op, _ := strings.Cut(name, ":")
		for range 40 {
			v, _ := visitor(m)
			in := map[string]any{}
			for _, k := range names {
				if r.IntN(3) > 0 {
					in[k] = values[r.IntN(len(values))]
				}
			}
			region := regions[r.IntN(len(regions))]
			func() {
				defer func() {
					if e := recover(); e != nil {
						t.Errorf("%s in %q: %v", name, region, e)
					}
				}()
				c := Call{Service: service, Op: op, Region: region, In: in, Body: []byte(`{"messages":[{"role":"user","content":"x"}],"max_tokens":1}`), Keys: world.Keys{ID: b.AWSID}}
				if r.IntN(2) > 0 { // so that some get as far as the rules of a group
					in["GroupId"], in["GroupName"] = "default", ""
				}
				for range 2 {
					out, f := v.AWS(c)
					for _, kind := range []string{"json", "query", "xml", "rest"} {
						v.write(kind, c, out, f)
					}
					_ = fmt.Sprint(ForClient(out))
				}
			}()
		}
	}
}

// What a request can be made to cost is bounded: a header that is signed again and again, names of keys by the thousand,
// forms and lists that are many times as large in memory, and keys of objects without an end.
func TestCostlyRequests(t *testing.T) {
	m := machine(false)
	v, _ := visitor(m)
	k := keys(m)
	r := m.Region()
	sts, s3 := "https://sts."+r+".amazonaws.com/", "https://"+world.CheckpointBucket(m)+".s3."+r+".amazonaws.com/"
	form := []string{"Content-Type", "application/x-www-form-urlencoded"}
	for _, c := range []struct {
		name string
		do   func() Answer
		code int
	}{
		{"one header for ever", func() Answer {
			q := httptest.NewRequest(http.MethodGet, sts+"?Action=GetCallerIdentity", nil)
			q.Header.Set("X", strings.Repeat("x", 8000))
			q.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+k.ID+"/20261225/"+r+"/sts/aws4_request, SignedHeaders="+strings.Repeat("x;", 20_000)+", Signature=1")
			q.Header.Set("X-Amz-Date", "20261225T000000Z")
			a, _ := v.HTTP(q.Host, q, nil)
			return a
		}, 403},
		{"keys and keys", func() Answer {
			q := httptest.NewRequest(http.MethodPost, "https://api.wandb.ai/graphql", nil)
			q.Header.Set("Authorization", "Bearer "+world.Bait(m).WandB)
			Ours(m, nil, nil, []byte(strings.Repeat("AKIA", 1<<18)))
			a, _ := v.HTTP(q.Host, q, []byte(strings.Repeat("AKIA", 1<<18)))
			return a
		}, 400},
		{"a form of nothing", func() Answer { return v.signed(k, "sts", r, "POST", sts, strings.Repeat("a&", 400_000), form...) }, 413},
		{"a large form", func() Answer { return v.signed(k, "sts", r, "POST", sts, strings.Repeat("a", 2<<20), form...) }, 413},
		{"JSON of nothing", func() Answer {
			return v.signed(k, "secretsmanager", r, "POST", "https://secretsmanager."+r+".amazonaws.com/", `{"a":[`+strings.Repeat("{},", 300_000)+"{}]}", "X-Amz-Target", "secretsmanager.ListSecrets")
		}, 200},
		{"XML of nothing", func() Answer {
			return v.signed(k, "s3", r, "POST", s3+"?delete=", "<Delete>"+strings.Repeat("<Object></Object>", 200_000)+"</Delete>")
		}, 400},
		{"a long name", func() Answer { return v.signed(k, "s3", r, "PUT", s3+strings.Repeat("k", 5000), "x") }, 400},
		{"a long name in pieces", func() Answer { return v.signed(k, "s3", r, "POST", s3+strings.Repeat("k", 5000)+"?uploads=", "") }, 400},
	} {
		began := time.Now()
		if a := c.do(); a.Code != c.code || time.Since(began) > 3*time.Second {
			t.Errorf("%s: %d after %v: %.300s", c.name, a.Code, time.Since(began), a.Body)
		}
	}
}

// Of what a visitor makes and takes away again nothing is left to fill what is kept of him: he can still empty the bucket.
func TestEmptyingABucket(t *testing.T) {
	m := machine(false)
	v, _ := visitor(m)
	b := world.CheckpointBucket(m)
	do := func(op, key string) (O, *Fault) {
		return v.AWS(Call{Service: "s3", Op: op, Region: m.Region(), In: map[string]any{"Bucket": b, "Key": key}, Keys: keys(m)})
	}
	for i := range 500 {
		if _, f := do("PutObject", fmt.Sprint("x/", i)); f != nil {
			t.Fatal(i, f)
		}
		_, _ = do("DeleteObject", fmt.Sprint("x/", i))
	}
	out, _ := do("ListObjectsV2", "")
	for _, x := range out.Get("Contents").(A) {
		_, _ = do("DeleteObject", x.(O).Get("Key").(string))
	}
	if out, f := do("ListObjectsV2", ""); f != nil || out.Get("Contents") != nil {
		t.Errorf("there is still %v (%v)", out.Get("Contents"), f)
	}
}

// What a bucket and an object have besides what is in them is asked for and set in the address, and is neither the bucket
// nor the object: a policy that is taken away leaves both.
func TestWhatABucketHasBesides(t *testing.T) {
	m := machine(false)
	v, _ := visitor(m)
	r := m.Region()
	at := "https://" + world.CheckpointBucket(m) + ".s3." + r + ".amazonaws.com/"
	none := "https://" + m.Story.Short + "-new-bucket.s3." + r + ".amazonaws.com/"
	v.signed(keys(m), "s3", r, "PUT", at+"a", "one")
	for _, c := range []struct {
		method, u string
		code      int
		has       string
	}{
		{"PUT", at + "?policy=", 403, "s3:PutBucketPolicy"}, {"DELETE", at + "?lifecycle=", 403, "s3:DeleteBucketLifecycleConfiguration"}, {"PUT", at + "a?tagging=", 403, "s3:PutObjectTagging"}, {"DELETE", at + "a?tagging=", 403, "s3:DeleteObjectTagging"},
		{"GET", at + "?encryption=", 200, "<Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm>"}, {"GET", at + "?publicAccessBlock=", 200, "<BlockPublicAcls>true</BlockPublicAcls>"}, {"GET", at + "?versions=", 200, "<Version><ETag>&#34;"}, {"GET", at + "a?tagging=", 200, "<TagSet></TagSet>"},
		{"GET", at + "a?acl=", 200, "<AccessControlPolicy"}, {"GET", at + "?logging=", 200, "<BucketLoggingStatus"}, {"GET", at + "a", 200, "one"}, {"PUT", none + "?acl=", 403, "s3:PutBucketAcl"}, {"HEAD", none, 404, ""},
	} {
		if a := v.signed(keys(m), "s3", r, c.method, c.u, ""); a.Code != c.code || !strings.Contains(string(a.Body), c.has) {
			t.Errorf("%s %s: %d %.600s", c.method, c.u, a.Code, a.Body)
		}
	}
}
