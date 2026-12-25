package names

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/the-it-dept/honeypot/internal/identity"
)

// The services of Amazon's cloud have a name in every region, too many for the table. The keys on the machine open an
// account there that this process pretends, so the names have to lead somewhere: to addresses of the ranges that Amazon
// publishes for the service, which nothing is sent to.

var amazonRegion = regexp.MustCompile(`^[a-z]{2}-[a-z-]{4,12}-\d$`)

// amazonServices are those that there are answers for.
var amazonServices = []string{"sts", "iam", "s3", "ec2", "lambda", "ssm", "secretsmanager", "bedrock", "bedrock-runtime", "email", "sns", "sqs", "rds", "dynamodb", "logs", "monitoring", "cloudtrail", "servicequotas", "kms", "eks", "ecs", "ecr", "api.ecr", "ce", "organizations", "sagemaker", "api.sagemaker", "guardduty", "cloudformation", "autoscaling", "elasticloadbalancing", "route53", "cloudfront", "lightsail", "batch", "account", "redshift", "elasticache"}

var (
	amazonS3   = netip.MustParsePrefix("52.216.0.0/15")
	amazonRest = netip.MustParsePrefix("52.94.0.0/20")
)

func ofAmazon(a netip.Addr) bool { return amazonS3.Contains(a) || amazonRest.Contains(a) }

func amazon(m *identity.Machine, n string) (Answer, bool) {
	n, ok := strings.CutSuffix(n, ".amazonaws.com")
	if !ok {
		return Answer{}, false
	}
	region := ""
	if i := strings.LastIndexByte(n, '.'); i > 0 && amazonRegion.MatchString(n[i+1:]) {
		n, region = n[:i], n[i+1:]
	}
	from, count, key := amazonRest, 1, n+"/"+region
	if n == "s3" || strings.HasSuffix(n, ".s3") { // whatever the bucket
		from, count, key = amazonS3, 4, "s3/"+region
	} else if !slices.Contains(amazonServices, n) {
		return Answer{}, false
	}
	var a Answer
	b := from.Addr().As4()
	for i := range count {
		x := m.Seed.Int("names/amazon/"+key+"/"+string(rune('a'+i)), 1<<(32-from.Bits()))
		c := b
		c[1], c[2], c[3] = b[1]|byte(x>>16), b[2]|byte(x>>8), byte(x)|1
		a.V4 = append(a.V4, netip.AddrFrom4(c))
	}
	return a, true
}
