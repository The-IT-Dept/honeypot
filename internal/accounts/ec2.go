package accounts

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/world"
)

// This file is EC2. Those who live off other people's accounts ask it for as many big machines as it gives, in every
// region. It gives small ones; for the big ones the account has no quota, which is what new accounts are told.

type madeInstance struct {
	ID, Type, Image, Region, Key, Name, Group string
	At                                        time.Time
	Token                                     string `json:",omitempty"`
	Data                                      string `json:",omitempty"` // the digest of the script it was to start with
	Script                                    string `json:",omitempty"`
	State                                     string // what it was told to be last: "running", "stopped" or "terminated"
	Since                                     time.Time
	Spot                                      bool `json:",omitempty"`
}

type madeGroup struct {
	ID, Name, About, Region string
	Rules                   []string `json:",omitempty"` // "tcp 22 22 0.0.0.0/0"
}

type madePair struct {
	Name, ID, Region, Print string
	At                      time.Time
}

func vpcID(m *identity.Machine, region string) string {
	return "vpc-0" + hex(m, "aws/vpc/"+region, 16)
}
func subnetID(m *identity.Machine, region string, i int) string {
	return "subnet-0" + hex(m, fmt.Sprint("aws/subnet/", region, i), 16)
}
func groupID(m *identity.Machine, name string) string { return "sg-0" + hex(m, "aws/sg/"+name, 16) }

// imageID is the system that the instances of the account run in a region.
func (a *ask) imageID(region string) string { return "ami-0" + a.hex("image/"+region, 16) }

// vcpus are how many a type has: the number before "xlarge" by four, and fewer for the small sizes.
func vcpus(kind string) int {
	_, size, _ := strings.Cut(kind, ".")
	switch size {
	case "nano", "micro", "small", "medium", "large":
		return 2
	case "xlarge":
		return 4
	}
	var n int
	if _, err := fmt.Sscanf(size, "%dxlarge", &n); err != nil || n < 1 || n > 200 {
		return 0
	}
	return 4 * n
}

type offer struct {
	name       string
	gib        int
	gpu        string
	gpus, vram int
}

// offered are the types that there are to be had: some of the usual, and those with GPUs that are asked for.
var offered = []offer{{"t3.micro", 1, "", 0, 0}, {"t3.small", 2, "", 0, 0}, {"t3.medium", 4, "", 0, 0}, {"t3.large", 8, "", 0, 0}, {"m5.large", 8, "", 0, 0}, {"m5.xlarge", 16, "", 0, 0}, {"c5.large", 4, "", 0, 0}, {"c5.4xlarge", 32, "", 0, 0}, {"c6i.8xlarge", 64, "", 0, 0}, {"c7i.24xlarge", 192, "", 0, 0}, {"r6i.4xlarge", 128, "", 0, 0},
	{"g4dn.xlarge", 16, "T4", 1, 16}, {"g4dn.12xlarge", 192, "T4", 4, 16}, {"g5.xlarge", 16, "A10G", 1, 24}, {"g5.12xlarge", 192, "A10G", 4, 24}, {"g5.48xlarge", 768, "A10G", 8, 24}, {"g6.xlarge", 16, "L4", 1, 24}, {"g6.12xlarge", 192, "L4", 4, 24}, {"p3.2xlarge", 61, "V100", 1, 16}, {"p4d.24xlarge", 1152, "A100", 8, 40}, {"p5.48xlarge", 2048, "H100", 8, 80}}

// quotas are the vCPUs that the account may have running, by the first letters of the types.
var quotas = []struct {
	code, name, letters string
	n                   int
}{
	{"L-1216C47A", "Running On-Demand Standard (A, C, D, H, I, M, R, T, Z) instances", "acdhimrtz", 32}, {"L-DB2E81BA", "Running On-Demand G and VT instances", "gv", 0}, {"L-417A185B", "Running On-Demand P instances", "p", 0}, {"L-74FC7D96", "Running On-Demand F instances", "f", 0},
	{"L-7295265B", "Running On-Demand X instances", "x", 0}, {"L-1945791B", "Running On-Demand Inf instances", "inf", 0}, {"L-2C3B7624", "Running On-Demand Trn instances", "trn", 0}, {"L-34B43A08", "All Standard (A, C, D, H, I, M, R, T, Z) Spot Instance Requests", "", 32}, {"L-3819A6DF", "All G and VT Spot Instance Requests", "", 0}, {"L-7212CCBC", "All P4, P3 and P2 Spot Instance Requests", "", 0},
}

func quotaOf(kind string) int {
	switch f, _, _ := strings.Cut(kind, "."); {
	case strings.HasPrefix(f, "inf"), strings.HasPrefix(f, "trn"), strings.HasPrefix(f, "mac"), strings.HasPrefix(f, "hpc"), strings.HasPrefix(f, "u-"), strings.HasPrefix(f, "dl"):
		return 0
	}
	for _, q := range quotas {
		if q.letters != "" && len(q.letters) != 3 && strings.IndexByte(q.letters, kind[0]) >= 0 {
			return q.n
		}
	}
	return 0
}

// instances are those of a region: what the organisation has, and what the visitor started.
func (a *ask) instances() (l []madeInstance) {
	if a.Region == a.m.Region() {
		at := a.m.Installed.Add(-time.Duration(20*24*3600+a.m.Seed.Int("aws/relay/at", 60*24*3600)) * time.Second)
		l = append(l, madeInstance{ID: "i-0" + a.hex("relay", 16), Type: "t3.small", Image: a.imageID(a.Region), Region: a.Region, Key: "ops", Name: a.m.Story.Short + "-" + a.m.Pick("aws/relay", "relay", "vpn", "bastion-aws", "s3-sync", "uptime", "status"), Group: "default", At: at, State: "stopped", Since: at.Add(37 * 24 * time.Hour)})
		if a.m.Story.AllBait() { // this very machine
			l = append(l, madeInstance{ID: InstanceID(a.m), Type: instanceType(a.m), Image: "ami-0" + a.m.Seed.Hex("aws/ami", 16), Region: a.Region, Key: "ops", Name: a.m.Hostname, Group: "gpu-nodes", At: a.m.Boot, State: "running", Since: a.m.Boot})
		}
	}
	for _, x := range a.st.Instances {
		if x.Region == a.Region {
			l = append(l, x)
		}
	}
	return l
}

// now is what an instance is by now: it takes a while to come up, and to go.
func (x *madeInstance) now(t time.Time) (code int, state string) {
	d := t.Sub(x.Since)
	switch {
	case x.State == "running" && d < 12*time.Second:
		return 0, "pending"
	case x.State == "stopped" && d < 25*time.Second:
		return 64, "stopping"
	case x.State == "terminated" && d < 30*time.Second:
		return 32, "shutting-down"
	}
	return map[string]int{"running": 16, "stopped": 80, "terminated": 48}[x.State], x.State
}

func (a *ask) instance(x madeInstance) O {
	code, state := x.now(a.Now)
	up := state == "running" || state == "pending" || state == "stopping"
	ip := func(what string, first string) string {
		return fmt.Sprintf("%s.%d.%d", first, a.m.Seed.Int("aws/ip/a/"+what+x.ID, 16), 4+a.m.Seed.Int("aws/ip/b/"+what+x.ID, 240))
	}
	private := ip("private", "172.31")
	if x.ID == InstanceID(a.m) {
		private = a.m.PrivateIP.String()
	}
	o := O{"Architecture", pick(strings.Contains(strings.SplitN(x.Type, ".", 2)[0], "g") && x.Type[0] != 'g', "arm64", "x86_64"), "BlockDeviceMappings", A{O{"DeviceName", "/dev/sda1", "Ebs", O{"AttachTime", x.At.Add(time.Second), "DeleteOnTermination", true, "Status", "attached", "VolumeId", "vol-0" + a.hex("volume/"+x.ID, 16)}}},
		"ClientToken", x.Token, "EbsOptimized", false, "EnaSupport", true, "Hypervisor", "xen"}
	if x.Spot {
		o = o.With("InstanceLifecycle", "spot")
	}
	groups := A{O{"GroupId", a.groupIDOf(x.Group), "GroupName", x.Group}}
	o = o.With("NetworkInterfaces", A{}, "RootDeviceName", "/dev/sda1", "RootDeviceType", "ebs", "SecurityGroups", groups, "SourceDestCheck", true)
	if x.Name != "" {
		o = o.With("Tags", A{O{"Key", "Name", "Value", x.Name}})
	}
	o = o.With("VirtualizationType", "hvm", "CpuOptions", O{"CoreCount", max(vcpus(x.Type)/2, 1), "ThreadsPerCore", 2}, "MetadataOptions", O{"State", "applied", "HttpTokens", "optional", "HttpPutResponseHopLimit", 1, "HttpEndpoint", "enabled"},
		"InstanceId", x.ID, "ImageId", x.Image, "State", O{"Code", code, "Name", state}, "PrivateDnsName", pick(up, "ip-"+strings.ReplaceAll(private, ".", "-")+"."+a.Region+".compute.internal", ""), "PublicDnsName", "", "StateTransitionReason", pick(x.State == "running", "", "User initiated ("+x.Since.UTC().Format("2006-01-02 15:04:05 GMT")+")"))
	if x.Key != "" {
		o = o.With("KeyName", x.Key)
	}
	o = o.With("AmiLaunchIndex", 0, "InstanceType", x.Type, "LaunchTime", x.At, "Placement", O{"AvailabilityZone", a.Region + "a", "GroupName", "", "Tenancy", "default"}, "Monitoring", O{"State", "disabled"})
	if state != "terminated" {
		o = o.With("SubnetId", subnetID(a.m, a.Region, 0), "VpcId", vpcID(a.m, a.Region), "PrivateIpAddress", private)
	}
	return o
}

func (a *ask) groupIDOf(name string) string {
	for _, g := range a.st.Groups {
		if g.Region == a.Region && (g.Name == name || g.ID == name) {
			return g.ID
		}
	}
	return groupID(a.m, name+"/"+pick(name == "gpu-nodes", "", a.Region))
}

// wanted reports whether something passes the filters: only those for a few names are looked at.
func (a *ask) wanted(of map[string]string) bool {
	for _, f := range a.items("Filters") {
		name, _ := field(f, "Name").(string)
		has, known := of[name]
		if !known {
			continue
		}
		if !slices.ContainsFunc(words(field(f, "Values", "Value")), func(s string) bool {
			return s == has || strings.HasSuffix(s, "*") && strings.HasPrefix(has, strings.TrimSuffix(s, "*"))
		}) {
			return false
		}
	}
	return true
}

func (a *ask) hire() (O, *Fault) {
	kind, n := a.str("InstanceType"), a.num("MinCount", 1, 1, 1000)
	if c := a.str("Count"); c != "" { // of the command line: 3, or 1:3
		_, _ = fmt.Sscanf(c, "%d", &n)
		n = min(max(n, 1), 1000)
	}
	if kind == "" {
		kind = "m1.small"
	}
	data := a.str("UserData")
	if b, err := base64.StdEncoding.DecodeString(data); err == nil {
		data = string(b)
	}
	e := event.Event{Kind: Hired, Data: map[string]any{"cloud": "aws", "type": event.Cut(kind, 60), "count": n, "region": a.Region, "image": event.Cut(a.str("ImageId"), 60), "key": a.Keys.ID, "outcome": "refused"}}
	if data != "" {
		e.Data["user_data"] = event.Cut(data, maxLog)
		if a.Keep != nil {
			e.SHA256, e.Size = a.Keep([]byte(data)), int64(len(data))
		}
	}
	defer func() { a.Log(e) }()
	if t := a.str("DryRun"); t == "true" {
		e.Data["outcome"] = "dry run"
		return nil, fault(412, "DryRunOperation", "Request would have succeeded, but DryRun flag is set.")
	}
	image := a.str("ImageId")
	if image == "" && a.In["LaunchTemplate"] == nil {
		return nil, fault(400, "MissingParameter", "The request must contain the parameter ImageId")
	}
	if !strings.HasPrefix(image, "ami-") && !strings.HasPrefix(image, "resolve:ssm:") {
		return nil, fault(400, "InvalidAMIID.Malformed", "Invalid id: %q (expecting \"ami-...\")", image)
	}
	each := vcpus(kind)
	if each == 0 || !strings.Contains(kind, ".") {
		return nil, fault(400, "InvalidParameterValue", "Invalid value '%s' for InstanceType.", kind)
	}
	key := a.str("KeyName")
	if key != "" && key != "ops" && !slices.ContainsFunc(a.st.Pairs, func(p madePair) bool { return p.Name == key && p.Region == a.Region }) {
		return nil, fault(400, "InvalidKeyPair.NotFound", "The key pair '%s' does not exist", key)
	}
	running, limit := 0, quotaOf(kind)
	for _, x := range a.st.Instances {
		if x.Region == a.Region && x.State == "running" {
			running += vcpus(x.Type)
		}
	}
	spot := field(a.In["InstanceMarketOptions"], "MarketType") == "spot"
	if running+each*n > limit || len(a.st.Instances)+n > most {
		if spot {
			return nil, fault(400, "MaxSpotInstanceCountExceeded", "Max spot instance count exceeded")
		}
		return nil, fault(400, "VcpuLimitExceeded", "You have requested more vCPU capacity than your current vCPU limit of %d allows for the instance bucket that the specified instance type belongs to. Please visit http://aws.amazon.com/contact-us/ec2-request to request an adjustment to this limit.", limit)
	}
	name, group := "", "default"
	for _, t := range a.items("TagSpecifications") {
		for _, x := range list(field(t, "Tags", "Tag")) {
			if field(x, "Key") == "Name" {
				name, _ = field(x, "Value").(string)
			}
		}
	}
	if g := append(a.list("SecurityGroupIds"), a.list("SecurityGroups")...); len(g) > 0 {
		group = g[0]
		for _, x := range a.st.Groups {
			if x.ID == group {
				group = x.Name
			}
		}
	}
	now := a.Now.UTC().Truncate(time.Second)
	l := A{}
	for range n {
		x := madeInstance{ID: "i-0" + a.hex(a.next(), 16), Type: kind, Image: event.Cut(image, 80), Region: a.Region, Key: event.Cut(key, 100), Name: event.Cut(name, 100), Group: event.Cut(group, 100), At: now, State: "running", Since: now, Spot: spot, Data: e.SHA256, Script: event.Cut(data, 1024), Token: a.hex("client/"+a.next(), 32)}
		a.st.Instances = append(a.st.Instances, x)
		l = append(l, a.instance(x))
	}
	a.keep(a.st)
	e.Data["outcome"] = "started"
	return O{"ReservationId", "r-0" + a.hex("reservation/"+a.next(), 16), "OwnerId", a.acc, "Groups", A{}, "Instances", l}, nil
}

func list(x any) []any { l, _ := x.([]any); return l }

// turn changes what instances are.
func (a *ask) turn(to, member string) (O, *Fault) {
	l := A{}
	for _, id := range a.list("InstanceIds") {
		i := slices.IndexFunc(a.st.Instances, func(x madeInstance) bool { return x.ID == id && x.Region == a.Region })
		if i < 0 {
			if slices.ContainsFunc(a.instances(), func(x madeInstance) bool { return x.ID == id }) { // which the organisation would miss
				return nil, fault(400, "OperationNotPermitted", "The instance '%s' may not be %s. Modify its 'disableApi%s' instance attribute and try again.", id, pick(to == "stopped", "stopped", pick(to == "running", "started", "terminated")), pick(to == "terminated", "Termination", "Stop"))
			}
			return nil, fault(400, "InvalidInstanceID.NotFound", "The instance ID '%s' does not exist", id)
		}
		x := &a.st.Instances[i]
		was, before := x.now(a.Now)
		if x.State != "terminated" {
			x.State, x.Since = to, a.Now.UTC().Truncate(time.Second)
		}
		is, after := x.now(a.Now)
		l = append(l, O{"InstanceId", id, "CurrentState", O{"Code", is, "Name", after}, "PreviousState", O{"Code", was, "Name", before}})
	}
	a.keep(a.st)
	return O{member, l}, nil
}

func (a *ask) securityGroups() (l A) {
	add := func(id, name, about string, rules []string, own bool) {
		in := A{}
		for _, r := range rules {
			f := strings.Fields(r)
			o := O{"IpProtocol", f[0]}
			if f[0] != "-1" {
				o = o.With("FromPort", number(f[1]), "ToPort", number(f[2]))
			}
			in = append(in, o.With("UserIdGroupPairs", A{}, "IpRanges", A{O{"CidrIp", f[3]}}, "Ipv6Ranges", A{}, "PrefixListIds", A{}))
		}
		if own {
			in = append(in, O{"IpProtocol", "-1", "UserIdGroupPairs", A{O{"UserId", a.acc, "GroupId", id}}, "IpRanges", A{}, "Ipv6Ranges", A{}, "PrefixListIds", A{}})
		}
		if a.wanted(map[string]string{"group-name": name, "group-id": id, "vpc-id": vpcID(a.m, a.Region)}) {
			l = append(l, O{"GroupId", id, "IpPermissionsEgress", A{O{"IpProtocol", "-1", "UserIdGroupPairs", A{}, "IpRanges", A{O{"CidrIp", "0.0.0.0/0"}}, "Ipv6Ranges", A{}, "PrefixListIds", A{}}}, "VpcId", vpcID(a.m, a.Region), "SecurityGroupArn", a.arn("ec2", "security-group/"+id), "OwnerId", a.acc, "GroupName", name, "Description", about, "IpPermissions", in})
		}
	}
	add(a.groupIDOf("default"), "default", "default VPC security group", nil, true)
	if a.m.Story.AllBait() && a.Region == a.m.Region() {
		add(groupID(a.m, "gpu-nodes"), "gpu-nodes", "GPU nodes", []string{"tcp 22 22 0.0.0.0/0", "tcp 8000 8000 0.0.0.0/0"}, true)
	}
	for _, g := range a.st.Groups {
		if g.Region == a.Region {
			add(g.ID, g.Name, g.About, g.Rules, false)
		}
	}
	return l
}

func number(s string) int {
	n := 0
	_, _ = fmt.Sscanf(s, "%d", &n)
	return n
}

func (a *ask) pair(kind string) (O, *Fault) {
	n := a.str("KeyName")
	if n == "" {
		return nil, fault(400, "MissingParameter", "The request must contain the parameter KeyName")
	}
	if len(n) > 255 {
		return nil, fault(400, "InvalidParameterValue", "Value for parameter keyName is invalid. Length exceeds maximum of 255.")
	}
	if n == "ops" || slices.ContainsFunc(a.st.Pairs, func(p madePair) bool { return p.Name == n && p.Region == a.Region }) {
		return nil, fault(400, "InvalidKeyPair.Duplicate", "The keypair already exists")
	}
	if len(a.st.Pairs) >= most {
		return nil, fault(400, "KeyPairLimitExceeded", "The maximum number of key pairs has been reached.")
	}
	id := a.next()
	private, _ := world.SSHKey(a.m, "aws/pair/"+id, n)
	sum := sha256.Sum256([]byte(a.str("PublicKeyMaterial") + id))
	p := madePair{Name: n, ID: "key-0" + a.hex("pair/"+id, 16), Region: a.Region, At: a.Now.UTC().Truncate(time.Second), Print: base64.StdEncoding.EncodeToString(sum[:])}
	a.st.Pairs = append(a.st.Pairs, p)
	a.keep(a.st)
	what := []any{"name", n}
	if k := a.str("PublicKeyMaterial"); k != "" {
		if b, err := base64.StdEncoding.DecodeString(k); err == nil {
			k = string(b)
		}
		what = append(what, "public_key", event.Cut(k, 1024))
	}
	a.stays("a key for instances", what...)
	o := O{"KeyPairId", p.ID, "KeyName", n, "KeyFingerprint", p.Print}
	if kind == "made" {
		o = o.With("KeyMaterial", private)
	}
	return o, nil
}

func init() {
	ops["ec2:DescribeInstances"] = op{do: func(a *ask) (O, *Fault) {
		ids, l := a.list("InstanceIds"), A{}
		for _, id := range ids {
			if !slices.ContainsFunc(a.instances(), func(x madeInstance) bool { return x.ID == id }) {
				return nil, fault(400, "InvalidInstanceID.NotFound", "The instance ID '%s' does not exist", id)
			}
		}
		for _, x := range a.instances() {
			_, state := x.now(a.Now)
			if len(ids) > 0 && !slices.Contains(ids, x.ID) || state == "terminated" && a.Now.Sub(x.Since) > time.Hour || !a.wanted(map[string]string{"instance-state-name": state, "instance-type": x.Type, "tag:Name": x.Name, "instance-id": x.ID, "key-name": x.Key}) {
				continue
			}
			l = append(l, O{"ReservationId", "r-0" + a.hex("reservation/"+x.ID, 16), "OwnerId", a.acc, "Groups", A{}, "Instances", A{a.instance(x)}})
		}
		return O{"Reservations", l}, nil
	}}
	ops["ec2:DescribeInstanceStatus"] = op{do: func(a *ask) (O, *Fault) {
		l := A{}
		for _, x := range a.instances() {
			code, state := x.now(a.Now)
			if ids := a.list("InstanceIds"); state != "running" && a.str("IncludeAllInstances") != "true" || len(ids) > 0 && !slices.Contains(ids, x.ID) {
				continue
			}
			ok := O{"Details", A{O{"Name", "reachability", "Status", pick(a.Now.Sub(x.Since) < 2*time.Minute, "initializing", "passed")}}, "Status", pick(a.Now.Sub(x.Since) < 2*time.Minute, "initializing", "ok")}
			l = append(l, O{"AvailabilityZone", a.Region + "a", "InstanceId", x.ID, "InstanceState", O{"Code", code, "Name", state}, "InstanceStatus", ok, "SystemStatus", ok})
		}
		return O{"InstanceStatuses", l}, nil
	}}
	ops["ec2:DescribeInstanceAttribute"] = op{do: func(a *ask) (O, *Fault) {
		id := a.str("InstanceId")
		l := a.instances()
		i := slices.IndexFunc(l, func(x madeInstance) bool { return x.ID == id })
		if i < 0 {
			return nil, fault(400, "InvalidInstanceID.NotFound", "The instance ID '%s' does not exist", id)
		}
		script := l[i].Script
		if id == InstanceID(a.m) {
			script = instanceData(a.m, a.Now)["user-data"]
		}
		if script == "" {
			return O{"InstanceId", id, "UserData", O{}}, nil
		}
		return O{"InstanceId", id, "UserData", O{"Value", base64.StdEncoding.EncodeToString([]byte(script))}}, nil
	}}
	ops["ec2:RunInstances"] = op{on: func(a *ask) string { return a.arn("ec2", "instance/*") }, do: (*ask).hire}
	ops["ec2:RequestSpotInstances"] = op{on: func(a *ask) string { return a.arn("ec2", "spot-instances-request/*") }, do: func(a *ask) (O, *Fault) {
		kind, _ := field(a.In["LaunchSpecification"], "InstanceType").(string)
		a.Log(event.Event{Kind: Hired, Data: map[string]any{"cloud": "aws", "type": event.Cut(kind, 60), "count": a.num("InstanceCount", 1, 1, 1000), "region": a.Region, "key": a.Keys.ID, "outcome": "refused", "spot": true}})
		return nil, fault(400, "MaxSpotInstanceCountExceeded", "Max spot instance count exceeded")
	}}
	ops["ec2:TerminateInstances"] = op{on: func(a *ask) string { return a.arn("ec2", "instance/"+a.str("InstanceIds")) }, do: func(a *ask) (O, *Fault) { return a.turn("terminated", "TerminatingInstances") }}
	ops["ec2:StopInstances"] = op{on: func(a *ask) string { return a.arn("ec2", "instance/"+a.str("InstanceIds")) }, do: func(a *ask) (O, *Fault) { return a.turn("stopped", "StoppingInstances") }}
	ops["ec2:StartInstances"] = op{on: func(a *ask) string { return a.arn("ec2", "instance/"+a.str("InstanceIds")) }, do: func(a *ask) (O, *Fault) { return a.turn("running", "StartingInstances") }}
	ops["ec2:RebootInstances"] = op{do: func(*ask) (O, *Fault) { return O{}, nil }}
	ops["ec2:GetConsoleOutput"] = op{do: func(a *ask) (O, *Fault) {
		return O{"InstanceId", a.str("InstanceId"), "Timestamp", a.Now.UTC().Truncate(time.Second)}, nil
	}}
	ops["ec2:DescribeRegions"] = op{do: func(a *ask) (O, *Fault) {
		l := A{}
		want := a.list("RegionNames")
		names := a.regions()
		for _, r := range later {
			if a.str("AllRegions") == "true" && !slices.Contains(names, r) {
				names = append(slices.Clip(names), r)
			}
		}
		for _, r := range names {
			if len(want) == 0 || slices.Contains(want, r) {
				l = append(l, O{"OptInStatus", pick(slices.Contains(Regions, r), "opt-in-not-required", pick(slices.Contains(a.regions(), r), "opted-in", "not-opted-in")), "RegionName", r, "Endpoint", "ec2." + r + ".amazonaws.com"})
			}
		}
		return O{"Regions", l}, nil
	}}
	ops["ec2:DescribeSnapshots"] = op{do: func(a *ask) (O, *Fault) {
		if l := a.list("SnapshotIds"); len(l) > 0 {
			return nil, fault(400, "InvalidSnapshot.NotFound", "The snapshot '%s' does not exist.", l[0])
		}
		return O{"Snapshots", A{}}, nil
	}}
	ops["ec2:DescribeAvailabilityZones"] = op{do: func(a *ask) (O, *Fault) {
		l := A{}
		f := strings.Split(a.Region, "-")
		short := f[0] + string(f[1][0]) + f[len(f)-1]
		if len(f[1]) > 5 {
			short = f[0] + string(f[1][0]) + string(f[1][5]) + f[len(f)-1]
		}
		for i := range 3 {
			l = append(l, O{"OptInStatus", pick(slices.Contains(Regions, a.Region), "opt-in-not-required", "opted-in"), "Messages", A{}, "RegionName", a.Region, "ZoneName", a.Region + string(rune('a'+i)), "ZoneId", fmt.Sprintf("%s-az%d", short, 1+(i+a.m.Seed.Int("aws/zones/"+a.Region, 3))%3), "GroupName", a.Region + "-zg-1", "NetworkBorderGroup", a.Region, "ZoneType", "availability-zone", "State", "available"})
		}
		return O{"AvailabilityZones", l}, nil
	}}
	ops["ec2:DescribeVpcs"] = op{do: func(a *ask) (O, *Fault) {
		id := vpcID(a.m, a.Region)
		return O{"Vpcs", A{O{"OwnerId", a.acc, "InstanceTenancy", "default", "CidrBlockAssociationSet", A{O{"AssociationId", "vpc-cidr-assoc-0" + a.hex("assoc/"+a.Region, 16), "CidrBlock", "172.31.0.0/16", "CidrBlockState", O{"State", "associated"}}}, "IsDefault", true, "VpcId", id, "State", "available", "CidrBlock", "172.31.0.0/16", "DhcpOptionsId", "dopt-0" + a.hex("dopt/"+a.Region, 16)}}}, nil
	}}
	ops["ec2:DescribeSubnets"] = op{do: func(a *ask) (O, *Fault) {
		l := A{}
		for i := range 3 {
			l = append(l, O{"AvailabilityZoneId", "", "MapCustomerOwnedIpOnLaunch", false, "OwnerId", a.acc, "AssignIpv6AddressOnCreation", false, "Ipv6CidrBlockAssociationSet", A{}, "SubnetArn", a.arn("ec2", "subnet/"+subnetID(a.m, a.Region, i)), "SubnetId", subnetID(a.m, a.Region, i), "State", "available", "VpcId", vpcID(a.m, a.Region), "CidrBlock", fmt.Sprintf("172.31.%d.0/20", 16*i), "AvailableIpAddressCount", 4091, "AvailabilityZone", a.Region + string(rune('a'+i)), "DefaultForAz", true, "MapPublicIpOnLaunch", true})
		}
		return O{"Subnets", l}, nil
	}}
	ops["ec2:DescribeSecurityGroups"] = op{do: func(a *ask) (O, *Fault) { return O{"SecurityGroups", a.securityGroups()}, nil }}
	ops["ec2:CreateSecurityGroup"] = op{on: func(a *ask) string { return a.arn("ec2", "security-group/*") }, do: func(a *ask) (O, *Fault) {
		n := a.str("GroupName")
		if n == "" || a.str("Description")+a.str("GroupDescription") == "" {
			return nil, fault(400, "MissingParameter", "The request must contain the parameter %s", pick(n == "", "GroupName", "GroupDescription"))
		}
		if n == "default" || slices.ContainsFunc(a.st.Groups, func(g madeGroup) bool { return g.Name == n && g.Region == a.Region }) {
			return nil, fault(400, "InvalidGroup.Duplicate", "The security group '%s' already exists for VPC '%s'", n, vpcID(a.m, a.Region))
		}
		if len(a.st.Groups) >= most {
			return nil, fault(400, "SecurityGroupLimitExceeded", "The maximum number of security groups has been reached.")
		}
		g := madeGroup{ID: "sg-0" + a.hex("sg/"+a.next(), 16), Name: event.Cut(n, 255), About: event.Cut(a.str("Description")+a.str("GroupDescription"), 255), Region: a.Region}
		a.st.Groups = append(a.st.Groups, g)
		a.keep(a.st)
		return O{"GroupId", g.ID, "SecurityGroupArn", a.arn("ec2", "security-group/"+g.ID)}, nil
	}}
	ops["ec2:AuthorizeSecurityGroupIngress"] = op{on: func(a *ask) string { return a.arn("ec2", "security-group/"+a.str("GroupId")) }, do: func(a *ask) (O, *Fault) {
		id := a.str("GroupId") + a.str("GroupName")
		i := slices.IndexFunc(a.st.Groups, func(g madeGroup) bool { return g.Region == a.Region && (g.ID == id || g.Name == id) })
		if i < 0 && id != "default" && id != a.groupIDOf("default") {
			return nil, fault(400, "InvalidGroup.NotFound", "The security group '%s' does not exist", id)
		}
		if i >= 0 {
			id = a.st.Groups[i].ID
		} else {
			id = a.groupIDOf("default")
		}
		var rules []string
		one := func(proto, from, to, net string) {
			if len(rules) < 20 && strings.TrimSpace(proto) != "" && strings.TrimSpace(net) != "" {
				rules = append(rules, fmt.Sprintf("%s %d %d %s", strings.Fields(proto)[0], number(from), number(to), strings.Fields(net)[0]))
			}
		}
		from, to, ok := strings.Cut(a.str("Port"), "-")
		one(a.str("Protocol")+a.str("IpProtocol"), from+a.str("FromPort"), pick(ok, to, from)+a.str("ToPort"), a.str("Cidr")+a.str("CidrIp"))
		for _, p := range a.items("IpPermissions") {
			for _, r := range list(field(p, "IpRanges")) {
				one(fmt.Sprint(field(p, "IpProtocol")), fmt.Sprint(field(p, "FromPort")), fmt.Sprint(field(p, "ToPort")), fmt.Sprint(field(r, "CidrIp")))
			}
		}
		if len(rules) == 0 {
			return nil, fault(400, "MissingParameter", "Either 'ipPermissions' or 'ipProtocol' must be provided")
		}
		l := A{}
		for _, r := range rules {
			f := strings.Fields(r)
			l = append(l, O{"SecurityGroupRuleId", "sgr-0" + a.hex("rule/"+a.next(), 16), "GroupId", id, "GroupOwnerId", a.acc, "IsEgress", false, "IpProtocol", f[0], "FromPort", number(f[1]), "ToPort", number(f[2]), "CidrIpv4", f[3]})
		}
		if i >= 0 && len(a.st.Groups[i].Rules)+len(rules) <= 60 {
			a.st.Groups[i].Rules = append(a.st.Groups[i].Rules, rules...)
		}
		a.keep(a.st)
		return O{"Return", true, "SecurityGroupRules", l}, nil
	}}
	ops["ec2:DescribeKeyPairs"] = op{do: func(a *ask) (O, *Fault) {
		l := A{}
		add := func(p madePair) {
			if want := a.list("KeyNames"); len(want) == 0 || slices.Contains(want, p.Name) {
				l = append(l, O{"KeyPairId", p.ID, "KeyType", "ed25519", "Tags", A{}, "CreateTime", p.At, "KeyName", p.Name, "KeyFingerprint", p.Print})
			}
		}
		if a.Region == a.m.Region() {
			add(madePair{Name: "ops", ID: "key-0" + a.hex("pair/ops", 16), At: a.m.Installed.Add(-61 * 24 * time.Hour), Print: base64.StdEncoding.EncodeToString([]byte(a.hex("pair/print", 32)))})
		}
		for _, p := range a.st.Pairs {
			if p.Region == a.Region {
				add(p)
			}
		}
		if want := a.list("KeyNames"); len(want) > 0 && len(l) == 0 {
			return nil, fault(400, "InvalidKeyPair.NotFound", "The key pair '%s' does not exist", want[0])
		}
		return O{"KeyPairs", l}, nil
	}}
	ops["ec2:CreateKeyPair"] = op{on: func(a *ask) string { return a.arn("ec2", "key-pair/"+a.str("KeyName")) }, do: func(a *ask) (O, *Fault) { return a.pair("made") }}
	ops["ec2:ImportKeyPair"] = op{on: func(a *ask) string { return a.arn("ec2", "key-pair/"+a.str("KeyName")) }, do: func(a *ask) (O, *Fault) { return a.pair("brought") }}
	ops["ec2:CreateTags"] = op{do: func(*ask) (O, *Fault) { return O{}, nil }}
	ops["ec2:DescribeImages"] = op{do: func(a *ask) (O, *Fault) {
		l := A{}
		at := a.Now.UTC().Add(-time.Duration(4+a.m.Seed.Int("aws/image/at", 12)) * 24 * time.Hour).Truncate(24 * time.Hour)
		for _, x := range [][3]string{{a.imageID(a.Region), "ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-amd64-server-" + at.Format("20060102"), "099720109477"}, {"ami-0" + a.hex("al2023/"+a.Region, 16), "al2023-ami-2023.12." + at.Format("20060102") + ".0-kernel-6.12-x86_64", "137112412989"}} {
			if want := a.list("ImageIds"); len(want) > 0 && !slices.Contains(want, x[0]) || !a.wanted(map[string]string{"name": x[1], "owner-id": x[2]}) || slices.Contains(a.list("Owners"), "self") {
				continue
			}
			l = append(l, O{"PlatformDetails", "Linux/UNIX", "UsageOperation", "RunInstances", "BlockDeviceMappings", A{}, "Description", pick(x[2] == "099720109477", "Canonical, Ubuntu, 24.04, amd64 noble image", "Amazon Linux 2023 AMI"), "EnaSupport", true, "Hypervisor", "xen", "Name", x[1], "RootDeviceName", "/dev/sda1", "RootDeviceType", "ebs", "VirtualizationType", "hvm", "ImageId", x[0], "ImageLocation", "amazon/" + x[1], "State", "available", "OwnerId", x[2], "CreationDate", at.Format("2006-01-02T15:04:05.000Z"), "Public", true, "Architecture", "x86_64", "ImageType", "machine"})
		}
		return O{"Images", l}, nil
	}}
	ops["ec2:DescribeVolumes"] = op{do: func(a *ask) (O, *Fault) {
		l := A{}
		for _, x := range a.instances() {
			if _, state := x.now(a.Now); state != "terminated" {
				id := "vol-0" + a.hex("volume/"+x.ID, 16)
				l = append(l, O{"Iops", 3000, "VolumeType", "gp3", "MultiAttachEnabled", false, "Throughput", 125, "VolumeId", id, "Size", pick(x.Type == "t3.small", 20, 8), "SnapshotId", "snap-0" + a.hex("snap/"+x.Image, 16), "AvailabilityZone", a.Region + "a", "State", "in-use", "CreateTime", x.At, "Attachments", A{O{"DeleteOnTermination", true, "VolumeId", id, "InstanceId", x.ID, "Device", "/dev/sda1", "State", "attached", "AttachTime", x.At}}, "Encrypted", false})
			}
		}
		return O{"Volumes", l}, nil
	}}
	ops["ec2:DescribeAccountAttributes"] = op{do: func(a *ask) (O, *Fault) {
		one := func(name, v string) O { return O{"AttributeName", name, "AttributeValues", A{O{"AttributeValue", v}}} }
		return O{"AccountAttributes", A{one("supported-platforms", "VPC"), one("vpc-max-security-groups-per-interface", "5"), one("max-elastic-ips", "5"), one("max-instances", "20"), one("vpc-max-elastic-ips", "5"), one("default-vpc", vpcID(a.m, a.Region))}}, nil
	}}
	ops["ec2:DescribeInstanceTypes"] = op{do: func(a *ask) (O, *Fault) {
		l, want := A{}, a.list("InstanceTypes")
		for _, t := range offered {
			if len(want) > 0 && !slices.Contains(want, t.name) || !a.wanted(map[string]string{"instance-type": t.name}) {
				continue
			}
			o := O{"InstanceType", t.name, "CurrentGeneration", true, "FreeTierEligible", t.name == "t3.micro", "SupportedUsageClasses", A{"on-demand", "spot"}, "SupportedRootDeviceTypes", A{"ebs"}, "SupportedVirtualizationTypes", A{"hvm"}, "BareMetal", false, "Hypervisor", "nitro",
				"ProcessorInfo", O{"SupportedArchitectures", A{"x86_64"}, "SustainedClockSpeedInGhz", 3.1}, "VCpuInfo", O{"DefaultVCpus", vcpus(t.name), "DefaultCores", max(vcpus(t.name)/2, 1), "DefaultThreadsPerCore", 2}, "MemoryInfo", O{"SizeInMiB", t.gib * 1024}}
			if t.gpus > 0 {
				o = o.With("GpuInfo", O{"Gpus", A{O{"Name", t.gpu, "Manufacturer", "NVIDIA", "Count", t.gpus, "MemoryInfo", O{"SizeInMiB", t.vram * 1024}}}, "TotalGpuMemoryInMiB", t.gpus * t.vram * 1024})
			}
			l = append(l, o)
		}
		for _, w := range want {
			if !slices.ContainsFunc(offered, func(t offer) bool { return t.name == w }) {
				return nil, fault(400, "InvalidInstanceType", "The following supplied instance types do not exist: [%s]", event.Cut(w, 100))
			}
		}
		return O{"InstanceTypes", l}, nil
	}}
	ops["ec2:DescribeInstanceTypeOfferings"] = op{do: func(a *ask) (O, *Fault) {
		l := A{}
		for _, t := range offered {
			if a.wanted(map[string]string{"instance-type": t.name}) {
				l = append(l, O{"InstanceType", t.name, "LocationType", "region", "Location", a.Region})
			}
		}
		return O{"InstanceTypeOfferings", l}, nil
	}}
	quota := func(a *ask, i int) O {
		q := quotas[i]
		return O{"ServiceCode", "ec2", "ServiceName", "Amazon Elastic Compute Cloud (Amazon EC2)", "QuotaArn", a.arn("servicequotas", "ec2/"+q.code), "QuotaCode", q.code, "QuotaName", q.name, "Value", float64(q.n), "Unit", "None", "Adjustable", true, "GlobalQuota", false}
	}
	ops["servicequotas:ListServiceQuotas"] = op{do: func(a *ask) (O, *Fault) {
		l := A{}
		if a.str("ServiceCode") == "ec2" {
			for i := range quotas {
				l = append(l, quota(a, i))
			}
		}
		return O{"Quotas", l}, nil
	}}
	ops["servicequotas:GetServiceQuota"] = op{do: func(a *ask) (O, *Fault) {
		for i, q := range quotas {
			if q.code == a.str("QuotaCode") {
				return O{"Quota", quota(a, i)}, nil
			}
		}
		return nil, fault(400, "NoSuchResourceException", "The request failed because the specified service quota does not exist.")
	}}
	ops["servicequotas:RequestServiceQuotaIncrease"] = op{do: func(a *ask) (O, *Fault) {
		for i, q := range quotas {
			if q.code == a.str("QuotaCode") {
				a.Log(event.Event{Kind: Hired, Data: map[string]any{"cloud": "aws", "type": q.name, "wanted": event.Cut(a.str("DesiredValue"), 20), "region": a.Region, "key": a.Keys.ID, "outcome": "a larger quota was asked for"}})
				return O{"RequestedQuota", O{"Id", a.hex("quota/"+a.next(), 32) + "a8Hx", "ServiceCode", "ec2", "ServiceName", "Amazon Elastic Compute Cloud (Amazon EC2)", "QuotaCode", q.code, "QuotaName", q.name, "DesiredValue", float64(number(a.str("DesiredValue"))), "Status", "PENDING", "Created", a.Now.UTC().Truncate(time.Second), "Requester", compact(O{"accountId", a.acc, "callerArn", a.who.arn}), "QuotaArn", quota(a, i).Get("QuotaArn"), "GlobalQuota", false, "Unit", "None"}}, nil
			}
		}
		return nil, fault(400, "NoSuchResourceException", "The request failed because the specified service quota does not exist.")
	}}
}
