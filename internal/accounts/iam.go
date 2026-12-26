package accounts

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/world"
)

// This file is STS and IAM: who one is, and who else there is. Making a user or a key is what those do who mean to stay,
// so it works, for whoever made it, and is recorded.

func groupNames(m *identity.Machine) [3]string {
	return [3]string{m.Pick("aws/group/admins", "admins", "administrators", "platform-admins", "infra-admins", "ops"), m.Story.Team, m.Pick("aws/group/ci", "ci", "automation", "deployers", "bots", "service-users")}
}

var managedPolicy = regexp.MustCompile(`^arn:aws:iam::aws:policy/[\w+=,.@/-]{1,160}$`)

var goodUser = regexp.MustCompile(`^[\w+=,.@-]{1,64}$`)

// userAt finds a user, the organisation's or one that the visitor made.
func (a *ask) userAt(name string) (O, bool) {
	s := world.Staff(a.m)
	i := slices.Index(s[:], name)
	u := a.st.Users[name]
	if i < 0 && (u == nil || !u.Made) || a.st.gone("user/"+name) {
		return nil, false
	}
	at := a.m.Installed.Add(-time.Duration((40+90*(2-i))*24*3600+a.m.Seed.Int("aws/user/"+name, 40*24*3600)) * time.Second)
	if i < 0 {
		at = u.At
	}
	o := O{"Path", "/", "UserName", name, "UserId", iamID(a.m, "AIDA", name), "Arn", "arn:aws:iam::" + a.acc + ":user/" + name, "CreateDate", at}
	if i == 0 || i == 1 {
		o = o.With("PasswordLastUsed", a.Now.Add(-time.Duration(20+a.m.Seed.Int("aws/seen/"+name, 200))*time.Hour))
	}
	return o, true
}

func (a *ask) users() (l A) {
	names := world.Staff(a.m)
	all := names[:]
	for n, u := range a.st.Users {
		if u.Made {
			all = append(all, n)
		}
	}
	slices.Sort(all)
	for _, n := range slices.Compact(all) {
		if u, ok := a.userAt(n); ok {
			l = append(l, u)
		}
	}
	return l
}

func (a *ask) groupsOf(user string) (l []string) {
	g := groupNames(a.m)
	if i := slices.Index(func() []string { s := world.Staff(a.m); return s[:] }(), user); i >= 0 {
		l = append(l, g[i])
	}
	if u := a.st.Users[user]; u != nil {
		l = append(l, u.Groups...)
	}
	return l
}

func (a *ask) group(name string) O {
	return O{"Path", "/", "GroupName", name, "GroupId", iamID(a.m, "AGPA", name), "Arn", "arn:aws:iam::" + a.acc + ":group/" + name, "CreateDate", a.m.Installed.Add(-300*24*time.Hour - time.Duration(a.m.Seed.Int("aws/group/"+name, 99999))*time.Second)}
}

// keysOf are the access keys of a user.
func (a *ask) keysOf(user string) (l A) {
	b := world.Bait(a.m)
	if user == world.Staff(a.m)[2] && !a.st.gone("key/"+b.AWSID) {
		u, _ := a.userAt(user)
		at, _ := u.Get("CreateDate").(time.Time)
		l = append(l, O{"UserName", user, "AccessKeyId", b.AWSID, "Status", "Active", "CreateDate", at.Add(9 * time.Second)})
	}
	for _, k := range a.st.Keys {
		if k.User == user {
			l = append(l, O{"UserName", user, "AccessKeyId", k.ID, "Status", pick(k.Off, "Inactive", "Active"), "CreateDate", k.At})
		}
	}
	return l
}

type role struct{ name, service, about string }

func (a *ask) roles() []role {
	return []role{{"AWSServiceRoleForSupport", "support.amazonaws.com", "Enables resource access for AWS to provide billing, administrative and support services"}, {"AWSServiceRoleForTrustedAdvisor", "trustedadvisor.amazonaws.com", "Access for the AWS Trusted Advisor Service to help reduce cost, increase performance, and improve security of your AWS environment."},
		{world.NodeRole(a.m), "ec2.amazonaws.com", ""}, {lambdaRole(a.m), "lambda.amazonaws.com", ""}}
}

func lambdaRole(m *identity.Machine) string { return m.Story.Short + "-lambda" }

func (a *ask) roleAt(r role) O {
	path := pick(strings.HasPrefix(r.name, "AWSServiceRole"), "/aws-service-role/"+r.service+"/", "/")
	o := O{"Path", path, "RoleName", r.name, "RoleId", iamID(a.m, "AROA", r.name), "Arn", "arn:aws:iam::" + a.acc + ":role" + path + r.name, "CreateDate", a.m.Installed.Add(-280*24*time.Hour - time.Duration(a.m.Seed.Int("aws/role/"+r.name, 999999))*time.Second),
		"AssumeRolePolicyDocument", policyDoc(O{"Version", "2012-10-17", "Statement", A{O{"Effect", "Allow", "Principal", O{"Service", r.service}, "Action", "sts:AssumeRole"}}})}
	if r.about != "" {
		o = o.With("Description", r.about)
	}
	return o.With("MaxSessionDuration", 3600)
}

// policyDoc is a policy, which the wire has as text in the escapes of an address and the clients take apart.
type policyDoc O

func (a *ask) noSuch(what, name string) *Fault {
	return fault(404, "NoSuchEntity", "The %s with name %s cannot be found.", what, name)
}

// wantUser is the user that an operation is about, or the one who asks.
func (a *ask) wantUser() (string, *Fault) {
	n := a.str("UserName")
	if n == "" {
		if a.who.user == "" {
			return "", fault(400, "ValidationError", "Must specify userName when calling with non-User credentials")
		}
		n = a.who.user
	}
	if _, ok := a.userAt(n); !ok {
		return "", a.noSuch("user", n)
	}
	return n, nil
}

func (a *ask) change(user string) *madeUser {
	u := a.st.Users[user]
	if u == nil {
		u = &madeUser{}
		a.st.Users[user] = u
	}
	return u
}

func onUser(a *ask) string {
	n := a.str("UserName")
	if n == "" {
		n = a.who.user
	}
	return "arn:aws:iam::" + a.acc + ":user/" + n
}

func ofPolicy(p string) O {
	return O{"PolicyName", p[strings.LastIndexByte(p, '/')+1:], "PolicyArn", p}
}

func tooMany(what string, n int) *Fault {
	return fault(409, "LimitExceeded", "Cannot exceed quota for %s: %d", what, n)
}

// ofUser makes an operation on one user.
func ofUser(do func(a *ask, user string) (O, *Fault)) op {
	return op{on: onUser, do: func(a *ask) (O, *Fault) {
		n, f := a.wantUser()
		if f != nil {
			return nil, f
		}
		return do(a, n)
	}}
}

func (a *ask) credentials(kind, user, as string, hours float64) (O, *Fault) {
	if len(a.st.Keys) >= 2*most {
		return nil, fault(400, "Throttling", "Rate exceeded")
	}
	k := world.MadeKeys(a.m, kind, a.next(), a.st.N)
	ends := a.Now.UTC().Add(time.Duration(hours * float64(time.Hour))).Truncate(time.Second)
	a.st.Keys = append(a.st.Keys, madeKey{ID: k.ID, User: user, As: as, At: a.Now.UTC().Truncate(time.Second), Ends: ends})
	a.keep(a.st)
	return O{"AccessKeyId", k.ID, "SecretAccessKey", k.Secret, "SessionToken", k.Token, "Expiration", ends}, nil
}

func init() {
	ops["sts:GetCallerIdentity"] = op{do: func(a *ask) (O, *Fault) { return O{"UserId", a.who.id, "Account", a.acc, "Arn", a.who.arn}, nil }}
	ops["sts:GetAccessKeyInfo"] = op{do: func(a *ask) (O, *Fault) { return O{"Account", a.acc}, nil }}
	ops["sts:GetSessionToken"] = op{do: func(a *ask) (O, *Fault) {
		if a.who.user == "" || a.who.temporary {
			return nil, fault(403, "AccessDenied", "Cannot call GetSessionToken with session credentials")
		}
		c, f := a.credentials("ASIA", a.who.user, "", float64(a.num("DurationSeconds", 43200, 900, 129600))/3600)
		return O{"Credentials", c}, f
	}}
	ops["sts:GetFederationToken"] = op{on: func(a *ask) string { return "arn:aws:sts::" + a.acc + ":federated-user/" + a.str("Name") }, do: func(a *ask) (O, *Fault) {
		if a.who.user == "" || a.who.temporary {
			return nil, fault(403, "AccessDenied", "Cannot call GetFederationToken with session credentials")
		}
		c, f := a.credentials("ASIA", a.who.user, "", float64(a.num("DurationSeconds", 43200, 900, 129600))/3600)
		if f == nil {
			a.stays("a session that outlives the key", "name", a.str("Name"), "made", c[1])
		}
		return O{"Credentials", c, "FederatedUser", O{"FederatedUserId", a.acc + ":" + a.str("Name"), "Arn", "arn:aws:sts::" + a.acc + ":federated-user/" + a.str("Name")}, "PackedPolicySize", 0}, f
	}}
	ops["sts:AssumeRole"] = op{on: func(a *ask) string { return a.str("RoleArn") }, do: func(a *ask) (O, *Fault) {
		// What a role trusts are the services, and nobody who has a key.
		return nil, fault(403, "AccessDenied", "User: %s is not authorized to perform: sts:AssumeRole on resource: %s", a.who.arn, a.str("RoleArn"))
	}}

	ops["iam:GetUser"] = ofUser(func(a *ask, n string) (O, *Fault) { u, _ := a.userAt(n); return O{"User", u}, nil })
	ops["iam:ListUsers"] = op{on: func(a *ask) string { return "arn:aws:iam::" + a.acc + ":user/" }, do: func(a *ask) (O, *Fault) { return O{"Users", a.users()}, nil }}
	ops["iam:CreateUser"] = op{on: onUser, do: func(a *ask) (O, *Fault) {
		n := a.str("UserName")
		if !goodUser.MatchString(n) {
			return nil, fault(400, "ValidationError", "The specified value for userName is invalid. It must contain only alphanumeric characters and/or the following: +=,.@_-")
		}
		if _, ok := a.userAt(n); ok {
			return nil, fault(409, "EntityAlreadyExists", "User with name %s already exists.", n)
		}
		if len(a.st.Users) >= most {
			return nil, tooMany("UsersPerAccount", most)
		}
		a.st.back("user/" + n)
		a.st.Users[n] = &madeUser{At: a.Now.UTC().Truncate(time.Second), Made: true}
		a.keep(a.st)
		a.stays("a user", "user", n)
		u, _ := a.userAt(n)
		return O{"User", u}, nil
	}}
	ops["iam:DeleteUser"] = ofUser(func(a *ask, n string) (O, *Fault) {
		switch {
		case len(a.keysOf(n)) > 0:
			return nil, fault(409, "DeleteConflict", "Cannot delete entity, must delete access keys first.")
		case len(a.policies(n)) > 0:
			return nil, fault(409, "DeleteConflict", "Cannot delete entity, must detach all policies first.")
		case len(a.groupsOf(n)) > 0:
			return nil, fault(409, "DeleteConflict", "Cannot delete entity, must remove users from group first.")
		}
		delete(a.st.Users, n)
		a.st.drop("user/" + n)
		a.keep(a.st)
		return O{}, nil
	})
	ops["iam:ListAccessKeys"] = ofUser(func(a *ask, n string) (O, *Fault) { return O{"AccessKeyMetadata", a.keysOf(n)}, nil })
	ops["iam:CreateAccessKey"] = ofUser(func(a *ask, n string) (O, *Fault) {
		if len(a.keysOf(n)) >= 2 {
			return nil, tooMany("AccessKeysPerUser", 2)
		}
		c, f := a.credentials("AKIA", n, "", 0)
		if f != nil {
			return nil, f
		}
		a.stays("an access key", "user", n, "made", c[1])
		return O{"AccessKey", O{"UserName", n, "AccessKeyId", c[1], "Status", "Active", "SecretAccessKey", c[3], "CreateDate", a.Now.UTC().Truncate(time.Second)}}, nil
	})
	key := func(do func(a *ask, id string)) op {
		return ofUser(func(a *ask, n string) (O, *Fault) {
			id := a.str("AccessKeyId")
			if !slices.ContainsFunc(a.keysOf(n), func(x any) bool { return x.(O).Get("AccessKeyId") == id }) {
				return nil, fault(404, "NoSuchEntity", "The Access Key with id %s cannot be found.", id)
			}
			do(a, id)
			a.keep(a.st)
			return O{}, nil
		})
	}
	ops["iam:DeleteAccessKey"] = key(func(a *ask, id string) {
		a.st.Keys = slices.DeleteFunc(a.st.Keys, func(k madeKey) bool { return k.ID == id })
		a.st.drop("key/" + id)
	})
	ops["iam:UpdateAccessKey"] = key(func(a *ask, id string) {
		for i := range a.st.Keys {
			if a.st.Keys[i].ID == id {
				a.st.Keys[i].Off = a.str("Status") == "Inactive"
			}
		}
		if id == world.Bait(a.m).AWSID && a.str("Status") == "Inactive" {
			a.st.drop("key/" + id)
		}
	})
	ops["iam:GetAccessKeyLastUsed"] = op{do: func(a *ask) (O, *Fault) {
		return O{"UserName", world.Staff(a.m)[2], "AccessKeyLastUsed", O{"LastUsedDate", a.Now.UTC().Truncate(time.Minute), "ServiceName", "sts", "Region", a.m.Region()}}, nil
	}}
	ops["iam:ListAttachedUserPolicies"] = ofUser(func(a *ask, n string) (O, *Fault) {
		l := A{}
		for _, p := range a.policies(n) {
			l = append(l, ofPolicy(p))
		}
		return O{"AttachedPolicies", l}, nil
	})
	ops["iam:ListUserPolicies"] = ofUser(func(a *ask, n string) (O, *Fault) {
		l := A{}
		if u := a.st.Users[n]; u != nil {
			for k := range u.Inline {
				l = append(l, k)
			}
		}
		slices.SortFunc(l, func(x, y any) int { return strings.Compare(x.(string), y.(string)) })
		return O{"PolicyNames", l}, nil
	})
	ops["iam:GetUserPolicy"] = ofUser(func(a *ask, n string) (O, *Fault) {
		u := a.st.Users[n]
		if u == nil || u.Inline[a.str("PolicyName")] == "" {
			return nil, fault(404, "NoSuchEntity", "The user policy with name %s cannot be found.", a.str("PolicyName"))
		}
		return O{"UserName", n, "PolicyName", a.str("PolicyName"), "PolicyDocument", json.RawMessage(u.Inline[a.str("PolicyName")])}, nil
	})
	ops["iam:AttachUserPolicy"] = ofUser(func(a *ask, n string) (O, *Fault) {
		p := a.str("PolicyArn")
		if own := "arn:aws:iam::" + a.acc + ":policy/" + ownPolicy(a.m); !managedPolicy.MatchString(p) && p != own {
			return nil, fault(404, "NoSuchEntity", "Policy %s does not exist or is not attachable.", p)
		}
		u := a.change(n)
		if len(a.policies(n)) >= 10 {
			return nil, tooMany("PoliciesPerUser", 10)
		}
		if !slices.Contains(u.Policies, p) {
			u.Policies = append(u.Policies, p)
		}
		a.st.back("policy/" + n + "/" + p)
		a.keep(a.st)
		a.stays("rights for a user", "user", n, "policy", p)
		return O{}, nil
	})
	ops["iam:DetachUserPolicy"] = ofUser(func(a *ask, n string) (O, *Fault) {
		p := a.str("PolicyArn")
		if !slices.Contains(a.policies(n), p) {
			return nil, fault(404, "NoSuchEntity", "Policy %s was not found.", p)
		}
		u := a.change(n)
		u.Policies = slices.DeleteFunc(u.Policies, func(x string) bool { return x == p })
		a.st.drop("policy/" + n + "/" + p)
		a.keep(a.st)
		return O{}, nil
	})
	ops["iam:PutUserPolicy"] = ofUser(func(a *ask, n string) (O, *Fault) {
		d := a.str("PolicyDocument")
		if !json.Valid([]byte(d)) || !strings.Contains(d, "Statement") || len(d) > 2048 {
			return nil, fault(400, "MalformedPolicyDocument", "Syntax errors in policy.")
		}
		u := a.change(n)
		if u.Inline == nil {
			u.Inline = map[string]string{}
		}
		name := a.str("PolicyName")
		if name == "" || len(name) > 128 {
			return nil, fault(400, "ValidationError", "The specified value for policyName is invalid. It must contain only alphanumeric characters and/or the following: +=,.@_-")
		}
		if u.Inline[name] == "" && len(u.Inline) >= 8 {
			return nil, fault(409, "LimitExceeded", "Maximum policy size of 2048 bytes exceeded for user %s", n)
		}
		u.Inline[name] = d
		a.keep(a.st)
		a.stays("rights for a user", "user", n, "policy", d)
		return O{}, nil
	})
	login := func(verb string) op {
		return ofUser(func(a *ask, n string) (O, *Fault) {
			u := a.change(n)
			has := !u.Login.IsZero() || n == world.Staff(a.m)[0] || n == world.Staff(a.m)[1]
			switch {
			case verb == "Create" && has:
				return nil, fault(409, "EntityAlreadyExists", "Login Profile for user %s already exists.", n)
			case verb != "Create" && !has:
				return nil, fault(404, "NoSuchEntity", "Login Profile for User %s cannot be found.", n)
			case verb != "Get":
				if p := a.str("Password"); len(p) < 8 {
					return nil, fault(400, "PasswordPolicyViolation", "Password should have a minimum length of 8")
				}
				u.Login = a.Now.UTC().Truncate(time.Second)
				a.keep(a.st)
				a.stays("a password for the console", "user", n, "password", a.str("Password"))
			}
			at := u.Login
			if at.IsZero() {
				o, _ := a.userAt(n)
				at, _ = o.Get("CreateDate").(time.Time)
			}
			if verb == "Update" {
				return O{}, nil
			}
			return O{"LoginProfile", O{"UserName", n, "CreateDate", at, "PasswordResetRequired", a.str("PasswordResetRequired") == "true"}}, nil
		})
	}
	ops["iam:CreateLoginProfile"], ops["iam:GetLoginProfile"], ops["iam:UpdateLoginProfile"] = login("Create"), login("Get"), login("Update")
	ops["iam:ListGroups"] = op{do: func(a *ask) (O, *Fault) {
		l := A{}
		for _, g := range groupNames(a.m) {
			l = append(l, a.group(g))
		}
		return O{"Groups", l}, nil
	}}
	ops["iam:ListGroupsForUser"] = ofUser(func(a *ask, n string) (O, *Fault) {
		l := A{}
		for _, g := range a.groupsOf(n) {
			l = append(l, a.group(g))
		}
		return O{"Groups", l}, nil
	})
	ops["iam:GetGroup"] = op{do: func(a *ask) (O, *Fault) {
		n := a.str("GroupName")
		if g := groupNames(a.m); !slices.Contains(g[:], n) {
			return nil, a.noSuch("group", n)
		}
		l := A{}
		for _, x := range a.users() {
			if u := x.(O); slices.Contains(a.groupsOf(u.Get("UserName").(string)), n) {
				l = append(l, u)
			}
		}
		return O{"Users", l, "Group", a.group(n)}, nil
	}}
	ops["iam:AddUserToGroup"] = ofUser(func(a *ask, n string) (O, *Fault) {
		g := groupNames(a.m)
		if !slices.Contains(g[:], a.str("GroupName")) {
			return nil, a.noSuch("group", a.str("GroupName"))
		}
		if u := a.change(n); !slices.Contains(a.groupsOf(n), a.str("GroupName")) {
			u.Groups = append(u.Groups, a.str("GroupName"))
		}
		a.keep(a.st)
		a.stays("rights for a user", "user", n, "group", a.str("GroupName"))
		return O{}, nil
	})
	ops["iam:ListAttachedGroupPolicies"] = op{do: func(a *ask) (O, *Fault) {
		g := groupNames(a.m)
		i := slices.Index(g[:], a.str("GroupName"))
		if i < 0 {
			return nil, a.noSuch("group", a.str("GroupName"))
		}
		return O{"AttachedPolicies", A{ofPolicy("arn:aws:iam::aws:policy/" + []string{"AdministratorAccess", "AmazonS3ReadOnlyAccess", "PowerUserAccess"}[i])}}, nil
	}}
	inGroup := func(do func(a *ask) (O, *Fault)) op {
		return op{do: func(a *ask) (O, *Fault) {
			if g := groupNames(a.m); !slices.Contains(g[:], a.str("GroupName")) {
				return nil, a.noSuch("group", a.str("GroupName"))
			}
			return do(a)
		}}
	}
	ops["iam:ListGroupPolicies"] = inGroup(func(*ask) (O, *Fault) { return O{"PolicyNames", A{}}, nil })
	ops["iam:GetGroupPolicy"] = inGroup(func(a *ask) (O, *Fault) {
		return nil, fault(404, "NoSuchEntity", "The group policy with name %s cannot be found.", a.str("PolicyName"))
	})
	ops["iam:ListRoles"] = op{on: func(a *ask) string { return "arn:aws:iam::" + a.acc + ":role/" }, do: func(a *ask) (O, *Fault) {
		l := A{}
		for _, r := range a.roles() {
			l = append(l, a.roleAt(r))
		}
		return O{"Roles", l}, nil
	}}
	ofRole := func(do func(a *ask, r role) O) op {
		return op{on: func(a *ask) string { return "arn:aws:iam::" + a.acc + ":role/" + a.str("RoleName") }, do: func(a *ask) (O, *Fault) {
			l := a.roles()
			i := slices.IndexFunc(l, func(r role) bool { return r.name == a.str("RoleName") })
			if i < 0 {
				return nil, a.noSuch("role", a.str("RoleName"))
			}
			return do(a, l[i]), nil
		}}
	}
	ops["iam:GetRole"] = ofRole(func(a *ask, r role) O { return O{"Role", a.roleAt(r).With("RoleLastUsed", O{})} })
	ops["iam:ListRolePolicies"] = ofRole(func(*ask, role) O { return O{"PolicyNames", A{}} })
	ops["iam:ListAttachedRolePolicies"] = ofRole(func(a *ask, r role) O {
		const aws = "arn:aws:iam::aws:policy/"
		switch r.name {
		case world.NodeRole(a.m):
			return O{"AttachedPolicies", A{ofPolicy(aws + "AmazonSSMManagedInstanceCore"), ofPolicy(aws + "AmazonS3ReadOnlyAccess")}}
		case lambdaRole(a.m):
			return O{"AttachedPolicies", A{ofPolicy(aws + "service-role/AWSLambdaBasicExecutionRole")}}
		}
		return O{"AttachedPolicies", A{ofPolicy(aws + "aws-service-role/" + strings.Replace(r.name, "AWSServiceRoleFor", "AWS", 1) + "ServiceRolePolicy")}}
	})
	ops["iam:ListInstanceProfiles"] = op{do: func(a *ask) (O, *Fault) {
		r := a.roles()[2]
		return O{"InstanceProfiles", A{O{"Path", "/", "InstanceProfileName", r.name, "InstanceProfileId", iamID(a.m, "AIPA", r.name), "Arn", "arn:aws:iam::" + a.acc + ":instance-profile/" + r.name, "CreateDate", a.roleAt(r).Get("CreateDate"), "Roles", A{a.roleAt(r)}}}}, nil
	}}
	own := func(a *ask) O {
		n := ownPolicy(a.m)
		at := a.m.Installed.Add(-200*24*time.Hour - time.Duration(a.m.Seed.Int("aws/policy/at", 999999))*time.Second)
		return O{"PolicyName", n, "PolicyId", iamID(a.m, "ANPA", n), "Arn", "arn:aws:iam::" + a.acc + ":policy/" + n, "Path", "/", "DefaultVersionId", "v1", "AttachmentCount", 1, "PermissionsBoundaryUsageCount", 0, "IsAttachable", true, "CreateDate", at, "UpdateDate", at}
	}
	ops["iam:ListPolicies"] = op{do: func(a *ask) (O, *Fault) { return O{"Policies", A{own(a)}}, nil }}
	ops["iam:GetPolicy"] = op{on: func(a *ask) string { return "policy " + a.str("PolicyArn") }, do: func(a *ask) (O, *Fault) {
		p := a.str("PolicyArn")
		if strings.HasPrefix(p, "arn:aws:iam::aws:policy/") {
			at := time.Date(2015, 2, 6, 18, 39, 46, 0, time.UTC)
			return O{"Policy", O{"PolicyName", p[strings.LastIndexByte(p, '/')+1:], "PolicyId", iamID(a.m, "ANPA", p), "Arn", p, "Path", "/", "DefaultVersionId", "v1", "AttachmentCount", 1, "PermissionsBoundaryUsageCount", 0, "IsAttachable", true, "CreateDate", at, "UpdateDate", at, "Tags", A{}}}, nil
		}
		if o := own(a); p == o.Get("Arn") {
			return O{"Policy", o.With("Tags", A{})}, nil
		}
		return nil, fault(404, "NoSuchEntity", "Policy %s was not found.", p)
	}}
	ops["iam:GetPolicyVersion"] = op{on: func(a *ask) string { return "policy " + a.str("PolicyArn") }, do: func(a *ask) (O, *Fault) {
		p := a.str("PolicyArn")
		statement := A{O{"Effect", "Allow", "Action", "*", "Resource", "*"}}
		switch {
		case p == own(a).Get("Arn"):
			l := A{}
			for _, x := range strings.Fields(ownPolicyAllows) {
				l = append(l, "iam:"+x)
			}
			statement = A{O{"Sid", "Users", "Effect", "Allow", "Action", l, "Resource", "arn:aws:iam::" + a.acc + ":user/*"}}
		case strings.HasSuffix(p, "/PowerUserAccess"):
			statement = A{O{"Effect", "Allow", "NotAction", A{"iam:*", "organizations:*", "account:*"}, "Resource", "*"}, O{"Effect", "Allow", "Action", A{"account:GetAccountInformation", "account:GetPrimaryEmail", "account:ListRegions", "iam:CreateServiceLinkedRole", "iam:DeleteServiceLinkedRole", "iam:ListRoles", "organizations:DescribeOrganization"}, "Resource", "*"}}
		case strings.HasSuffix(p, "/IAMReadOnlyAccess"):
			statement = A{O{"Effect", "Allow", "Action", A{"iam:GenerateCredentialReport", "iam:GenerateServiceLastAccessedDetails", "iam:Get*", "iam:List*", "iam:SimulateCustomPolicy", "iam:SimulatePrincipalPolicy"}, "Resource", "*"}}
		case strings.HasSuffix(p, "/AmazonS3ReadOnlyAccess"):
			statement = A{O{"Effect", "Allow", "Action", A{"s3:Get*", "s3:List*", "s3:Describe*", "s3-object-lambda:Get*", "s3-object-lambda:List*"}, "Resource", "*"}}
		case !strings.HasSuffix(p, "/AdministratorAccess"):
			return nil, fault(404, "NoSuchEntity", "Policy %s was not found.", p)
		}
		return O{"PolicyVersion", O{"Document", policyDoc(O{"Version", "2012-10-17", "Statement", statement}), "VersionId", "v1", "IsDefaultVersion", true, "CreateDate", own(a).Get("CreateDate")}}, nil
	}}
	ops["iam:ListPolicyVersions"] = op{do: func(a *ask) (O, *Fault) {
		return O{"Versions", A{O{"VersionId", "v1", "IsDefaultVersion", true, "CreateDate", own(a).Get("CreateDate")}}}, nil
	}}
	ops["iam:ListAccountAliases"] = op{do: func(a *ask) (O, *Fault) { return O{"AccountAliases", A{a.m.Story.Slug}}, nil }}
	ops["iam:GetAccountSummary"] = op{do: func(a *ask) (O, *Fault) {
		return O{"SummaryMap", O{"Users", len(a.users()), "Groups", 3, "Roles", len(a.roles()), "Policies", 1, "InstanceProfiles", 1, "AccountMFAEnabled", 1, "AccountAccessKeysPresent", 0, "MFADevices", 2, "MFADevicesInUse", 2, "UsersQuota", 5000, "GroupsQuota", 300, "RolesQuota", 1000, "AccessKeysPerUserQuota", 2, "AttachedPoliciesPerUserQuota", 10}}, nil
	}}
	ops["iam:GetAccountPasswordPolicy"] = op{do: func(a *ask) (O, *Fault) {
		return nil, fault(404, "NoSuchEntity", "The Password Policy with domain name %s cannot be found.", a.acc)
	}}
	ops["iam:ListMFADevices"] = ofUser(func(a *ask, n string) (O, *Fault) {
		if s := world.Staff(a.m); n != s[0] && n != s[1] {
			return O{"MFADevices", A{}}, nil
		}
		o, _ := a.userAt(n)
		return O{"MFADevices", A{O{"UserName", n, "SerialNumber", "arn:aws:iam::" + a.acc + ":mfa/" + n, "EnableDate", o.Get("CreateDate").(time.Time).Add(7 * time.Minute)}}}, nil
	})
	ops["iam:ListVirtualMFADevices"] = op{do: func(*ask) (O, *Fault) { return O{"VirtualMFADevices", A{}}, nil }}
	ops["iam:ListSSHPublicKeys"] = ofUser(func(*ask, string) (O, *Fault) { return O{"SSHPublicKeys", A{}}, nil })
	ops["iam:ListServiceSpecificCredentials"] = ofUser(func(*ask, string) (O, *Fault) { return O{"ServiceSpecificCredentials", A{}}, nil })
	ops["iam:ListSigningCertificates"] = ofUser(func(*ask, string) (O, *Fault) { return O{"Certificates", A{}}, nil })
	ops["iam:ListServerCertificates"] = op{do: func(*ask) (O, *Fault) { return O{"ServerCertificateMetadataList", A{}}, nil }}
	ops["iam:ListOpenIDConnectProviders"] = op{do: func(*ask) (O, *Fault) { return O{"OpenIDConnectProviderList", A{}}, nil }}
	ops["iam:ListSAMLProviders"] = op{do: func(*ask) (O, *Fault) { return O{"SAMLProviderList", A{}}, nil }}
	ops["iam:ListUserTags"] = ofUser(func(*ask, string) (O, *Fault) { return O{"Tags", A{}}, nil })
	ops["iam:GenerateCredentialReport"] = op{do: func(*ask) (O, *Fault) { return O{"State", "COMPLETE"}, nil }}
	ops["iam:GetCredentialReport"] = op{do: func(a *ask) (O, *Fault) {
		s := "user,arn,user_creation_time,password_enabled,password_last_used,password_last_changed,password_next_rotation,mfa_active,access_key_1_active,access_key_1_last_rotated,access_key_1_last_used_date,access_key_1_last_used_region,access_key_1_last_used_service,access_key_2_active,access_key_2_last_rotated,access_key_2_last_used_date,access_key_2_last_used_region,access_key_2_last_used_service,cert_1_active,cert_1_last_rotated,cert_2_active,cert_2_last_rotated\n"
		day := func(t time.Time) string { return t.UTC().Truncate(time.Second).Format("2006-01-02T15:04:05+00:00") }
		const never = "false,N/A,N/A,N/A,N/A,"
		s += "<root_account>,arn:aws:iam::" + a.acc + ":root," + day(a.made("root", 60)) + ",not_supported,no_information,not_supported,not_supported,true," + never + never + "false,N/A,false,N/A\n"
		for _, x := range a.users() {
			u := x.(O)
			name, made := u.Get("UserName").(string), day(u.Get("CreateDate").(time.Time))
			seen, person := u.Get("PasswordLastUsed").(time.Time)
			s += fmt.Sprintf("%s,%s,%s,", name, u.Get("Arn"), made)
			if person {
				s += "true," + day(seen) + "," + made + ",N/A,true,"
			} else {
				s += "false,N/A,N/A,N/A,false,"
			}
			keys := a.keysOf(name)
			for i := range 2 {
				if i >= len(keys) {
					s += never
					continue
				}
				k, used := keys[i].(O), "N/A,N/A,N/A,"
				if k.Get("AccessKeyId") == a.Keys.ID {
					used = day(a.Now.Truncate(time.Hour)) + "," + a.m.Region() + ",sts,"
				}
				s += fmt.Sprintf("%t,%s,%s", k.Get("Status") == "Active", day(k.Get("CreateDate").(time.Time)), used)
			}
			s += "false,N/A,false,N/A\n"
		}
		return O{"Content", base64.StdEncoding.EncodeToString([]byte(s)), "ReportFormat", "text/csv", "GeneratedTime", a.Now.UTC().Truncate(time.Second)}, nil
	}}
	ops["iam:GetAccountAuthorizationDetails"] = op{do: func(a *ask) (O, *Fault) {
		users, groups, roles := A{}, A{}, A{}
		for _, x := range a.users() {
			n := x.(O).Get("UserName").(string)
			l, g := A{}, A{}
			for _, p := range a.policies(n) {
				l = append(l, ofPolicy(p))
			}
			for _, y := range a.groupsOf(n) {
				g = append(g, y)
			}
			users = append(users, x.(O).With("GroupList", g, "AttachedManagedPolicies", l, "Tags", A{}))
		}
		for _, g := range groupNames(a.m) {
			groups = append(groups, a.group(g))
		}
		for _, r := range a.roles() {
			roles = append(roles, a.roleAt(r))
		}
		return O{"UserDetailList", users, "GroupDetailList", groups, "RoleDetailList", roles, "Policies", A{own(a)}}, nil
	}}
	ops["iam:SimulatePrincipalPolicy"] = op{on: func(a *ask) string { return a.str("PolicySourceArn") }, do: func(a *ask) (O, *Fault) {
		arn := a.str("PolicySourceArn")
		may := func(string) bool { return false }
		if n, ok := strings.CutPrefix(arn, "arn:aws:iam::"+a.acc+":user/"); ok {
			if _, ok := a.userAt(n); !ok {
				return nil, fault(404, "NoSuchEntity", "User with name %s cannot be found.", n)
			}
			may = a.rights(n)
		} else if strings.HasSuffix(arn, "/"+world.NodeRole(a.m)) {
			may = nodeMay
		}
		on := a.list("ResourceArns")
		if len(on) == 0 {
			on = []string{"*"}
		}
		l := A{}
		for _, x := range a.list("ActionNames") {
			for _, r := range on[:min(len(on), 5)] {
				l = append(l, O{"EvalActionName", x, "EvalResourceName", r, "EvalDecision", pick(may(x), "allowed", "implicitDeny"), "MatchedStatements", A{}, "MissingContextValues", A{}})
			}
		}
		return O{"EvaluationResults", l}, nil
	}}
}

// text is a policy as the wire has it.
func (p policyDoc) text() string { return url.QueryEscape(compact(O(p))) }
