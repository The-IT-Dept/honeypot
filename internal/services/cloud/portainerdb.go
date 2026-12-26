package cloud

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"slices"
	"strconv"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/world"
)

func init() {
	world.AddStore("data/portainer.db", world.Store{Size: portainerSize, Make: func(m *identity.Machine) func(time.Time) []byte {
		return func(time.Time) []byte { return portainerFile(m, nil) }
	}})
}

func portainerSize(m *identity.Machine) int64 {
	return int64(32<<m.Seed.Int("portainer/size", 3)) << 10
} // it doubles each time that it is full

// portainerGroup is the group of environments that is there from the beginning.
var portainerGroup = web.O{"Id", 1, "Name", "Unassigned", "Description", "Unassigned environments", "UserAccessPolicies", web.O{}, "TeamAccessPolicies", web.O{}, "TagIds", web.A{}, "Labels", web.A{}, "AuthorizedUsers", nil, "AuthorizedTeams", nil}

func portainerSnapshot(m *identity.Machine, at time.Time, all, up, volumes, images, stacks int) web.O {
	return web.O{"Time", at.Unix(), "DockerVersion", m.Versions.Docker, "Swarm", false, "TotalCPU", m.CPUs, "TotalMemory", telemetry.MemoryAt(m, at).Total << 10, "ContainerCount", all, "RunningContainerCount", up, "HealthyContainerCount", 0, "UnhealthyContainerCount", 0, "StoppedContainerCount", all - up, "VolumeCount", volumes, "ImageCount", images, "ServiceCount", 0, "StackCount", stacks, "NodeCount", 1}
}

func portainerEndpoint(snapshots web.A) web.O {
	return web.O{"Id", 1, "Name", "local", "Type", 1, "ContainerEngine", "docker", "URL", "unix:///var/run/docker.sock", "GroupId", 1, "PublicURL", "", "Gpus", web.A{}, "TLSConfig", web.O{"TLS", false, "TLSSkipVerify", false}, "AzureCredentials", web.O{"ApplicationID", "", "TenantID", "", "AuthenticationKey", ""}, "TagIds", web.A{}, "Status", 1, "Snapshots", snapshots, "UserAccessPolicies", web.O{}, "TeamAccessPolicies", web.O{},
		"EdgeCheckinInterval", 5, "ComposeSyntaxMaxVersion", "3.9", "SecuritySettings", web.O{"allowBindMountsForRegularUsers", true, "allowPrivilegedModeForRegularUsers", true, "allowVolumeBrowserForRegularUsers", false, "allowHostNamespaceForRegularUsers", true, "allowDeviceMappingForRegularUsers", true, "allowStackManagementForRegularUsers", true, "allowSysctlSettingForRegularUsers", true, "allowContainerCapabilitiesForRegularUsers", true, "enableHostManagementFeatures", false}}
}

func portainerAccount(id int, name string) web.O {
	return web.O{"Id", id, "Username", name, "Role", 1, "TokenIssueAt", 0, "ThemeSettings", web.O{"color", ""}, "UseCache", false, "PortainerAuthorizations", nil, "EndpointAuthorizations", nil}
}

func portainerStack(s *stack) web.O {
	id := strconv.Itoa(s.id)
	return web.O{"Id", s.id, "Name", s.name, "Type", 2, "EndpointId", 1, "SwarmId", "", "EntryPoint", "docker-compose.yml", "Env", web.A{}, "ResourceControl", web.O{"Id", s.id, "ResourceId", "1_" + s.name, "SubResourceIds", web.A{}, "Type", 6, "UserAccesses", web.A{}, "TeamAccesses", web.A{}, "Public", false, "AdministratorsOnly", true, "System", false}, "Status", pick(s.stopped, 2, 1), "ProjectPath", "/data/compose/" + id, "CreationDate", s.at.Unix(), "CreatedBy", "admin", "UpdateDate", pick(s.change.IsZero(), 0, s.change.Unix()), "UpdatedBy", pick(s.change.IsZero(), "", "admin"), "AdditionalFiles", nil, "AutoUpdate", nil, "Option", nil, "GitConfig", nil, "FromAppTemplate", false, "Namespace", ""}
}

func portainerSettings(secret any) web.O {
	off := web.O{"TLS", false, "TLSSkipVerify", false}
	return web.O{"LogoURL", "", "BlackListedLabels", web.A{}, "AuthenticationMethod", 1, "InternalAuthSettings", web.O{"RequiredPasswordLength", 12}, "LDAPSettings", web.O{"AnonymousMode", true, "ReaderDN", "", "URL", "", "TLSConfig", off, "StartTLS", false, "SearchSettings", web.A{web.O{"BaseDN", "", "Filter", "", "UserNameAttribute", ""}}, "GroupSearchSettings", web.A{web.O{"GroupBaseDN", "", "GroupFilter", "", "GroupAttribute", ""}}, "AutoCreateUsers", true},
		"OAuthSettings", web.O{"ClientID", "", "AccessTokenURI", "", "AuthorizationURI", "", "ResourceURI", "", "RedirectURI", "", "UserIdentifier", "", "Scopes", "", "OAuthAutoCreateUsers", false, "DefaultTeamID", 0, "SSO", true, "LogoutURI", "", "KubeSecretKey", secret, "AuthStyle", 0}, "openAMTConfiguration", web.O{"enabled", false, "mpsServer", "", "mpsUser", "", "mpsPassword", "", "mpsToken", "", "certFileName", "", "certFileContent", "", "certFilePassword", "", "domainName", ""},
		"FeatureFlagSettings", nil, "SnapshotInterval", "5m", "TemplatesURL", "", "GlobalDeploymentOptions", web.O{"hideStacksFunctionality", false}, "EdgeAgentCheckinInterval", 5, "EnableEdgeComputeFeatures", false, "UserSessionTimeout", "8h", "KubeconfigExpiry", "0", "EnableTelemetry", false, "HelmRepositoryURL", "https://charts.bitnami.com/bitnami", "KubectlShellImage", "portainer/kubectl-shell:" + portainerVersion, "TrustOnFirstConnect", false, "EnforceEdgeID", false, "AgentSecret", "", "EdgePortainerUrl", "", "Edge", web.O{"CommandInterval", 0, "PingInterval", 0, "SnapshotInterval", 0}}
}

// write puts what the source made into the database as it sees that. The caller holds the lock.
func (s *portainerState) write(r *web.Req) {
	own := &portainerState{users: slices.Clone(s.users), keys: slices.Clone(s.keys)}
	for _, x := range s.stacks {
		one := *x
		own.stacks = append(own.stacks, &one)
	}
	m := r.M
	r.FS().Overlay().DeriveAt("/opt/portainer/data/portainer.db", r.Now, func([]byte) []byte { return portainerFile(m, own) })
}

// portainerFile is the database, a file of bbolt with a bucket for each kind of thing, and these in JSON.
func portainerFile(m *identity.Machine, own *portainerState) []byte {
	if own == nil {
		own = &portainerState{}
	}
	type row = [2]any // its key, a number or a word, and what it is
	secret, _ := hex.DecodeString(m.Seed.Hex("portainer/kube", 64))
	user := func(id int, name string) row {
		u := portainerAccount(id, name)
		return row{id, append(u[:4:4], append(web.O{"Password", world.Bcrypt(m, "portainer/"+name, "$2a$10$")}, u[4:]...)...)}
	}
	users := []row{user(1, "admin")}
	for i, n := range own.users {
		users = append(users, user(i+2, n))
	}
	var stacks, controls, keys []row
	for _, s := range own.stacks {
		o := portainerStack(s)
		controls = append(controls, row{s.id, o.Get("ResourceControl")})
		stacks = append(stacks, row{s.id, o.Set("ResourceControl", nil)})
	}
	for i, k := range own.keys {
		keys = append(keys, row{i + 1, k})
	}
	up, all := 0, world.Containers(m)
	for _, c := range all {
		if c.Finished.IsZero() {
			up++
		}
	}
	snap := portainerSnapshot(m, m.Boot.Add(3*time.Minute), len(all), up, 0, len(world.Images(m)), len(own.stacks))
	f := &boltFile{}
	var top []boltItem
	for _, b := range []struct {
		name string
		l    []row
	}{
		{"api_key", keys}, {"customtemplates", nil}, {"dockerhub", nil}, {"edge_stack", nil}, {"edge_stack_status", nil}, {"edgegroups", nil}, {"edgejobs", nil}, {"endpoint_groups", []row{{1, portainerGroup}}},
		{"endpoint_relations", []row{{1, web.O{"EndpointID", 1, "EdgeStacks", web.O{}}}}}, {"endpoints", []row{{1, portainerEndpoint(web.A{})}}}, {"extension", nil}, {"helm_user_repository", nil}, {"pending_actions", nil}, {"registries", nil}, {"resource_control", controls}, {"roles", nil}, {"schedules", nil},
		{"settings", []row{{"SETTINGS", portainerSettings(base64.StdEncoding.EncodeToString(secret))}}}, {"snapshots", []row{{1, web.O{"EndpointId", 1, "Docker", snap, "Kubernetes", nil}}}},
		{"ssl", []row{{"SSL", web.O{"certPath", "/opt/portainer/data/certs/cert.pem", "keyPath", "/opt/portainer/data/certs/key.pem", "selfSigned", true, "httpEnabled", true}}}}, {"stacks", stacks}, {"tags", nil}, {"team_membership", nil}, {"teams", nil}, {"tunnel_server", nil}, {"users", users},
		{"version", []row{{"VERSION", web.O{"SchemaVersion", portainerVersion, "MigratorCount", 0, "Edition", 1, "InstanceID", m.Seed.UUID("portainer")}}}}, {"webhooks", nil},
	} {
		var l []boltItem
		last := 0
		for _, x := range b.l {
			key, _ := x[0].(string)
			if n, ok := x[0].(int); ok {
				key, last = string(binary.BigEndian.AppendUint64(nil, uint64(n))), n //nolint:gosec // counted from one
			}
			l = append(l, boltItem{key: key, value: web.Compact.JSON(x[1])})
		}
		top = append(top, f.small(b.name, last, l))
	}
	f.tree(top)
	b := boltWhole(f.b, int(portainerSize(m)), 60+m.Seed.Int("portainer/changes", 900))
	return append(b, make([]byte, max(0, int(portainerSize(m))-len(b)))...)
}
