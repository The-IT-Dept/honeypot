package world

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/xml"
	"html"
	"io/fs"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/story"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// JenkinsHome is where Jenkins keeps its things.
const JenkinsHome = "/var/lib/jenkins"

// JenkinsCredential is an entry of Jenkins' store. Whoever takes master.key, hudson.util.Secret and credentials.xml can
// decrypt them with the usual scripts, and finds bait.
type JenkinsCredential struct{ Class, ID, Description, User, Secret string }

// JenkinsCredentials are what is in the store.
func JenkinsCredentials(m *identity.Machine) []JenkinsCredential {
	b := Bait(m)
	bot := Staff(m)[2]
	key, _ := SSHKey(m, "jenkins", "jenkins@"+m.Hostname)
	id := func(s string) string { return m.Seed.UUID("jenkins/credential/" + s) }
	return []JenkinsCredential{
		{"com.cloudbees.plugins.credentials.impl.UsernamePasswordCredentialsImpl", "registry-" + m.Story.Short, m.Story.Host("registry"), bot, b.Registry},
		{"org.jenkinsci.plugins.plaincredentials.impl.StringCredentialsImpl", id("git"), "token for " + m.Story.Host("git"), "", b.GitLab},
		{"com.cloudbees.jenkins.plugins.sshcredentials.impl.BasicSSHUserPrivateKey", id("ssh"), "deploy key", bot, key},
		{"org.jenkinsci.plugins.plaincredentials.impl.StringCredentialsImpl", "hf-token", "", "", b.HF},
	}
}

// JenkinsJobs are the names of the jobs.
func JenkinsJobs(m *identity.Machine) []string {
	n := func(meaning string) string { return m.Story.Name(story.Job, meaning) }
	return []string{n("deploy"), n("training"), n("evaluations")}
}

func jenkinsKeys(m *identity.Machine) (master string, mac, sealed []byte) {
	master = m.Seed.Hex("jenkins/master/a", 64) + m.Seed.Hex("jenkins/master/b", 64) + m.Seed.Hex("jenkins/master/c", 64) + m.Seed.Hex("jenkins/master/d", 64)
	for _, p := range strings.Fields("a b c d e f g h") {
		k, _ := hex.DecodeString(m.Seed.Hex("jenkins/secret/"+p, 64))
		mac = append(mac, k...)
	}
	sum := sha256.Sum256([]byte(master))
	c, _ := aes.NewCipher(sum[:16])
	plain := pad(append(bytes.Clone(mac), "::::MAGIC::::"...))
	sealed = make([]byte, len(plain))
	for i := 0; i < len(plain); i += 16 { // ECB, as Java's "AES" is
		c.Encrypt(sealed[i:], plain[i:])
	}
	return master, mac, sealed
}

func pad(b []byte) []byte { n := 16 - len(b)%16; return append(b, bytes.Repeat([]byte{byte(n)}, n)...) }

// JenkinsSeal encrypts a secret as hudson.util.Secret writes it.
func JenkinsSeal(m *identity.Machine, s string) string {
	_, key, _ := jenkinsKeys(m)
	iv, _ := hex.DecodeString(m.Seed.Hex("jenkins/iv/"+s, 32))
	c, _ := aes.NewCipher(key[:16])
	b := pad([]byte(s))
	cipher.NewCBCEncrypter(c, iv).CryptBlocks(b, b)
	out := binary.BigEndian.AppendUint32([]byte{1}, 16)
	out = binary.BigEndian.AppendUint32(out, uint32(len(b)))
	return "{" + base64.StdEncoding.EncodeToString(append(append(out, iv...), b...)) + "}"
}

// JenkinsOpen is Secret.decrypt: it opens only what this machine's key closed.
func JenkinsOpen(m *identity.Machine, s string) (string, bool) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(s), "{"), "}"))
	if err != nil || len(b) < 9+32 || b[0] != 1 || (len(b)-9)%16 != 0 || len(b) > 1<<16 {
		return "", false
	}
	_, key, _ := jenkinsKeys(m)
	c, _ := aes.NewCipher(key[:16])
	x := b[25:]
	cipher.NewCBCDecrypter(c, b[9:25]).CryptBlocks(x, x)
	n := int(x[len(x)-1])
	if n < 1 || n > 16 || !bytes.Equal(x[len(x)-n:], bytes.Repeat([]byte{byte(n)}, n)) {
		return "", false
	}
	return string(x[:len(x)-n]), true
}

func xmlText(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// JenkinsPlugins are the short name, version and long name of what is installed in Jenkins.
var JenkinsPlugins = [][3]string{{"ant", "497.v94e7d9fffa_b_9", "Ant Plugin"}, {"credentials", "1319.v7eb_51b_3a_c97b_", "Credentials Plugin"}, {"credentials-binding", "642.v737c34dea_6c2", "Credentials Binding Plugin"}, {"git", "5.2.1", "Git plugin"}, {"git-client", "4.6.0", "Git client plugin"},
	{"mailer", "463.vedf8358e006b_", "Mailer Plugin"}, {"matrix-auth", "3.2.1", "Matrix Authorization Strategy Plugin"}, {"plain-credentials", "143.v1b_df8b_d3b_e48", "Plain Credentials Plugin"}, {"script-security", "1326.vdb_c154de8669", "Script Security Plugin"},
	{"ssh-credentials", "308.ve4497b_ccd8f4", "SSH Credentials Plugin"}, {"ssh-slaves", "2.948.vb_8050d697fec", "SSH Build Agents plugin"}, {"workflow-aggregator", "596.v8c21c963d92d", "Pipeline"}, {"workflow-cps", "3853.vb_a_490d892963", "Pipeline: Groovy"}, {"ws-cleanup", "0.45", "Workspace Cleanup Plugin"}}

// jenkinsPlugin is a plugin as the settings name it that it has written: git@5.2.1.
func jenkinsPlugin(name string) string {
	for _, p := range JenkinsPlugins {
		if p[0] == name {
			return name + "@" + p[1]
		}
	}
	return name
}

// jenkins fills the home of Jenkins, if there is one.
func (b *builder) jenkins(now time.Time) {
	m := b.m
	var who Account
	for _, a := range Accounts(m) {
		if a.Name == "jenkins" {
			who = a
		}
	}
	if who.Name == "" {
		return
	}
	const head = "<?xml version='1.1' encoding='UTF-8'?>\n"
	at := m.Boot
	add := func(name string, mode fs.FileMode, s string) {
		b.t.Add(JenkinsHome+name, &vfs.Node{Mode: mode, UID: who.UID, GID: who.GID, MTime: at, Data: []byte(s)})
	}
	dir := func(d string) {
		b.t.Add(JenkinsHome+d, &vfs.Node{Mode: fs.ModeDir | pick[fs.FileMode](d == "/secrets", 0o700, 0o755), UID: who.UID, GID: who.GID, MTime: at})
	}
	for _, d := range []string{"", "/secrets", "/jobs", "/users", "/plugins", "/nodes", "/workspace", "/userContent"} {
		dir(d)
	}
	for _, p := range JenkinsPlugins {
		file := JenkinsHome + "/plugins/" + p[0]
		size := 30_000 + int64(m.Seed.Int("jenkins/plugin/"+p[0]+p[1], 900_000))
		about := "Manifest-Version: 1.0\r\nExtension-Name: " + p[0] + "\r\nShort-Name: " + p[0] + "\r\nLong-Name: " + p[2] + "\r\nPlugin-Version: " + p[1] + "\r\n\r\n"
		b.t.Add(file+".jpi", &vfs.Node{Mode: 0o644, UID: who.UID, GID: who.GID, MTime: at, Size: size, Body: vfs.NewBody(file+".jpi", jarOf(m, p[0], about, size), size)})
		dir("/plugins/" + p[0])
		dir("/plugins/" + p[0] + "/META-INF")
		add("/plugins/"+p[0]+"/META-INF/MANIFEST.MF", 0o644, about)
	}
	version := m.Story.Release("jenkins").Version
	master, _, sealed := jenkinsKeys(m)
	add("/secrets/master.key", 0o600, master)
	add("/secrets/hudson.util.Secret", 0o600, string(sealed))
	add("/secrets/initialAdminPassword", 0o640, m.Seed.Hex("jenkins/admin", 32)+"\n")
	add("/secret.key", 0o644, m.Seed.Hex("jenkins/secret.key", 64))
	add("/secret.key.not-so-secret", 0o644, "")
	add("/jenkins.install.UpgradeWizard.state", 0o644, version)
	add("/jenkins.install.InstallUtil.lastExecVersion", 0o644, version)
	add("/config.xml", 0o644, head+"<hudson>\n  <disabledAdministrativeMonitors/>\n  <version>"+version+"</version>\n  <numExecutors>2</numExecutors>\n  <mode>NORMAL</mode>\n  <useSecurity>false</useSecurity>\n  <disableRememberMe>false</disableRememberMe>\n  <projectNamingStrategy class=\"jenkins.model.ProjectNamingStrategy$DefaultProjectNamingStrategy\"/>\n  <workspaceDir>${JENKINS_HOME}/workspace/${ITEM_FULL_NAME}</workspaceDir>\n  <buildsDir>${ITEM_ROOTDIR}/builds</buildsDir>\n  <jdks/>\n  <clouds/>\n  <scmCheckoutRetryCount>0</scmCheckoutRetryCount>\n  <views>\n    <hudson.model.AllView>\n      <owner class=\"hudson\" reference=\"../../..\"/>\n      <name>all</name>\n      <filterExecutors>false</filterExecutors>\n      <filterQueue>false</filterQueue>\n      <properties class=\"hudson.model.View$PropertyList\"/>\n    </hudson.model.AllView>\n  </views>\n  <primaryView>all</primaryView>\n  <slaveAgentPort>50000</slaveAgentPort>\n  <label></label>\n  <nodeProperties/>\n  <globalNodeProperties/>\n</hudson>\n")

	var c strings.Builder
	c.WriteString(head + "<com.cloudbees.plugins.credentials.SystemCredentialsProvider plugin=\"" + jenkinsPlugin("credentials") + "\">\n  <domainCredentialsMap class=\"hudson.util.CopyOnWriteMap$Hash\">\n    <entry>\n      <com.cloudbees.plugins.credentials.domains.Domain>\n        <specifications/>\n      </com.cloudbees.plugins.credentials.domains.Domain>\n      <java.util.concurrent.CopyOnWriteArrayList>\n")
	for _, x := range JenkinsCredentials(m) {
		c.WriteString("        <" + x.Class + ">\n          <scope>GLOBAL</scope>\n          <id>" + x.ID + "</id>\n          <description>" + xmlText(x.Description) + "</description>\n")
		secret := JenkinsSeal(m, x.Secret)
		switch {
		case strings.HasSuffix(x.Class, "UserPrivateKey"):
			c.WriteString("          <username>" + x.User + "</username>\n          <usernameSecret>false</usernameSecret>\n          <privateKeySource class=\"" + x.Class + "$DirectEntryPrivateKeySource\">\n            <privateKey>" + secret + "</privateKey>\n          </privateKeySource>\n")
		case x.User != "":
			c.WriteString("          <username>" + x.User + "</username>\n          <password>" + secret + "</password>\n          <usernameSecret>false</usernameSecret>\n")
		default:
			c.WriteString("          <secret>" + secret + "</secret>\n")
		}
		c.WriteString("        </" + x.Class + ">\n")
	}
	add("/credentials.xml", 0o600, c.String()+"      </java.util.concurrent.CopyOnWriteArrayList>\n    </entry>\n  </domainCredentialsMap>\n</com.cloudbees.plugins.credentials.SystemCredentialsProvider>")

	admin := "admin_" + m.Seed.Digits("jenkins/user", 19)
	add("/users/users.xml", 0o644, head+"<hudson.model.UserIdMapper>\n  <version>1</version>\n  <idToDirectoryNameMap class=\"concurrent-hash-map\">\n    <entry>\n      <string>admin</string>\n      <string>"+admin+"</string>\n    </entry>\n  </idToDirectoryNameMap>\n</hudson.model.UserIdMapper>")
	add("/users/"+admin+"/config.xml", 0o600, head+"<user>\n  <version>10</version>\n  <id>admin</id>\n  <fullName>admin</fullName>\n  <properties>\n    <hudson.security.HudsonPrivateSecurityRealm_-Details>\n      <passwordHash>#jbcrypt:$2a$10$"+Token(m.Seed, "jenkins/bcrypt", alnum+"./", 53)+"</passwordHash>\n    </hudson.security.HudsonPrivateSecurityRealm_-Details>\n    <hudson.tasks.Mailer_-UserProperty plugin=\""+jenkinsPlugin("mailer")+"\">\n      <emailAddress>"+Staff(m)[0]+"@"+m.Domain+"</emailAddress>\n    </hudson.tasks.Mailer_-UserProperty>\n  </properties>\n</user>")
	dir("/users/" + admin)
	for i, j := range JenkinsJobs(m) {
		x := jenkinsLast(m, i, now)
		at = x.At
		for _, d := range []string{"", "/builds", "/builds/" + strconv.Itoa(x.N)} {
			dir("/jobs/" + j + d)
		}
		add("/jobs/"+j+"/config.xml", 0o644, JenkinsJob(m, i))
		add("/jobs/"+j+"/nextBuildNumber", 0o644, strconv.Itoa(x.N+1)+"\n")
		add("/jobs/"+j+"/builds/legacyIds", 0o644, "")
		add("/jobs/"+j+"/builds/"+strconv.Itoa(x.N)+"/build.xml", 0o644, x.XML(version))
		add("/jobs/"+j+"/builds/"+strconv.Itoa(x.N)+"/log", 0o644, x.Log)
	}
}

// JenkinsBuild is a build of a job.
type JenkinsBuild struct {
	Job, User string // the user is "" for nobody in particular
	N         int
	At        time.Time
	Took      time.Duration
	OK        bool
	Log       string
}

// Result is how it ended.
func (x JenkinsBuild) Result() string { return pick(x.OK, "SUCCESS", "FAILURE") }

// XML is the build.xml that Jenkins keeps of it.
func (x JenkinsBuild) XML(version string) string {
	who := "<hudson.model.Cause_-UserIdCause/>"
	if x.User != "" {
		who = "<hudson.model.Cause_-UserIdCause>\n            <userId>" + xmlText(x.User) + "</userId>\n          </hudson.model.Cause_-UserIdCause>"
	}
	ms := strconv.FormatInt(x.At.UnixMilli(), 10)
	return "<?xml version='1.1' encoding='UTF-8'?>\n<build>\n  <actions>\n    <hudson.model.CauseAction>\n      <causeBag class=\"linked-hash-map\">\n        <entry>\n          " + who + "\n          <int>1</int>\n        </entry>\n      </causeBag>\n    </hudson.model.CauseAction>\n  </actions>\n" +
		"  <queueId>" + strconv.Itoa(x.N) + "</queueId>\n  <timestamp>" + ms + "</timestamp>\n  <startTime>" + ms + "</startTime>\n  <result>" + x.Result() + "</result>\n  <duration>" + strconv.FormatInt(x.Took.Milliseconds(), 10) + "</duration>\n  <charset>UTF-8</charset>\n  <keepLog>false</keepLog>\n  <builtOn></builtOn>\n" +
		"  <workspace>" + JenkinsHome + "/workspace/" + xmlText(x.Job) + "</workspace>\n  <hudsonVersion>" + version + "</hudsonVersion>\n  <scm class=\"hudson.scm.NullSCM\"/>\n  <culprits class=\"com.google.common.collect.EmptyImmutableSortedSet\"/>\n</build>"
}

var jenkinsField = regexp.MustCompile(`<(userId|timestamp|result|duration)>([^<]*)<`)

// ReadJenkinsBuild reads a build.xml, as far as the API tells it.
func ReadJenkinsBuild(job string, n int, text []byte) JenkinsBuild {
	x := JenkinsBuild{Job: job, N: n}
	for _, f := range jenkinsField.FindAllSubmatch(text[:min(len(text), 64<<10)], 32) {
		v, _ := strconv.ParseInt(string(f[2]), 10, 48)
		switch string(f[1]) {
		case "userId":
			x.User = html.UnescapeString(string(f[2]))
		case "timestamp":
			x.At = time.UnixMilli(v)
		case "duration":
			x.Took = time.Duration(v) * time.Millisecond
		case "result":
			x.OK = string(f[2]) == "SUCCESS"
		}
	}
	return x
}

// jenkinsLast is the last build of the i-th job before now. There is one a week, so that a restart changes nothing.
func jenkinsLast(m *identity.Machine, i int, now time.Time) JenkinsBuild {
	const week = 7 * 24 * time.Hour
	job := JenkinsJobs(m)[i]
	at := now.UTC().Truncate(week).Add(-time.Duration(m.Seed.Int("jenkins/at/"+job, 60*3600_000)) * time.Millisecond)
	x := JenkinsBuild{Job: job, User: "admin", N: 60 + m.Seed.Int("jenkins/builds/"+job, 300) + int(at.Sub(m.Installed)/week), At: at, OK: i != 1}
	x.Took = time.Duration(4000+m.Seed.Int("jenkins/took/"+job, 90_000)) * time.Millisecond

	repo := "git@" + m.Story.Host("git") + ":" + m.Story.Name(story.Repository, []string{"inference", "training", "evaluations"}[i%3]) + ".git"
	dir, head := JenkinsHome+"/workspace/"+job, m.Seed.Hex("jenkins/head/"+job+strconv.Itoa(x.N), 40)
	about := []string{"Bump the image", "Pin the driver version", "Update the config", "Raise the timeout", "Merge branch 'main'", "Fix the paths", "Drop the old settings", "Use the new registry"}[m.Seed.Int("jenkins/message/"+job, 8)]
	var b strings.Builder
	b.WriteString("Started by user admin\nRunning as SYSTEM\nBuilding on the built-in node in workspace " + dir + "\nThe recommended git tool is: NONE\nusing credential " + JenkinsCredentials(m)[2].ID + "\n > git rev-parse --resolve-git-dir " + dir + "/.git # timeout=10\nFetching changes from the remote Git repository\n")
	b.WriteString(" > git config remote.origin.url " + repo + " # timeout=10\nFetching upstream changes from " + repo + "\n > git --version # timeout=10\n > git --version # 'git version 2.43.0'\nusing GIT_SSH to set credentials deploy key\n > git fetch --tags --force --progress -- " + repo + " +refs/heads/*:refs/remotes/origin/* # timeout=10\n")
	b.WriteString(" > git rev-parse refs/remotes/origin/main^{commit} # timeout=10\nChecking out Revision " + head + " (refs/remotes/origin/main)\n > git config core.sparsecheckout # timeout=10\n > git checkout -f " + head + " # timeout=10\nCommit message: \"" + about + "\"\n > git rev-list --no-walk " + head + " # timeout=10\n")
	b.WriteString("[" + job + "] $ /bin/sh -xe /tmp/jenkins" + m.Seed.Digits("jenkins/tmp/"+job, 19) + ".sh\n")
	b.WriteString([]string{
		"+ docker login -u " + Staff(m)[2] + " -p **** " + m.Story.Host("registry") + "\nWARNING! Using --password via the CLI is insecure. Use --password-stdin.\nLogin Succeeded\n+ docker compose pull\n+ docker compose up -d\n",
		"+ ./scripts/build.sh\n/tmp/jenkins" + m.Seed.Digits("jenkins/tmp/"+job, 19) + ".sh: 2: ./scripts/build.sh: Permission denied\nBuild step 'Execute shell' marked build as failure\n",
		"+ python3 -m eval --suite nightly\n",
	}[i%3])
	x.Log = b.String() + "Finished: " + x.Result() + "\n"
	return x
}

// JenkinsJob is the config.xml of the i-th job.
func JenkinsJob(m *identity.Machine, i int) string {
	repo := m.Story.Name(story.Repository, []string{"inference", "training", "evaluations"}[i%3])
	cmd := []string{"docker login -u " + Staff(m)[2] + " -p $REGISTRY_PASSWORD " + m.Story.Host("registry") + "\ndocker compose pull\ndocker compose up -d", "./scripts/build.sh", "python3 -m eval --suite nightly"}[i%3]
	return "<?xml version='1.1' encoding='UTF-8'?>\n<project>\n  <description></description>\n  <keepDependencies>false</keepDependencies>\n  <properties/>\n  <scm class=\"hudson.plugins.git.GitSCM\" plugin=\"" + jenkinsPlugin("git") + "\">\n    <configVersion>2</configVersion>\n    <userRemoteConfigs>\n      <hudson.plugins.git.UserRemoteConfig>\n        <url>git@" + m.Story.Host("git") + ":" + repo + ".git</url>\n        <credentialsId>" + JenkinsCredentials(m)[2].ID + "</credentialsId>\n      </hudson.plugins.git.UserRemoteConfig>\n    </userRemoteConfigs>\n    <branches>\n      <hudson.plugins.git.BranchSpec>\n        <name>*/main</name>\n      </hudson.plugins.git.BranchSpec>\n    </branches>\n  </scm>\n  <canRoam>true</canRoam>\n  <disabled>false</disabled>\n  <blockBuildWhenDownstreamBuilding>false</blockBuildWhenDownstreamBuilding>\n  <blockBuildWhenUpstreamBuilding>false</blockBuildWhenUpstreamBuilding>\n  <triggers/>\n  <concurrentBuild>false</concurrentBuild>\n  <builders>\n    <hudson.tasks.Shell>\n      <command>" + xmlText(cmd) + "</command>\n      <configuredLocalRules/>\n    </hudson.tasks.Shell>\n  </builders>\n  <publishers/>\n  <buildWrappers/>\n</project>"
}
