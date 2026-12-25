package accounts

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/world"
)

// Metadata is the service at 169.254.169.254 by which an instance learns what it is, and gets keys. There is one only
// where the operator chose all the bait there is: a server that stands in a rack has no such thing, and ok is false.
func Metadata(m *identity.Machine, now time.Time, host string, q *http.Request) (a Answer, ok bool) {
	if !m.Story.AllBait() {
		return a, false
	}
	now = now.UTC()
	google := strings.Contains(strings.ToLower(host), "google") || strings.HasPrefix(q.URL.Path, "/computeMetadata")
	head := []string{"Content-Type: text/plain", "Accept-Ranges: none", "Last-Modified: " + m.Boot.UTC().Format(http.TimeFormat), "Date: " + now.Format(http.TimeFormat), "Server: EC2ws", "Connection: close"}
	fail := func(code int) Answer {
		s := fmt.Sprintf("%d - %s", code, http.StatusText(code))
		if code == http.StatusMethodNotAllowed {
			s = "405 - Not Allowed"
		}
		return Answer{Code: code, Head: []string{"Content-Type: text/html", "Date: " + now.Format(http.TimeFormat), "Server: EC2ws", "Connection: close"},
			Body: []byte("<?xml version=\"1.0\" encoding=\"iso-8859-1\"?>\n<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Transitional//EN\"\n\t\"http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd\">\n<html xmlns=\"http://www.w3.org/1999/xhtml\" xml:lang=\"en\" lang=\"en\">\n <head>\n  <title>" + s + "</title>\n </head>\n <body>\n  <h1>" + s + "</h1>\n </body>\n</html>\n")}
	}
	if google {
		return googleMetadata(m, now, q), true
	}
	const ttl = "X-Aws-Ec2-Metadata-Token-Ttl-Seconds"
	version, path, _ := strings.Cut(strings.TrimPrefix(q.URL.Path, "/"), "/")
	versions := []string{"1.0", "2007-01-19", "2007-03-01", "2007-08-29", "2007-10-10", "2007-12-15", "2008-02-01", "2008-09-01", "2009-04-04", "2011-01-01", "2011-05-01", "2012-01-12", "2014-02-25", "2014-11-05", "2015-10-20", "2016-04-19", "2016-06-30", "2016-09-02", "2018-03-28", "2018-08-17", "2018-09-24", "2019-10-01", "2020-10-27", "2021-01-03", "2021-03-23", "2021-07-15", "2022-09-24", "2024-04-11", "latest"}
	if version == "latest" && strings.Trim(path, "/") == "api/token" {
		n, err := strconv.Atoi(q.Header.Get(ttl))
		switch {
		case q.Method != http.MethodPut:
			return fail(http.StatusMethodNotAllowed), true
		case q.Header.Get("X-Forwarded-For") != "":
			return fail(http.StatusForbidden), true
		case err != nil || n < 1 || n > 21600:
			return fail(http.StatusBadRequest), true
		}
		return Answer{Code: 200, Head: append(head, "X-Aws-Ec2-Metadata-Token-Ttl-Seconds: "+strconv.Itoa(n)), Body: []byte(session(m, now.Add(time.Duration(n)*time.Second)))}, true
	}
	if q.Method != http.MethodGet && q.Method != http.MethodHead {
		return fail(http.StatusMethodNotAllowed), true
	}
	if t := q.Header.Values("X-Aws-Ec2-Metadata-Token"); len(t) > 0 && !fresh(m, t[0], now) {
		return fail(http.StatusUnauthorized), true
	}
	if version == "" {
		return Answer{Code: 200, Head: head, Body: []byte(strings.Join(versions, "\n"))}, true
	}
	if !slices.Contains(versions, version) {
		return fail(http.StatusNotFound), true
	}
	tree := instanceData(m, now)
	at := strings.Trim(path, "/")
	if at == "meta-data/public-keys" { // whose names are not those of what is in it
		return Answer{Code: 200, Head: head, Body: []byte("0=ops")}, true
	}
	if s, ok := tree[at]; ok {
		return Answer{Code: 200, Head: head, Body: []byte(s)}, true
	}
	// A directory is the names in it.
	var l []string
	for k := range tree {
		rest, ok := strings.CutPrefix(k, at+"/")
		if at == "" {
			rest, ok = k, true
		}
		if !ok {
			continue
		}
		name, _, deeper := strings.Cut(rest, "/")
		if name += pick(deeper, "/", ""); !slices.Contains(l, name) {
			l = append(l, name)
		}
	}
	if len(l) == 0 {
		return fail(http.StatusNotFound), true
	}
	slices.Sort(l)
	if at == "" {
		l = []string{"dynamic", "meta-data", "user-data"}
	}
	return Answer{Code: 200, Head: head, Body: []byte(strings.Join(l, "\n"))}, true
}

// googleMetadata is the same service in Google's cloud, where people look for the token of the service account.
func googleMetadata(m *identity.Machine, now time.Time, q *http.Request) Answer {
	head := []string{"Metadata-Flavor: Google", "Date: " + now.Format(http.TimeFormat), "Server: Metadata Server for VM", "X-XSS-Protection: 0", "X-Frame-Options: SAMEORIGIN"}
	mail, project := world.GoogleAccount(m)
	path := strings.Trim(strings.TrimPrefix(q.URL.Path, "/computeMetadata/v1"), "/")
	if q.URL.Path != "/" && q.Header.Get("Metadata-Flavor") != "Google" {
		return Answer{Code: http.StatusForbidden, Head: append(head, "Content-Type: text/html; charset=UTF-8"), Body: []byte("Missing Metadata-Flavor:Google header.")}
	}
	const sa = "instance/service-accounts"
	is := map[string]string{"": "instance/\noslogin/\nproject/\n", "project/project-id": project, "instance/hostname": m.FQDN(), "instance/name": m.Hostname, sa: mail + "/\ndefault/\n", sa + "/default": "aliases\nemail\nidentity\nscopes\ntoken\n", sa + "/default/email": mail, sa + "/default/scopes": "https://www.googleapis.com/auth/cloud-platform\n",
		sa + "/default/token": `{"access_token":"` + googleToken(m) + `","expires_in":3417,"token_type":"Bearer"}`}
	s, ok := is[strings.Replace(path, mail, "default", 1)]
	if !ok {
		return Answer{Code: http.StatusNotFound, Head: append(head, "Content-Type: text/html; charset=UTF-8"), Body: []byte("<!DOCTYPE html>\n<html lang=en>\n  <title>Error 404 (Not Found)!!1</title>\n  <p><b>404.</b> <ins>That’s an error.</ins>\n  <p>The requested URL was not found on this server.  <ins>That’s all we know.</ins>\n")}
	}
	return Answer{Code: http.StatusOK, Head: append(head, "Content-Type: "+pick(strings.HasPrefix(s, "{"), "application/json", "application/text")), Body: []byte(s)}
}

// InstanceID is what the machine is called in the account, where it is an instance.
func InstanceID(m *identity.Machine) string { return "i-0" + m.Seed.Hex("aws/instance", 16) }

func instanceType(m *identity.Machine) string {
	return pick(world.B300(m), "p6-b300.48xlarge", "p6-b200.48xlarge")
}

func instanceData(m *identity.Machine, now time.Time) map[string]string {
	k, role, account := world.NodeKeys(m), world.NodeRole(m), world.AWSAccount(m)
	when, zone, mac := now.Truncate(time.Hour), m.Region()+"a", "network/interfaces/macs/"+m.MAC+"/"
	stamp := func(t time.Time) string { return t.Format(time.RFC3339) }
	t := map[string]string{
		"meta-data/ami-id": "ami-0" + m.Seed.Hex("aws/ami", 16), "meta-data/ami-launch-index": "0", "meta-data/ami-manifest-path": "(unknown)", "meta-data/block-device-mapping/ami": "/dev/sda1", "meta-data/block-device-mapping/root": "/dev/sda1",
		"meta-data/hostname": m.FQDN(), "meta-data/local-hostname": m.FQDN(), "meta-data/instance-id": InstanceID(m), "meta-data/instance-type": instanceType(m), "meta-data/instance-life-cycle": "on-demand", "meta-data/instance-action": "none",
		"meta-data/local-ipv4": m.PrivateIP.String(), "meta-data/mac": m.MAC, "meta-data/profile": "default-hvm", "meta-data/reservation-id": "r-0" + m.Seed.Hex("aws/reservation", 16), "meta-data/security-groups": "gpu-nodes", "meta-data/services/domain": "amazonaws.com", "meta-data/services/partition": "aws",
		"meta-data/placement/availability-zone": zone, "meta-data/placement/region": m.Region(), "meta-data/system": "nitro",
		"meta-data/" + mac + "local-ipv4s": m.PrivateIP.String(), "meta-data/" + mac + "mac": m.MAC, "meta-data/" + mac + "owner-id": account, "meta-data/" + mac + "security-group-ids": groupID(m, "gpu-nodes"), "meta-data/" + mac + "subnet-id": subnetID(m, m.Region(), 0), "meta-data/" + mac + "vpc-id": vpcID(m, m.Region()),
		"meta-data/iam/info":                         fmt.Sprintf("{\n  \"Code\" : \"Success\",\n  \"LastUpdated\" : %q,\n  \"InstanceProfileArn\" : \"arn:aws:iam::%s:instance-profile/%s\",\n  \"InstanceProfileId\" : %q\n}", stamp(when), account, role, iamID(m, "AIPA", role)),
		"meta-data/iam/security-credentials/" + role: fmt.Sprintf("{\n  \"Code\" : \"Success\",\n  \"LastUpdated\" : %q,\n  \"Type\" : \"AWS-HMAC\",\n  \"AccessKeyId\" : %q,\n  \"SecretAccessKey\" : %q,\n  \"Token\" : %q,\n  \"Expiration\" : %q\n}", stamp(when), k.ID, k.Secret, k.Token, stamp(when.Add(6*time.Hour))),
		"user-data":                           "#cloud-config\nhostname: " + m.Hostname + "\nruncmd:\n  - " + world.ShareMount(m) + "\n  - echo 'HF_TOKEN=" + world.Bait(m).HF + "' >> /etc/environment\n",
		"dynamic/instance-identity/document":  fmt.Sprintf("{\n  \"accountId\" : %q,\n  \"architecture\" : \"x86_64\",\n  \"availabilityZone\" : %q,\n  \"billingProducts\" : null,\n  \"imageId\" : %q,\n  \"instanceId\" : %q,\n  \"instanceType\" : %q,\n  \"pendingTime\" : %q,\n  \"privateIp\" : %q,\n  \"region\" : %q,\n  \"version\" : \"2017-09-30\"\n}", account, zone, "ami-0"+m.Seed.Hex("aws/ami", 16), InstanceID(m), instanceType(m), stamp(m.Boot.UTC()), m.PrivateIP, m.Region()),
		"dynamic/instance-identity/pkcs7":     signatureText(m, "pkcs7", 760),
		"dynamic/instance-identity/signature": signatureText(m, "signature", 128),
	}
	_, public := world.SSHKey(m, "user/"+world.Staff(m)[0], "ops")
	t["meta-data/public-keys/0/openssh-key"] = public
	if m.PublicIP.IsValid() {
		t["meta-data/public-ipv4"], t["meta-data/"+mac+"public-ipv4s"] = m.PublicIP.String(), m.PublicIP.String()
	}
	return t
}

func signatureText(m *identity.Machine, what string, n int) string {
	b := make([]byte, n)
	r := m.Seed.Rand("accounts/" + what)
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	s := base64.StdEncoding.EncodeToString(b)
	var l []string
	for ; len(s) > 76; s = s[76:] {
		l = append(l, s[:76])
	}
	return strings.Join(append(l, s), "\n")
}

// session is a token of the second version of the service. When it ends is in it, so that nothing has to be kept.
func session(m *identity.Machine, until time.Time) string {
	b := binary.BigEndian.AppendUint64([]byte{1, 0, 4}, uint64(until.Unix()))
	b = append(b[:3], b[6:]...) // five bytes will do for the time
	h := hmac.New(sha256.New, []byte(hex(m, "metadata token", 64)))
	h.Write(b)
	return base64.URLEncoding.EncodeToString(h.Sum(b))
}

func fresh(m *identity.Machine, token string, now time.Time) bool {
	b, err := base64.URLEncoding.DecodeString(token)
	if err != nil || len(b) != 40 {
		return false
	}
	until := time.Unix(int64(binary.BigEndian.Uint64(append([]byte{0, 0, 0}, b[3:8]...))), 0) //nolint:gosec // five bytes
	return token == session(m, until) && now.Before(until)
}
