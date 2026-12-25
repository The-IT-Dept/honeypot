package world

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/certs"
	"github.com/the-it-dept/honeypot/internal/identity"
)

// Issuer is who signs the tokens of the cluster's service accounts.
const Issuer = "https://kubernetes.default.svc.cluster.local"

type named struct {
	Name string `json:"name"`
	UID  string `json:"uid"`
}

// claims are the fields of a service account's token, in the order in which the API server writes them.
type claims struct {
	Aud        []string `json:"aud"`
	Exp        int64    `json:"exp"`
	Iat        int64    `json:"iat"`
	Iss        string   `json:"iss"`
	Jti        string   `json:"jti"`
	Kubernetes struct {
		Namespace string `json:"namespace"`
		Node      *named `json:"node,omitempty"`
		Pod       *named `json:"pod,omitempty"`
		Account   named  `json:"serviceaccount"`
		WarnAfter int64  `json:"warnafter,omitempty"`
	} `json:"kubernetes.io"`
	Nbf int64  `json:"nbf"`
	Sub string `json:"sub"`
}

// KeyID names the key that signs them.
func KeyID(m *identity.Machine) string {
	return Token(m.Seed, "kube/kid", alnum+"-_", 43)
}

// ServiceToken is a service account's token. It is signed with the key that lies on the control plane.
func ServiceToken(m *identity.Machine, b Bound, now time.Time, life time.Duration) string {
	m = m.Front()
	at := now.Unix()
	c := claims{Aud: []string{Issuer}, Exp: at + int64(life.Seconds()), Iat: at, Nbf: at, Iss: Issuer, Jti: m.Seed.UUID("kube/jti/" + b.NS + "/" + b.Account + "/" + b.Pod + now.Format(time.RFC3339)), Sub: "system:serviceaccount:" + b.NS + ":" + b.Account}
	if len(b.For) > 0 {
		c.Aud = b.For
	}
	c.Kubernetes.Namespace, c.Kubernetes.Account = b.NS, named{b.Account, AccountUID(m, b.NS, b.Account)}
	if b.Pod != "" {
		c.Kubernetes.Pod, c.Kubernetes.WarnAfter = &named{b.Pod, podUID(m, b.NS, b.Pod)}, at+3607
		if b.Node != "" {
			c.Kubernetes.Node = &named{b.Node, m.Seed.UUID("kube/uid/nodes//" + b.Node)}
		}
	}
	body, _ := json.Marshal(c)
	return signed(m, unsigned(m, body))
}

// AdminAccount is the service account that somebody made to run things with, and gave every right.
func AdminAccount(m *identity.Machine) (ns, name string) {
	return "kube-system", m.Front().Pick("kube/admin", "admin-user", "dashboard-admin", "cluster-ops", "deployer", "ci-admin", "platform-admin", "helm-admin")
}

// AdminToken is the token of that account, of the old kind that is kept in a secret and never ends.
func AdminToken(m *identity.Machine) string { return signed(m.Front(), adminText(m)) }

// SecretToken is a token of that kind for any account, in the secret of that name.
func SecretToken(m *identity.Machine, ns, account, secret string) string {
	return signed(m.Front(), secretText(m, ns, account, secret))
}

// adminText is the token without its signature, for which no key has to be made.
func adminText(m *identity.Machine) string {
	m = m.Front()
	ns, name := AdminAccount(m)
	return secretText(m, ns, name, name+"-token")
}

func secretText(m *identity.Machine, ns, account, secret string) string {
	const p = "kubernetes.io/serviceaccount/"
	body := []byte("{")
	for _, x := range [][2]string{{"iss", "kubernetes/serviceaccount"}, {p + "namespace", ns}, {p + "secret.name", secret}, {p + "service-account.name", account}, {p + "service-account.uid", AccountUID(m, ns, account)}, {"sub", "system:serviceaccount:" + ns + ":" + account}} {
		k, _ := json.Marshal(x[0])
		v, _ := json.Marshal(x[1])
		body = append(append(append(append(body, k...), ':'), v...), ',')
	}
	body[len(body)-1] = '}'
	return unsigned(m, body)
}

func unsigned(m *identity.Machine, body []byte) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"RS256","kid":"`+KeyID(m)+`"}`)) + "." + enc(body)
}

func signed(m *identity.Machine, text string) string {
	k, err := certs.PKIOf(m).Key("sa")
	if err != nil {
		return text + "."
	}
	sum := sha256.Sum256([]byte(text))
	sig, _ := rsa.SignPKCS1v15(nil, k, crypto.SHA256, sum[:])
	return text + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// AccountUID is the ID of a service account, which its tokens name.
func AccountUID(m *identity.Machine, ns, name string) string {
	return m.Front().Seed.UUID("kube/uid/serviceaccounts/" + ns + "/" + name)
}

// TokenOf reads a service account's token that this cluster signed, whoever did it: the key may be stolen. why is what
// the API server's log says of any other, and empty if it is good at now.
func TokenOf(m *identity.Machine, token string, now time.Time) (b Bound, why string) {
	const bad = "invalid bearer token"
	f := strings.Split(token, ".")
	if len(f) != 3 || len(token) > 8<<10 {
		return b, bad
	}
	body, err := base64.RawURLEncoding.DecodeString(f[1])
	sig, err2 := base64.RawURLEncoding.DecodeString(f[2])
	k, err3 := certs.PKIOf(m).Key("sa")
	if err != nil || err2 != nil || err3 != nil {
		return b, bad
	}
	sum := sha256.Sum256([]byte(f[0] + "." + f[1]))
	if rsa.VerifyPKCS1v15(&k.PublicKey, crypto.SHA256, sum[:], sig) != nil {
		return b, bad
	}
	var c claims
	if json.Unmarshal(body, &c) != nil || c.Iss != Issuer && c.Iss != "kubernetes/serviceaccount" || c.Iss == Issuer && !slices.Contains(c.Aud, Issuer) {
		return b, bad
	}
	ns, account, ok := strings.Cut(strings.TrimPrefix(c.Sub, "system:serviceaccount:"), ":")
	if !ok {
		return b, bad
	}
	if c.Exp != 0 && now.Unix() > c.Exp+10 {
		return b, "service account token has expired"
	}
	b = Bound{NS: ns, Account: account}
	if c.Kubernetes.Pod != nil {
		b.Pod = c.Kubernetes.Pod.Name
	}
	return b, ""
}
