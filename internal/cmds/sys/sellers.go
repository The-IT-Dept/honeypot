package sys

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/accounts"
	"github.com/the-it-dept/honeypot/internal/shell"
)

// This file is what the companies that sell models need besides internal/accounts: their certificates, the time that a
// model takes, answers that come word by word, and the ways of curl to say where a host is.

// signedBy is who signed the certificate of such a company, the root that it is under, and the name that it is made out
// to, as they were in December 2026.
func signedBy(host string) (issuer pkix.Name, root, name string) {
	by := func(c, o, cn, root, name string) (pkix.Name, string, string) {
		return pkix.Name{Country: []string{c}, Organization: []string{o}, CommonName: cn}, root, cmpOr(name, host)
	}
	const google = "Google Trust Services"
	switch s := accounts.Seller(host); s {
	case "openai", "anthropic", "groq", "openrouter", "cerebras":
		return by("US", google, "WE1", "GTS Root R4", "")
	case "xai", "replicate":
		return by("US", google, "WE1", "GTS Root R4", strings.TrimPrefix(host, "api."))
	case "together":
		return by("US", google, "WE1", "GTS Root R4", strings.TrimPrefix(host, "api."))
	case "mistral":
		return by("US", google, "WE6", "GTS Root R4", "")
	case "gemini":
		return by("US", google, "WR2", "GTS Root R1", "upload.video.google.com")
	case "elevenlabs":
		return by("US", google, "WR3", "GTS Root R1", "elevenlabs.io")
	case "deepseek":
		return by("US", "Amazon", "Amazon RSA 2048 S24", "Amazon Root CA 1", "*.deepseek.com")
	case "fireworks":
		return by("US", "Amazon", "Amazon RSA 2048 M04", "Amazon Root CA 1", "")
	case "huggingface":
		return by("US", "Amazon", "Amazon RSA 2048 M01", "Amazon Root CA 1", "huggingface.co")
	case "bedrock":
		return by("US", "Amazon", "Amazon RSA 2048 S22", "Amazon Root CA 1", "")
	case "perplexity":
		return by("US", "Let's Encrypt", "YE1", "Root YE", "perplexity.ai")
	case "cohere":
		return by("US", "Let's Encrypt", "YR2", "Root YR", "")
	case "moonshot":
		return by("US", "DigiCert Inc", "RapidSSL TLS RSA CA G1", "DigiCert Global Root G2", "*"+strings.TrimPrefix(host, "api"))
	case "dashscope":
		return by("BE", "GlobalSign nv-sa", "GlobalSign GCC R46 OV TLS CA 2025", "GlobalSign Root R46", "*.aliyuncs.com")
	case "azure":
		_, zone, _ := strings.Cut(host, ".")
		return by("US", "Microsoft Corporation", "MSFT RS256 CA-1", "DigiCert Global Root G2", "*."+zone)
	}
	return pkix.Name{}, "", ""
}

// rootOf is the whole name of a root that machines trust.
func rootOf(cn string) pkix.Name {
	n := func(c, o string, unit ...string) pkix.Name {
		return pkix.Name{Country: []string{c}, Organization: []string{o}, OrganizationalUnit: unit, CommonName: cn}
	}
	switch w, _, _ := strings.Cut(cn, " "); w {
	case "GTS":
		return n("US", "Google Trust Services LLC")
	case "Amazon":
		return n("US", "Amazon")
	case "Root":
		return n("US", "ISRG")
	case "ISRG":
		return n("US", "Internet Security Research Group")
	case "GlobalSign":
		return n("BE", "GlobalSign nv-sa")
	case "Sectigo":
		return n("GB", "Sectigo Limited")
	case "DigiCert":
		return n("US", "DigiCert Inc", "www.digicert.com")
	}
	return pkix.Name{CommonName: cn}
}

// elliptical are the authorities that sign with a curve: the others do it with RSA.
var elliptical = map[string]elliptic.Curve{"WE1": elliptic.P256(), "WE6": elliptic.P384(), "YE1": elliptic.P384(), "Sectigo Public Server Authentication CA DV E36": elliptic.P256(), "DigiCert Global G3 TLS ECC SHA384 2020 CA1": elliptic.P384()}

// rsaKeys are made once, for they take long: one for all authorities and one for all sites. Nobody gets to see that.
var rsaKeys = sync.OnceValues(func() (l [2]*rsa.PrivateKey, err error) {
	for i := range l {
		if l[i], err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			return l, err
		}
	}
	return l, nil
})

// issuerKeys are the keys of an authority and of a site that it signs for, of the kinds that the real ones have.
func issuerKeys(issuer string) (top, site crypto.Signer, err error) {
	curve := elliptical[issuer]
	if curve == nil {
		l, err := rsaKeys()
		if err != nil {
			return nil, nil, err
		}
		if issuer != "WR2" { // under which Google's own sites have a curve
			return l[0], l[1], nil
		}
		site, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		return l[0], site, err
	}
	if top, err = ecdsa.GenerateKey(curve, rand.Reader); err != nil {
		return nil, nil, err
	}
	site, err = ecdsa.GenerateKey(pick(issuer == "YE1", curve, elliptic.P256()), rand.Reader)
	return top, site, err
}

// above is how the root signs for an authority.
func above(issuer string) x509.SignatureAlgorithm {
	return pick(elliptical[issuer] != nil, x509.ECDSAWithSHA384, x509.SHA256WithRSA)
}

// secondly are others that answer by HTTP/2: those that a visitor with a key of the machine comes to next.
var secondly = []string{"huggingface.co", "github.com", "api.github.com", "raw.githubusercontent.com", "gitlab.com", "pypi.org", "files.pythonhosted.org", "registry.npmjs.org", "api.wandb.ai"}

// second makes of an answer what curl shows of one that came by HTTP/2, which is how it asks these companies unless it
// is told not to. Between the two ends here it is HTTP/1.1 all the same.
func (a *reply) second() {
	var b strings.Builder
	for l := range strings.Lines(a.raw) {
		if strings.HasPrefix(l, "HTTP/1.") {
			f := strings.SplitN(strings.TrimSpace(l), " ", 3)
			if len(f) < 2 {
				return
			}
			b.WriteString("HTTP/2 " + f[1] + " \r\n")
			continue
		}
		k, v, ok := strings.Cut(l, ":")
		k = strings.ToLower(k)
		if ok && (k == "connection" || k == "transfer-encoding" || k == "keep-alive") {
			continue
		}
		b.WriteString(pick(ok, k+":"+v, l))
	}
	a.raw, a.h2 = b.String(), true
}

// streamLines are what curl -v says of a request before it goes as HTTP/2.
func streamLines(r request) string {
	var b strings.Builder
	path := r.u.RequestURI()
	fmt.Fprintf(&b, "* using HTTP/2\n* [HTTP/2] [1] OPENED stream for %s\n* [HTTP/2] [1] [:method: %s]\n* [HTTP/2] [1] [:scheme: https]\n* [HTTP/2] [1] [:authority: %s]\n* [HTTP/2] [1] [:path: %s]", r.u, r.method, r.u.Host, path)
	for _, l := range r.lines {
		if k, v, ok := strings.Cut(l, ":"); ok && !strings.EqualFold(k, "Host") {
			b.WriteString("\n* [HTTP/2] [1] [" + strings.ToLower(k) + ": " + strings.TrimSpace(v) + "]")
		}
	}
	return b.String()
}

// addresses are all those of a host, as curl lists them.
func addresses(p *shell.Proc, host string, at netip.Addr) (six, four string) {
	six, four = "(none)", at.String()
	if a, err := resolve(p, host); err == nil && len(a.V4) > 0 && a.V4[0] == at {
		join := func(l []netip.Addr) string {
			var s []string
			for _, x := range l {
				s = append(s, x.String())
			}
			return strings.Join(s, ", ")
		}
		if four = join(a.V4); len(a.V6) > 0 {
			six = join(a.V6)
		}
	}
	return six, four
}

// plainly is what the servers in front of such a company say to somebody who comes without TLS: whatever he has to say,
// he is to say it again with it.
func (s *site) plainly(host string, q *http.Request) (page, bool) {
	if s.port == 443 || accounts.Seller(host) == "" {
		return page{}, false
	}
	date := "Date: " + s.p.Now().UTC().Format(http.TimeFormat)
	to := "Location: https://" + host + q.URL.RequestURI()
	return page{status: "301 Moved Permanently", head: []string{date, "Content-Type: text/html", "", "Connection: keep-alive", "Cache-Control: max-age=3600", to},
		body: "<html>\r\n<head><title>301 Moved Permanently</title></head>\r\n<body>\r\n<center><h1>301 Moved Permanently</h1></center>\r\n</body>\r\n</html>\r\n"}, true
}

// maxSteps is how many times a streamed answer stops on its way.
const maxSteps = 40

// send writes g to whoever asked for it, when it is time.
func (s *site) send(ctx context.Context, out io.Writer, g page, method string) {
	if g.wait > 0 && !pause(ctx, s.p, g.wait) {
		return
	}
	if !g.stream || method == http.MethodHead {
		_, _ = io.WriteString(out, g.wire(method))
		return
	}
	l := events(g.body)
	g.chunks, g.body = true, ""
	head, _, _ := strings.Cut(g.wire(method), "\r\n\r\n")
	if _, err := io.WriteString(out, head+"\r\n\r\n"); err != nil {
		return
	}
	each := max(1, (len(l)+maxSteps-1)/maxSteps)
	for i := 0; i < len(l); i += each {
		var b strings.Builder
		for _, e := range l[i:min(len(l), i+each)] {
			fmt.Fprintf(&b, "%x\r\n%s\r\n", len(e), e)
		}
		if _, err := io.WriteString(out, b.String()); err != nil || !pause(ctx, s.p, g.over*time.Duration(each)/time.Duration(len(l))) {
			return
		}
	}
	_, _ = io.WriteString(out, "0\r\n\r\n")
}

// events are the parts that a stream comes in, by what ends each.
func events(s string) (l []string) {
	for _, end := range []string{"\r\n\r\n", "\n\n", ",\r\n", "\n"} {
		if strings.Contains(s, end) {
			l = strings.SplitAfter(s, end)
			return slices.DeleteFunc(l, func(e string) bool { return e == "" })
		}
	}
	return []string{s}
}

// whereTold is where curl was told that a host is, by --resolve or --connect-to, which also names a port.
func whereTold(p *shell.Proc, o *opts, host string, port int) (at netip.Addr, to int) {
	for _, v := range o.all("connect-to") {
		f := strings.Split(clip(v, 1000), ":")
		if len(f) != 4 || f[0] != "" && !strings.EqualFold(f[0], host) || f[1] != "" && f[1] != strconv.Itoa(port) {
			continue
		}
		if n, err := strconv.Atoi(f[3]); err == nil && n > 0 && n < 1<<16 {
			port = n
		}
		if f[2] != "" {
			at, _ = lookup(p, f[2])
		}
		return at, port
	}
	for _, v := range o.all("resolve") {
		f := strings.SplitN(strings.TrimPrefix(clip(v, 1000), "+"), ":", 3)
		if len(f) == 3 && (f[0] == "*" || strings.EqualFold(f[0], host)) && f[1] == strconv.Itoa(port) {
			first, _, _ := strings.Cut(f[2], ",")
			if a, err := netip.ParseAddr(strings.Trim(first, "[]")); err == nil {
				at = a.Unmap()
			}
		}
	}
	return at, port
}

// toldOf are the lines that curl -v has about --resolve before anything else.
func toldOf(o *opts) (l []string) {
	for _, v := range o.all("resolve") {
		if f := strings.SplitN(strings.TrimPrefix(clip(v, 1000), "+"), ":", 3); len(f) == 3 {
			l = append(l, "* Added "+strings.Join(f, ":")+" to DNS cache")
			if f[0] == "*" {
				l = append(l, "* RESOLVE *:"+f[1]+" using wildcard")
			}
		}
	}
	return l
}
