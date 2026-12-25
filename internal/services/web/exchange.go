package web

import (
	"encoding/base64"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/winshell"
)

var (
	mailbox    = regexp.MustCompile(`(?i)<EMailAddress>\s*([^<>\s]{1,200})\s*</EMailAddress>`)
	attachment = regexp.MustCompile(`(?s)<(?:\w+:)?FileAttachment>.*?</(?:\w+:)?FileAttachment>`)
	attachName = regexp.MustCompile(`<(?:\w+:)?Name>([^<]{1,200})</`)
	attachBody = regexp.MustCompile(`<(?:\w+:)?Content>([^<]+)</`)
)

// backend is what ProxyShell reaches (CVE-2021-34473): the address after "autodiscover.json" is asked for by the server
// itself, as the system. One learns there who somebody is, then his number, and puts a mail with a web shell among his
// drafts. PowerShell, which would write the mail to a file, does not take the token that is made of all that.
func (q *req) backend() bool {
	raw := strings.ToLower(httpx.Unescape(q.r.URL.RawQuery))
	if !strings.HasSuffix(strings.ToLower(q.path), "/autodiscover.json") || !strings.Contains(raw, "@") {
		return false
	}
	s, body := q.s, httpx.Body(q.r)
	more := []string{"X-CalculatedBETarget", strings.ToLower(winshell.FQDN(s.m)), "X-FEServer", s.m.WinHostname}
	first, _, _ := strings.Cut(winshell.Domain(s.m), ".")
	dn := func(who string) string {
		name, _, _ := strings.Cut(who, "@")
		return "/o=" + escape(s.m.Story.Organisation) + "/ou=Exchange Administrative Group (FYDIBOHF23SPDLT)/cn=Recipients/cn=" + s.m.Seed.Hex("exchange/dn/"+name, 32) + "-" + escape(name)
	}
	switch {
	case strings.Contains(raw, "/autodiscover/autodiscover.xml"):
		m := mailbox.FindStringSubmatch(string(body))
		if m == nil {
			return false
		}
		q.known("proxyshell")
		name, domain, _ := strings.Cut(m[1], "@")
		if !strings.EqualFold(domain, winshell.Domain(s.m)) && !strings.EqualFold(domain, s.m.Domain) {
			q.dynamic(http.StatusOK, "text/xml; charset=utf-8", `<?xml version="1.0" encoding="utf-8"?><Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006"><Response><Error Time="`+time.Now().UTC().Format("15:04:05.0000000")+`" Id="`+s.m.Seed.Digits("owa/id", 10)+`"><ErrorCode>500</ErrorCode><Message>The email address can't be found.</Message><DebugData /></Error></Response></Autodiscover>`, more...)
			return true
		}
		q.dynamic(http.StatusOK, "text/xml; charset=utf-8", `<?xml version="1.0" encoding="utf-8"?><Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006"><Response xmlns="http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a"><User><DisplayName>`+escape(name)+`</DisplayName><LegacyDN>`+dn(strings.ToLower(name))+`</LegacyDN><AutoDiscoverSMTPAddress>`+escape(m[1])+`</AutoDiscoverSMTPAddress><DeploymentId>`+s.m.Seed.UUID("exchange/deployment")+`</DeploymentId></User><Account><AccountType>email</AccountType><Action>settings</Action><MicrosoftOnline>False</MicrosoftOnline><Protocol><Type>EXCH</Type><Server>`+strings.ToLower(winshell.FQDN(s.m))+`</Server><ServerVersion>73C2835A</ServerVersion></Protocol></Account></Response></Autodiscover>`, more...)
	case strings.Contains(raw, "/mapi/emsmdb"):
		who, _, _ := strings.Cut(string(body), "\x00")
		if !strings.HasPrefix(strings.ToLower(who), "/o=") {
			return false
		}
		q.known("proxyshell")
		_, name, _ := strings.Cut(who[strings.LastIndexByte(who, '/'):], "-")
		id := "500"
		if !strings.EqualFold(name, "administrator") {
			id = "1" + s.m.Seed.Digits("exchange/rid/"+strings.ToLower(name), 3)
		}
		q.dynamic(http.StatusOK, "text/html", "<html>\r\n<head>\r\n<title>The user does not have permission.</title>\r\n</head>\r\n<body>\r\n<p>Microsoft.Exchange.MapiHttp.LogonFailedException: '"+strings.ToUpper(first)+"\\SYSTEM' can't act as owner of a UserMailbox object '"+escape(who)+"' with SID "+winshell.SID(s.m)+"-"+id+" and MasterAccountSid  (StoreError=LoginPerm)</p>\r\n</body>\r\n</html>", append(more, "X-ResponseCode", "10")...)
	case strings.Contains(raw, "/ews/"):
		q.known("proxyshell")
		for _, m := range attachment.FindAllString(string(body), 8) {
			name, data := attachName.FindStringSubmatch(m), attachBody.FindStringSubmatch(m)
			if name == nil || data == nil {
				continue
			}
			if b, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(data[1]), "")); err == nil {
				q.keep(name[1], b)
			}
		}
		q.dynamic(http.StatusOK, "text/xml; charset=utf-8", `<?xml version="1.0" encoding="utf-8"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Header><h:ServerVersionInfo MajorVersion="15" MinorVersion="2" MajorBuildNumber="858" MinorBuildNumber="5" Version="V2017_07_11" xmlns:h="http://schemas.microsoft.com/exchange/services/2006/types"/></s:Header><s:Body><m:CreateItemResponse xmlns:m="http://schemas.microsoft.com/exchange/services/2006/messages" xmlns:t="http://schemas.microsoft.com/exchange/services/2006/types"><m:ResponseMessages><m:CreateItemResponseMessage ResponseClass="Success"><m:ResponseCode>NoError</m:ResponseCode><m:Items><t:Message><t:ItemId Id="AAMk`+base64.StdEncoding.EncodeToString([]byte(s.m.Seed.Hex("exchange/item/"+q.source(), 60)))+`" ChangeKey="CQAAABYAAAB`+s.m.Seed.Hex("exchange/change", 12)+`"/></t:Message></m:Items></m:CreateItemResponseMessage></m:ResponseMessages></m:CreateItemResponse></s:Body></s:Envelope>`, more...)
	case strings.Contains(raw, "/powershell"):
		q.known("proxyshell")
		if q.r.Method == http.MethodPost {
			q.dynamic(http.StatusInternalServerError, "application/soap+xml;charset=UTF-8", `<s:Envelope xml:lang="en-US" xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"><s:Body><s:Fault><s:Code><s:Value>s:Sender</s:Value><s:Subcode><s:Value>w:AccessDenied</s:Value></s:Subcode></s:Code><s:Reason><s:Text xml:lang="en-US">Access is denied. </s:Text></s:Reason></s:Fault></s:Body></s:Envelope>`, more...)
			return true
		}
		q.dynamic(http.StatusOK, "application/soap+xml;charset=UTF-8", "", more...)
	case strings.Contains(raw, "/owa/"):
		q.dynamic(http.StatusInternalServerError, "text/html; charset=utf-8", "", append(more, "X-OWA-Error", "Microsoft.Exchange.Clients.Owa2.Server.Core.OwaADUserNotFoundException", "X-OWA-Version", owaVersion)...)
	default:
		return false
	}
	return true
}
