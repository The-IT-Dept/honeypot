package web

import (
	"net/http"
	"path"
	"regexp"
	"strings"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/httpx"
)

// What else a GeoServer of that age does for anybody: it reads the files that a style's document speaks of
// (CVE-2025-58360), and it keeps queries under a name, for which one has to sign in unless the service is written with
// something in front (CVE-2026-129243); in what is kept, files are included too (CVE-2026-120705).

var (
	entity   = regexp.MustCompile(`<!ENTITY\s+(%\s+)?([\w.-]{1,64})\s+(?:SYSTEM|PUBLIC\s+(?:"[^"]*"|'[^']*'))\s+(?:"([^"]+)"|'([^']+)')`)
	include  = regexp.MustCompile(`<(?:\w+:)?include\b[^>]*\bhref\s*=\s*(?:"([^"]+)"|'([^']+)')[^>]*>(?:\s*</(?:\w+:)?include>)?`)
	storedID = regexp.MustCompile(`(?i)<(?:\w+:)?(?:StoredQueryDefinition|DropStoredQuery)\b[^>]*\bid\s*=\s*["']([^"']+)["']`)
	storedAs = regexp.MustCompile(`(?s)<(?:\w+:)?QueryExpressionText\b[^>]*>(.*?)</(?:\w+:)?QueryExpressionText>`)
	service  = regexp.MustCompile(`\bservice\s*=\s*["']([^"']*)["']`)
)

const maxStored = 32 << 10

// entityText reads what a document names: a file is read as the server would, and to an address it would have to go.
func (q *req) entityText(at string) (text, missing string) {
	if scheme, rest, ok := strings.Cut(at, "://"); ok && scheme != "file" {
		httpx.Log(q.r, event.Event{Kind: event.Forward, Data: map[string]any{"target": at, "via": "xxe"}})
		host, _, _ := strings.Cut(rest, "/")
		return "", "java.net.ConnectException: Connection timed out: " + host
	}
	name := path.Clean("/" + strings.TrimPrefix(strings.TrimPrefix(at, "file:"), "//"))
	b, ok := q.disk(name)
	if !ok {
		why := "No such file or directory"
		if i, err := q.fs(33).Stat(name); err == nil && i.Mode.IsDir() { // of which Java gives the names
			l, _ := q.fs(33).ReadDir(name)
			for _, i := range l[:min(len(l), 500)] {
				text += path.Base(i.Path) + "\n"
			}
			return text, ""
		} else if err == nil {
			why = "Permission denied"
		}
		return "", "java.io.FileNotFoundException: " + name + " (" + why + ")"
	}
	return string(b), ""
}

// stored answers for GeoServer's queries under a name and for documents with entities, and reports whether it did.
func (q *req) stored() bool {
	doc, v := string(httpx.Body(q.r)), httpx.Query(q.r)
	param := func(name string) string {
		for k, l := range v {
			if strings.EqualFold(k, name) {
				return l[0]
			}
		}
		return ""
	}
	xml := func(code int, body string) {
		q.dynamic(code, "text/xml", `<?xml version="1.0" encoding="UTF-8"?>`+body)
	}
	if m := entity.FindStringSubmatch(doc); m != nil {
		text, missing := q.entityText(m[3] + m[4])
		if missing == "" && !strings.Contains(doc, "&"+m[2]+";") {
			return false
		}
		if missing == "" {
			missing = "Unknown layer: " + text
		}
		q.dynamic(http.StatusOK, "text/xml", `<?xml version="1.0" encoding="UTF-8" standalone="no"?><!DOCTYPE ServiceExceptionReport SYSTEM "`+q.origin()+`/geoserver/schemas/wms/1.1.1/WMS_exception_1_1_1.dtd"> <ServiceExceptionReport version="1.1.1" >   <ServiceException>
      `+escape(missing)+`
</ServiceException></ServiceExceptionReport>`)
		return true
	}
	what, of := param("request"), param("service")
	for _, x := range []string{"CreateStoredQuery", "DropStoredQuery", "DescribeStoredQueries", "ListStoredQueries"} {
		if doc != "" && strings.Contains(doc, x) {
			what = x
			if m := service.FindStringSubmatch(doc); m != nil {
				of = m[1]
			}
			break
		}
	}
	const key, ns = "geoserver/stored", ` xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:wfs="http://www.opengis.net/wfs/2.0" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"`
	id := param("storedQuery_id")
	if m := storedID.FindStringSubmatch(doc); m != nil {
		id = m[1]
	}
	was, text, _ := strings.Cut(q.noted(key), "\n") // one for each source
	switch {
	case strings.EqualFold(what, "CreateStoredQuery"), strings.EqualFold(what, "DropStoredQuery"):
		if !strings.Contains(of, "/") {
			user, pass, ok := q.r.BasicAuth()
			if !ok || !q.enter(user, pass, "admin") {
				q.dynamic(http.StatusUnauthorized, "", "", "WWW-Authenticate", `Basic realm="GeoServer Realm"`)
				return true
			}
		}
		if strings.EqualFold(what, "DropStoredQuery") {
			q.note(key, "")
			xml(http.StatusOK, `<wfs:DropStoredQueryResponse`+ns+` status="OK"/>`)
			return true
		}
		m := storedAs.FindStringSubmatch(doc)
		if m == nil || id == "" {
			return false
		}
		q.note(key, strings.ReplaceAll(id, "\n", " ")+"\n"+m[1][:min(len(m[1]), maxStored)])
		xml(http.StatusOK, `<wfs:CreateStoredQueryResponse`+ns+` status="OK"/>`)
	case strings.EqualFold(what, "DescribeStoredQueries"):
		if was == "" || id != "" && id != was {
			if id != "" {
				xml(http.StatusBadRequest, `<ows:ExceptionReport xmlns:ows="http://www.opengis.net/ows/1.1" version="2.0.0"><ows:Exception exceptionCode="InvalidParameterValue" locator="storedQuery_id"><ows:ExceptionText>Stored query `+escape(id)+` does not exist.</ows:ExceptionText></ows:Exception></ows:ExceptionReport>`)
				return true
			}
			xml(http.StatusOK, `<wfs:DescribeStoredQueriesResponse`+ns+`/>`)
			return true
		}
		n := 0
		text = include.ReplaceAllStringFunc(unquoteXML(text), func(s string) string {
			if n++; n > 8 {
				return ""
			}
			m := include.FindStringSubmatch(s)
			b, _ := q.entityText(m[1] + m[2])
			return escape(b)
		})
		xml(http.StatusOK, `<wfs:DescribeStoredQueriesResponse`+ns+`><wfs:StoredQueryDescription id="`+escape(was)+`"><wfs:QueryExpressionText isPrivate="false" language="urn:ogc:def:queryLanguage:OGC-WFS::WFS_QueryExpression" returnFeatureTypes="">`+text+`</wfs:QueryExpressionText></wfs:StoredQueryDescription></wfs:DescribeStoredQueriesResponse>`)
	case strings.EqualFold(what, "ListStoredQueries"):
		one := ""
		if was != "" {
			one = `<wfs:StoredQuery id="` + escape(was) + `"><wfs:ReturnFeatureType/></wfs:StoredQuery>`
		}
		xml(http.StatusOK, `<wfs:ListStoredQueriesResponse`+ns+`><wfs:StoredQuery id="urn:ogc:def:query:OGC-WFS::GetFeatureById"><wfs:ReturnFeatureType/></wfs:StoredQuery>`+one+`</wfs:ListStoredQueriesResponse>`)
	default:
		return false
	}
	return true
}
