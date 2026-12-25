package accounts

import (
	"bytes"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const xmlHead = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"

func (v *Visitor) s3Head(more ...string) []string {
	return append([]string{"x-amz-id-2: " + base64.StdEncoding.EncodeToString([]byte(hex(v.M, "aws/id-2/"+v.Now.String(), 56))), "x-amz-request-id: " + strings.ToUpper(hex(v.M, "aws/request/"+v.Now.String()+v.Src, 16)), v.date()}, append(more, "Server: AmazonS3")...)
}

func (v *Visitor) s3Fault(q *http.Request, bucket, path string, f *Fault) Answer {
	head := v.s3Head("Content-Type: application/xml")
	about := ""
	switch f.Code {
	case "NoSuchKey":
		about = "<Key>" + text(strings.TrimPrefix(path, "/")) + "</Key>"
	case "NoSuchBucket", "BucketAlreadyOwnedByYou", "BucketNotEmpty", "BucketAlreadyExists":
		about = "<BucketName>" + text(bucket) + "</BucketName>"
	case "InvalidAccessKeyId", "SignatureDoesNotMatch":
		s, _ := signed(q)
		about = "<AWSAccessKeyId>" + text(s.id) + "</AWSAccessKeyId>"
	}
	a := Answer{Code: f.Status, Head: head, Body: []byte(xmlHead + "<Error><Code>" + f.Code + "</Code><Message>" + text(f.Message) + "</Message>" + about + "<RequestId>" + strings.TrimPrefix(head[1], "x-amz-request-id: ") + "</RequestId><HostId>" + strings.TrimPrefix(head[0], "x-amz-id-2: ") + "</HostId></Error>")}
	if q.Method == http.MethodHead {
		a.Size, a.Body = 0, nil
	}
	return a
}

// s3 answers a request to a bucket, or for the list of them.
func (v *Visitor) s3(c Call, q *http.Request, bucket, path string, body []byte, f *Fault) Answer {
	key := strings.TrimPrefix(path, "/")
	in := q.URL.Query()
	c.In["Bucket"], c.In["Key"] = bucket, key
	if f != nil {
		return v.s3Fault(q, bucket, path, f)
	}
	has := func(k string) bool { _, ok := in[k]; return ok }
	for _, k := range [][2]string{{"prefix", "Prefix"}, {"delimiter", "Delimiter"}, {"max-keys", "MaxKeys"}, {"start-after", "StartAfter"}, {"continuation-token", "ContinuationToken"}, {"marker", "Marker"}, {"uploadId", "UploadId"}, {"partNumber", "PartNumber"}} {
		if has(k[0]) {
			c.In[k[1]] = in.Get(k[0])
		}
	}
	if strings.HasPrefix(q.Header.Get("X-Amz-Content-Sha256"), "STREAMING-") || strings.Contains(q.Header.Get("Content-Encoding"), "aws-chunked") {
		c.Body = unchunk(body)
	}
	c.Op = s3Op(q, bucket, key, has)
	ok := func(op string) (O, *Fault) {
		c.Op = op
		return v.AWS(c)
	}
	xmlOf := func(name string, inner string) Answer {
		return Answer{Code: 200, Head: v.s3Head("Content-Type: application/xml"), Body: []byte(xmlHead + "<" + name + " xmlns=\"" + spaces["s3"] + "\">" + inner + "</" + name + ">")}
	}
	switch c.Op {
	case "GetObject", "HeadObject":
		o, f := Object{}, (*Fault)(nil)
		c.found = &o
		if _, f = v.AWS(c); f != nil {
			return v.s3Fault(q, bucket, path, f)
		}
		b := o.Head()
		a := Answer{Code: 200, Size: o.Size, Head: v.s3Head("Last-Modified: "+o.At.UTC().Format(http.TimeFormat), "ETag: \""+o.ETag+"\"", "x-amz-server-side-encryption: AES256", "Accept-Ranges: bytes", "Content-Type: "+o.kind())}
		if from, to, ranged := span(q.Header.Get("Range"), o.Size); ranged {
			a.Code, a.Size = http.StatusPartialContent, to-from+1
			a.Head = append(a.Head, fmt.Sprintf("Content-Range: bytes %d-%d/%d", from, to, o.Size))
			b = b[min(int64(len(b)), from):min(int64(len(b)), to+1)]
		}
		if a.Body = b[:min(int64(len(b)), a.Size)]; c.Op == "HeadObject" {
			a.Body = nil
		}
		return a
	case "":
		return v.s3Fault(q, bucket, path, fault(405, "MethodNotAllowed", "The specified method is not allowed against this resource."))
	case "CopyObject":
		from := q.Header.Get("X-Amz-Copy-Source")
		c.In["CopySource"] = unescaped(from)
	case "DeleteObjects":
		var d struct {
			Object []struct{ Key string }
		}
		if len(body) > 2<<20 || xml.Unmarshal(body, &d) != nil {
			return v.s3Fault(q, bucket, path, fault(400, "MalformedXML", "The XML you provided was not well-formed or did not validate against our published schema"))
		}
		var l []any
		for _, x := range d.Object[:min(len(d.Object), 1000)] {
			l = append(l, map[string]any{"Key": x.Key})
		}
		c.In["Delete"] = map[string]any{"Objects": l}
	case "PutObject":
		c.In["ContentType"] = q.Header.Get("Content-Type")
	}
	o, f := ok(c.Op)
	if f != nil {
		return v.s3Fault(q, bucket, path, f)
	}
	str := func(k string) string { return text(fmt.Sprint(o.Get(k))) }
	at := func(t any) string { x, _ := t.(time.Time); return x.UTC().Format("2006-01-02T15:04:05.000Z") }
	switch c.Op {
	case "ListBuckets":
		s := "<Owner><ID>" + text(fmt.Sprint(o.Get("Owner").(O).Get("ID"))) + "</ID></Owner><Buckets>"
		for _, x := range o.Get("Buckets").(A) {
			s += "<Bucket><Name>" + text(fmt.Sprint(x.(O).Get("Name"))) + "</Name><CreationDate>" + at(x.(O).Get("CreationDate")) + "</CreationDate></Bucket>"
		}
		return xmlOf("ListAllMyBucketsResult", s+"</Buckets>")
	case "ListObjectsV2", "ListObjects":
		name := func(s string) string {
			if in.Get("encoding-type") == "url" {
				return escape(s, true)
			}
			return text(s)
		}
		var s strings.Builder
		s.WriteString("<Name>" + str("Name") + "</Name><Prefix>" + name(in.Get("prefix")) + "</Prefix>")
		for _, k := range []string{"NextContinuationToken", "NextMarker"} {
			if o.Get(k) != nil {
				s.WriteString("<" + k + ">" + str(k) + "</" + k + ">")
			}
		}
		if c.Op == "ListObjectsV2" {
			s.WriteString("<KeyCount>" + str("KeyCount") + "</KeyCount>")
		}
		s.WriteString("<MaxKeys>" + str("MaxKeys") + "</MaxKeys>")
		if in.Get("delimiter") != "" {
			s.WriteString("<Delimiter>" + name(in.Get("delimiter")) + "</Delimiter>")
		}
		if in.Get("encoding-type") == "url" {
			s.WriteString("<EncodingType>url</EncodingType>")
		}
		s.WriteString("<IsTruncated>" + str("IsTruncated") + "</IsTruncated>")
		l, _ := o.Get("Contents").(A)
		for _, x := range l {
			y := x.(O)
			s.WriteString("<Contents><Key>" + name(y.Get("Key").(string)) + "</Key><LastModified>" + at(y.Get("LastModified")) + "</LastModified><ETag>&quot;" + strings.Trim(y.Get("ETag").(string), `"`) + "&quot;</ETag><ChecksumAlgorithm>CRC64NVME</ChecksumAlgorithm><ChecksumType>FULL_OBJECT</ChecksumType><Size>" + fmt.Sprint(y.Get("Size")) + "</Size><StorageClass>STANDARD</StorageClass></Contents>")
		}
		l, _ = o.Get("CommonPrefixes").(A)
		for _, x := range l {
			s.WriteString("<CommonPrefixes><Prefix>" + name(x.(O).Get("Prefix").(string)) + "</Prefix></CommonPrefixes>")
		}
		return xmlOf("ListBucketResult", s.String())
	case "GetBucketLocation":
		r, _ := o.Get("LocationConstraint").(string)
		return xmlOf("LocationConstraint", r)
	case "HeadBucket":
		return Answer{Code: 200, Head: v.s3Head("x-amz-bucket-region: "+v.M.Region(), "x-amz-access-point-alias: false", "Content-Type: application/xml")}
	case "PutObject", "UploadPart":
		return Answer{Code: 200, Head: v.s3Head("ETag: "+o.Get("ETag").(string), "x-amz-server-side-encryption: AES256")}
	case "CopyObject":
		r := o.Get("CopyObjectResult").(O)
		return xmlOf("CopyObjectResult", "<ETag>&quot;"+strings.Trim(r.Get("ETag").(string), `"`)+"&quot;</ETag><LastModified>"+at(r.Get("LastModified"))+"</LastModified>")
	case "DeleteObjects":
		s := ""
		for _, x := range o.Get("Deleted").(A) {
			s += "<Deleted><Key>" + text(fmt.Sprint(x.(O).Get("Key"))) + "</Key></Deleted>"
		}
		return xmlOf("DeleteResult", s)
	case "CreateMultipartUpload":
		return xmlOf("InitiateMultipartUploadResult", "<Bucket>"+str("Bucket")+"</Bucket><Key>"+str("Key")+"</Key><UploadId>"+str("UploadId")+"</UploadId>")
	case "CompleteMultipartUpload":
		return xmlOf("CompleteMultipartUploadResult", "<Location>"+str("Location")+"</Location><Bucket>"+str("Bucket")+"</Bucket><Key>"+str("Key")+"</Key><ETag>"+str("ETag")+"</ETag>")
	case "DeleteObject", "DeleteBucket", "AbortMultipartUpload":
		return Answer{Code: http.StatusNoContent, Head: v.s3Head()}
	case "CreateBucket":
		return Answer{Code: 200, Head: v.s3Head("Location: " + fmt.Sprint(o.Get("Location")))}
	case "GetBucketVersioning":
		return xmlOf("VersioningConfiguration", "")
	case "GetBucketAcl", "GetObjectAcl":
		id := text(fmt.Sprint(o.Get("Owner").(O).Get("ID")))
		return xmlOf("AccessControlPolicy", "<Owner><ID>"+id+"</ID></Owner><AccessControlList><Grant><Grantee xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" xsi:type=\"CanonicalUser\"><ID>"+id+"</ID></Grantee><Permission>FULL_CONTROL</Permission></Grant></AccessControlList>")
	}
	x := tree{indent: "", name: func(_, s string) string { return s }}
	for i := 0; i+1 < len(o); i += 2 {
		if inner, ok := o[i+1].(O); ok { // the only member, which is the document
			x.flat(inner)
			return xmlOf(fmt.Sprint(o[i]), x.b.String())
		}
	}
	x.flat(o)
	return xmlOf(map[string]string{"GetObjectTagging": "Tagging", "ListObjectVersions": "ListVersionsResult", "ListMultipartUploads": "ListMultipartUploadsResult",
		"GetBucketLogging": "BucketLoggingStatus", "GetBucketNotificationConfiguration": "NotificationConfiguration", "GetBucketAccelerateConfiguration": "AccelerateConfiguration"}[c.Op], x.b.String())
}

// flat writes members as S3 does: a list is its members one after another, each under the name of the list.
func (x *tree) flat(o O) {
	for i := 0; i+1 < len(o); i += 2 {
		k, _ := o[i].(string)
		l, many := o[i+1].(A)
		if k == "TagSet" { // which has something around it
			x.b.WriteString("<TagSet></TagSet>")
			continue
		} else if !many {
			l = A{o[i+1]}
		}
		k = map[string]string{"Rules": "Rule", "Versions": "Version"}[k] + pick(k == "Rules" || k == "Versions", "", k)
		for _, y := range l {
			x.b.WriteString("<" + k + ">")
			switch t := y.(type) {
			case O:
				x.flat(t)
			case time.Time:
				x.b.WriteString(t.UTC().Format("2006-01-02T15:04:05.000Z"))
			default:
				x.b.WriteString(text(fmt.Sprint(t)))
			}
			x.b.WriteString("</" + k + ">")
		}
	}
}

// asides are what a bucket or an object has besides what is in it, by the word in the address, and the end of the names of the
// operations on them.
var asides = map[string]string{"acl": "Acl", "policy": "Policy", "tagging": "Tagging", "website": "Website", "cors": "Cors", "lifecycle": "LifecycleConfiguration", "encryption": "Encryption", "versioning": "Versioning", "logging": "Logging", "notification": "NotificationConfiguration", "replication": "Replication",
	"accelerate": "AccelerateConfiguration", "ownershipControls": "OwnershipControls", "requestPayment": "RequestPayment", "policyStatus": "PolicyStatus", "object-lock": "ObjectLockConfiguration", "publicAccessBlock": "PublicAccessBlock", "location": "Location", "retention": "Retention", "legal-hold": "LegalHold", "attributes": "Attributes", "restore": "Restore", "torrent": "Torrent"}

// aside names the operation on one of those, or gives "".
func aside(m, of string, has func(string) bool) string {
	verb := map[string]string{"GET": "Get", "PUT": "Put", "DELETE": "Delete", "POST": "Post"}[m]
	for k, name := range asides {
		if verb == "" || !has(k) {
			continue
		}
		if k == "publicAccessBlock" || k == "object-lock" {
			of = ""
		}
		return verb + of + name
	}
	return ""
}

// s3Op says which operation a request is.
func s3Op(q *http.Request, bucket, key string, has func(string) bool) string {
	m := q.Method
	switch {
	case bucket == "":
		return pick(m == "GET", "ListBuckets", "")
	case key == "" && aside(m, "Bucket", has) != "":
		return aside(m, "Bucket", has)
	case key != "" && aside(m, "Object", has) != "":
		return aside(m, "Object", has)
	case key == "":
		switch {
		case m == "HEAD":
			return "HeadBucket"
		case m == "PUT":
			return "CreateBucket"
		case m == "DELETE":
			return "DeleteBucket"
		case m == "POST" && has("delete"):
			return "DeleteObjects"
		case m != "GET":
			return ""
		}
		if has("versions") {
			return "ListObjectVersions"
		} else if has("uploads") {
			return "ListMultipartUploads"
		}
		return pick(q.URL.Query().Get("list-type") == "2", "ListObjectsV2", "ListObjects")
	}
	switch {
	case m == "GET":
		return "GetObject"
	case m == "HEAD":
		return "HeadObject"
	case m == "PUT" && has("partNumber"):
		return "UploadPart"
	case m == "PUT" && q.Header.Get("X-Amz-Copy-Source") != "":
		return "CopyObject"
	case m == "PUT":
		return "PutObject"
	case m == "POST" && has("uploads"):
		return "CreateMultipartUpload"
	case m == "POST" && has("uploadId"):
		return "CompleteMultipartUpload"
	case m == "DELETE" && has("uploadId"):
		return "AbortMultipartUpload"
	case m == "DELETE":
		return "DeleteObject"
	}
	return ""
}

// span reads a Range header of one range.
func span(h string, size int64) (from, to int64, ok bool) {
	h, ok = strings.CutPrefix(h, "bytes=")
	a, b, dash := strings.Cut(h, "-")
	if !ok || !dash || size == 0 {
		return 0, 0, false
	}
	from, err := strconv.ParseInt(a, 10, 64)
	to, err2 := strconv.ParseInt(b, 10, 64)
	switch {
	case err != nil && err2 == nil && to > 0: // the last so many
		return max(0, size-to), size - 1, true
	case err != nil || from < 0 || from >= size:
		return 0, 0, false
	case err2 != nil || to >= size:
		to = size - 1
	}
	return from, to, to >= from
}

// unchunk takes the body of an upload out of the pieces, each with a signature, that the newer clients send it in.
func unchunk(b []byte) []byte {
	var out []byte
	for len(b) > 0 {
		line, rest, ok := bytes.Cut(b, []byte("\r\n"))
		size, _, _ := strings.Cut(string(line[:min(len(line), 200)]), ";")
		n, err := strconv.ParseUint(size, 16, 31)
		if !ok || err != nil || n == 0 || uint64(len(rest)) < n {
			break
		}
		out = append(out, rest[:n]...)
		b = bytes.TrimPrefix(rest[n:], []byte("\r\n"))
	}
	return out
}

func unescaped(s string) string {
	if t, err := url.PathUnescape(s[:min(len(s), 2048)]); err == nil {
		return t
	}
	return s
}
