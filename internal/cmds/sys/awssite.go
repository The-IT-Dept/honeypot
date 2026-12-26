package sys

import (
	"bufio"
	"bytes"
	"encoding/xml"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/accounts"
)

// maxObject is how much of an object from the site's own store is read. The rest of it is as long as it should be.
const maxObject = 1 << 20

// store is the object store of the site that --endpoint-url names, or nil if it is another's.
func (c *awsCLI) store() *url.URL {
	u, err := url.Parse(c.opts["--endpoint-url"])
	if err != nil || u.Scheme != "http" {
		return nil
	}
	a, ok := lookup(c.p, u.Hostname())
	if at := locate(c.p, a); !ok || at != here && at != neighbour {
		return nil
	}
	return u
}

// siteS3 puts an operation to that store over a connection, as any other client does.
func (c *awsCLI) siteS3(u *url.URL, call accounts.Call) (out accounts.O, body []byte, f *accounts.Fault, down string) {
	str := func(k string) string { s, _ := call.In[k].(string); return s }
	method, q, at := http.MethodGet, url.Values{}, "/"+str("Bucket")
	head := http.Header{}
	if k := str("Key"); k != "" {
		at += "/" + k
	}
	switch call.Op {
	case "ListBuckets":
	case "ListObjectsV2", "ListObjects":
		q.Set("list-type", "2")
		for from, to := range map[string]string{"Prefix": "prefix", "Delimiter": "delimiter", "ContinuationToken": "continuation-token", "StartAfter": "start-after"} {
			if v := str(from); v != "" {
				q.Set(to, v)
			}
		}
	case "GetObject":
		head.Set("Range", "bytes=0-"+strconv.Itoa(maxObject-1))
	case "HeadObject", "HeadBucket":
		method = http.MethodHead
	case "PutObject", "CreateBucket":
		method = http.MethodPut
	case "CopyObject":
		method = http.MethodPut
		head.Set("X-Amz-Copy-Source", (&url.URL{Path: str("CopySource")}).EscapedPath())
	case "DeleteObject", "DeleteBucket":
		method = http.MethodDelete
	default:
		return nil, nil, &accounts.Fault{Code: "NotImplemented", Message: "A header you provided implies functionality that is not implemented", Status: 501}, ""
	}
	fails := "Could not connect to the endpoint URL: \"" + strings.TrimSuffix(c.opts["--endpoint-url"], "/") + at + "\""
	port, _ := strconv.Atoi(pick(u.Port() == "", "80", u.Port()))
	a, _ := lookup(c.p, u.Hostname())
	n, e := join(c.ctx, c.p, a, port)
	if e != fine || n == nil {
		return nil, nil, nil, fails
	}
	defer func() { _ = n.Close() }()
	r, err := http.NewRequestWithContext(c.ctx, method, (&url.URL{Scheme: "http", Host: u.Host, Path: at, RawQuery: q.Encode()}).String(), bytes.NewReader(call.Body))
	if err != nil {
		return nil, nil, nil, fails
	}
	r.Header, r.Close = head, true
	now := c.p.Now().UTC()
	head.Set("User-Agent", "aws-cli/2.44.8 md/awscrt#0.29.2 ua/2.1 os/linux#"+c.p.Deps.Machine.Versions.Kernel+" md/arch#x86_64 lang/python#3.14.10 md/command#s3")
	head.Set("X-Amz-Date", now.Format("20060102T150405Z"))
	head.Set("X-Amz-Content-Sha256", "UNSIGNED-PAYLOAD")
	if c.opts["--no-sign-request"] == "" {
		head.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+c.keys.ID+"/"+now.Format("20060102")+"/"+c.at+"/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature="+c.p.Deps.Machine.Seed.Hex("aws/sign/"+c.keys.Secret+method+at+now.String(), 64))
	}
	if r.Write(n) != nil {
		return nil, nil, nil, fails
	}
	w, err := http.ReadResponse(bufio.NewReader(n), r)
	if err != nil {
		return nil, nil, nil, fails
	}
	defer func() { _ = w.Body.Close() }()
	body, _ = io.ReadAll(io.LimitReader(w.Body, 8<<20))
	if w.StatusCode >= 300 {
		x := struct{ Code, Message string }{strconv.Itoa(w.StatusCode), http.StatusText(w.StatusCode)}
		_ = xml.Unmarshal(body, &x)
		return nil, nil, &accounts.Fault{Code: x.Code, Message: x.Message, Status: w.StatusCode}, ""
	}
	out = accounts.O{}
	switch call.Op {
	case "ListBuckets":
		var x struct {
			Buckets struct {
				Bucket []struct {
					Name         string
					CreationDate time.Time
				}
			}
		}
		_ = xml.Unmarshal(body, &x)
		l := accounts.A{}
		for _, b := range x.Buckets.Bucket {
			l = append(l, accounts.O{"Name", b.Name, "CreationDate", b.CreationDate})
		}
		out = accounts.O{"Buckets", l, "Owner", accounts.O{"DisplayName", "minio", "ID", "02d6176db174dc93cb1b899f7c6078f08654445fe8cf1b6ce98d8855f66bdbf4"}}
	case "ListObjectsV2", "ListObjects":
		var x struct {
			NextContinuationToken string
			Contents              []struct {
				Key, ETag    string
				Size         int64
				LastModified time.Time
			}
			CommonPrefixes []struct{ Prefix string }
		}
		_ = xml.Unmarshal(body, &x)
		if l := (accounts.A{}); len(x.Contents) > 0 {
			for _, o := range x.Contents {
				l = append(l, accounts.O{"Key", o.Key, "LastModified", o.LastModified, "ETag", o.ETag, "Size", o.Size, "StorageClass", "STANDARD"})
			}
			out = append(out, "Contents", l)
		}
		if l := (accounts.A{}); len(x.CommonPrefixes) > 0 {
			for _, d := range x.CommonPrefixes {
				l = append(l, accounts.O{"Prefix", d.Prefix})
			}
			out = append(out, "CommonPrefixes", l)
		}
		if x.NextContinuationToken != "" {
			out = append(out, "NextContinuationToken", x.NextContinuationToken)
		}
	case "GetObject", "HeadObject":
		size := w.ContentLength
		if _, all, ok := strings.Cut(w.Header.Get("Content-Range"), "/"); ok {
			size, _ = strconv.ParseInt(all, 10, 64)
		}
		when, _ := http.ParseTime(w.Header.Get("Last-Modified"))
		out = accounts.O{"AcceptRanges", "bytes", "LastModified", when, "ContentLength", size, "ETag", w.Header.Get("Etag"), "ContentType", w.Header.Get("Content-Type"), "Metadata", accounts.O{}}
	case "PutObject":
		out = accounts.O{"ETag", w.Header.Get("Etag")}
	}
	return out, body, nil, ""
}

// get reads an object: of the account's, or of the site's own store.
func (c *awsCLI) get(call accounts.Call) (accounts.Object, *accounts.Fault) {
	u := c.store()
	if u == nil {
		return c.v.Get(call)
	}
	call.Op = "GetObject"
	out, body, f, down := c.siteS3(u, call)
	if down != "" {
		return accounts.Object{}, &accounts.Fault{Message: down}
	}
	if f != nil {
		return accounts.Object{}, f
	}
	o := accounts.Object{Head: func() []byte { return body }}
	o.Key, _ = call.In["Key"].(string)
	o.Size, _ = out.Get("ContentLength").(int64)
	o.At, _ = out.Get("LastModified").(time.Time)
	tag, _ := out.Get("ETag").(string)
	o.ETag = strings.Trim(tag, `"`)
	o.Type, _ = out.Get("ContentType").(string)
	return o, nil
}
