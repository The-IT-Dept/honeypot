package accounts

import (
	"crypto/md5" //nolint:gosec // that is what an ETag is
	hexa "encoding/hex"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/world"
)

// This file is S3. The organisation's buckets hold what its machines hold; what a visitor puts there is kept in
// quarantine, and as much of it as is small with his files.

type madeBucket struct {
	Name, Region string
	At           time.Time
}

type madeObject struct {
	Size int64
	At   time.Time
	ETag string
	Type string `json:",omitempty"`
	Head []byte `json:",omitempty"`
}

type madeUpload struct {
	To   string // bucket/key
	Size int64
	N    int
	Head []byte `json:",omitempty"`
}

const (
	maxObjects = 300
	maxHeld    = 64 << 10 // of the text of all objects together
	maxObject  = 5 << 40
)

// Object is a file in a bucket of the account's.
type Object struct {
	Key, ETag, Type string
	Size            int64
	At              time.Time
	Head            func() []byte
}

func (a *ask) buckets() []world.Bucket {
	l := slices.DeleteFunc(world.Buckets(a.m, a.Now), func(b world.Bucket) bool { return a.st.gone("bucket/" + b.Name) })
	for _, b := range a.st.Buckets {
		l = append(l, world.Bucket{Name: b.Name, Made: b.At})
	}
	slices.SortFunc(l, func(x, y world.Bucket) int { return strings.Compare(x.Name, y.Name) })
	return l
}

// bucketAt finds a bucket. One that is nobody's of ours is somebody else's, or not there: which, nobody here knows, and a
// name that has nothing to do with the organisation is most likely taken.
func (a *ask) bucketAt() (world.Bucket, *Fault) {
	n := a.str("Bucket")
	l := a.buckets()
	if i := slices.IndexFunc(l, func(b world.Bucket) bool { return b.Name == n }); i >= 0 {
		return l[i], nil
	}
	if strings.Contains(n, a.m.Story.Short) || a.st.gone("bucket/"+n) || len(n) > 24 || len(n) < 3 {
		return world.Bucket{}, fault(404, "NoSuchBucket", "The specified bucket does not exist")
	}
	return world.Bucket{}, fault(403, "AccessDenied", "Access Denied")
}

func etagOf(a *ask, bucket string, o world.Object) string {
	parts := o.Size / (8 << 20) // as the command line uploads it
	if parts == 0 {
		if o.Sum != "" {
			return o.Sum
		}
		h := md5.Sum(o.Head()) //nolint:gosec // see above
		return hexa.EncodeToString(h[:])
	}
	if o.Size%(8<<20) > 0 {
		parts++
	}
	for size := int64(8 << 20); parts > 10000; size *= 2 {
		parts = (o.Size + 2*size - 1) / (2 * size)
	}
	return a.hex("etag/"+bucket+"/"+o.Key, 32) + "-" + fmt.Sprint(parts)
}

// objects are those of a bucket under a prefix, in order.
func (a *ask) objects(b world.Bucket, prefix string) (l []Object) {
	for _, o := range b.Objects {
		if _, changed := a.st.Objects[b.Name+"/"+o.Key]; changed || !strings.HasPrefix(o.Key, prefix) || a.st.gone("object/"+b.Name+"/"+o.Key) {
			continue
		}
		l = append(l, Object{Key: o.Key, ETag: etagOf(a, b.Name, o), Size: o.Size, At: o.At, Head: o.Head})
	}
	for k, o := range a.st.Objects {
		if key, ok := strings.CutPrefix(k, b.Name+"/"); ok && strings.HasPrefix(key, prefix) {
			l = append(l, Object{Key: key, ETag: o.ETag, Size: o.Size, At: o.At, Type: o.Type, Head: func() []byte { return o.Head }})
		}
	}
	slices.SortFunc(l, func(x, y Object) int { return strings.Compare(x.Key, y.Key) })
	return l
}

func onBucket(a *ask) string { return a.arn("s3", a.str("Bucket")) }
func onObject(a *ask) string { return a.arn("s3", a.str("Bucket")+"/"+a.str("Key")) }

// ofBucket makes an operation on one bucket.
func ofBucket(action string, do func(a *ask, b world.Bucket) (O, *Fault)) op {
	return op{"s3:" + action, onBucket, func(a *ask) (O, *Fault) {
		b, f := a.bucketAt()
		if f != nil {
			return nil, f
		}
		return do(a, b)
	}}
}

// Get finds an object for whoever may read it. The visitor is told of it as of any other operation.
func (v *Visitor) Get(c Call) (Object, *Fault) {
	var out Object
	c.Service, c.Op = "s3", "GetObject"
	c.found = &out
	_, f := v.AWS(c)
	return out, f
}

func (a *ask) object() (Object, *Fault) {
	b, f := a.bucketAt()
	if f != nil {
		return Object{}, f
	}
	k := a.str("Key")
	for _, o := range a.objects(b, k) {
		if o.Key == k {
			return o, nil
		}
	}
	return Object{}, fault(404, "NoSuchKey", "The specified key does not exist.")
}

func (o Object) kind() string {
	if o.Type != "" {
		return o.Type
	}
	switch {
	case strings.HasSuffix(o.Key, ".json"):
		return "application/json"
	case strings.HasSuffix(o.Key, ".txt"), strings.HasSuffix(o.Key, ".md"):
		return "text/plain"
	}
	return "binary/octet-stream"
}

// Meta is what is said of an object with it.
func (o Object) Meta() O {
	return O{"AcceptRanges", "bytes", "LastModified", o.At, "ContentLength", o.Size, "ETag", `"` + o.ETag + `"`, "ContentType", o.kind(), "ServerSideEncryption", "AES256", "Metadata", O{}}
}

// put keeps an object: all there is of it in quarantine, and the start of it here.
func (a *ask) put(name string, body []byte, size int64, etag, kind string) *Fault {
	if len(name) > 1024+64 {
		return longKey()
	}
	if _, had := a.st.Objects[name]; !had && len(a.st.Objects) >= maxObjects {
		return fault(503, "SlowDown", "Please reduce your request rate.")
	}
	a.st.Held -= len(a.st.Objects[name].Head)
	head := body
	if a.st.Held+len(head) > maxHeld {
		head = head[:max(0, maxHeld-a.st.Held)]
	}
	a.st.Held += len(head)
	a.st.back("object/" + name)
	a.st.Objects[name] = madeObject{Size: min(size, maxObject), At: a.Now.UTC().Truncate(time.Second), ETag: etag, Type: event.Cut(kind, 100), Head: slices.Clone(head)}
	a.keep(a.st)
	e := event.Event{Kind: event.FileUpload, File: "s3://" + event.Cut(name, 1024), Size: size, Data: map[string]any{"via": "s3", "key": a.Keys.ID}}
	if a.Keep != nil && len(body) > 0 {
		e.SHA256 = a.Keep(body)
	}
	a.Log(e)
	return nil
}

func longKey() *Fault { return fault(400, "KeyTooLongError", "Your key is too long") }

func (a *ask) size() int64 { return max(int64(len(a.Body)), a.Size) }

func init() {
	ops["s3:ListBuckets"] = op{"s3:ListAllMyBuckets", nil, func(a *ask) (O, *Fault) {
		l := A{}
		for _, b := range a.buckets() {
			l = append(l, O{"Name", b.Name, "CreationDate", b.Made, "BucketArn", "arn:aws:s3:::" + b.Name})
		}
		return O{"Buckets", l, "Owner", O{"ID", a.hex("canonical", 64)}, "Prefix", nil}, nil
	}}
	ops["s3:HeadBucket"] = ofBucket("ListBucket", func(a *ask, _ world.Bucket) (O, *Fault) {
		return O{"BucketArn", "arn:aws:s3:::" + a.str("Bucket"), "BucketRegion", a.m.Region(), "AccessPointAlias", false}, nil
	})
	ops["s3:GetBucketLocation"] = ofBucket("GetBucketLocation", func(a *ask, b world.Bucket) (O, *Fault) {
		r := a.m.Region()
		for _, x := range a.st.Buckets {
			if x.Name == b.Name {
				r = x.Region
			}
		}
		if r == "us-east-1" {
			return O{"LocationConstraint", nil}, nil
		}
		return O{"LocationConstraint", r}, nil
	})
	list := func(second bool) op {
		return ofBucket("ListBucket", func(a *ask, b world.Bucket) (O, *Fault) {
			prefix, delim, most := a.str("Prefix"), a.str("Delimiter"), a.num("MaxKeys", 1000, 0, 1000)
			after := a.str("StartAfter") + a.str("ContinuationToken") + a.str("Marker")
			l, common, seen, more, last := A{}, A{}, "", false, ""
			for _, o := range a.objects(b, prefix) {
				if o.Key <= after {
					continue
				}
				if i := strings.Index(o.Key[len(prefix):], delim); delim != "" && i >= 0 {
					p := o.Key[:len(prefix)+i+len(delim)]
					if p == seen || p <= after {
						continue
					}
					if len(l)+len(common) >= most {
						more = true
						break
					}
					seen, last = p, p+"\xff"
					common = append(common, O{"Prefix", p})
					continue
				}
				if len(l)+len(common) >= most {
					more = true
					break
				}
				last = o.Key
				l = append(l, O{"Key", o.Key, "LastModified", o.At, "ETag", `"` + o.ETag + `"`, "ChecksumAlgorithm", A{"CRC64NVME"}, "ChecksumType", "FULL_OBJECT", "Size", o.Size, "StorageClass", "STANDARD"})
			}
			out := O{"IsTruncated", more}
			if len(l) > 0 {
				out = out.With("Contents", l)
			}
			out = out.With("Name", b.Name, "Prefix", prefix)
			if delim != "" {
				out = out.With("Delimiter", delim)
			}
			out = out.With("MaxKeys", most)
			if len(common) > 0 {
				out = out.With("CommonPrefixes", common)
			}
			if second {
				out = out.With("KeyCount", len(l)+len(common))
			}
			if more {
				out = out.With(pick(second, "NextContinuationToken", "NextMarker"), last)
			}
			return out, nil
		})
	}
	ops["s3:ListObjectsV2"], ops["s3:ListObjects"] = list(true), list(false)
	ops["s3:HeadObject"] = op{"s3:GetObject", onObject, func(a *ask) (O, *Fault) {
		o, f := a.object()
		if f != nil {
			return nil, fault(f.Status, fmt.Sprint(f.Status), "%s", pick(f.Status == 404, "Not Found", "Forbidden"))
		}
		if a.found != nil {
			*a.found = o
		}
		return o.Meta(), nil
	}}
	ops["s3:GetObject"] = op{"s3:GetObject", onObject, func(a *ask) (O, *Fault) {
		o, f := a.object()
		if f != nil {
			return nil, f
		}
		if a.found != nil {
			*a.found = o
		}
		return o.Meta(), nil
	}}
	ops["s3:PutObject"] = op{"s3:PutObject", onObject, func(a *ask) (O, *Fault) {
		b, f := a.bucketAt()
		if f != nil {
			return nil, f
		}
		k := a.str("Key")
		if k == "" || len(k) > 1024 {
			return nil, longKey()
		}
		h := md5.Sum(a.Body) //nolint:gosec // that is what an ETag is
		tag := hexa.EncodeToString(h[:])
		if a.Parts > 1 { // the sum is of theirs then
			tag = a.hex("etag/"+tag+itoa(a.size()), 32) + "-" + fmt.Sprint(a.Parts)
		}
		if f := a.put(b.Name+"/"+k, a.Body, a.size(), tag, a.str("ContentType")); f != nil {
			return nil, f
		}
		return O{"ETag", `"` + tag + `"`, "ChecksumType", "FULL_OBJECT", "ServerSideEncryption", "AES256"}, nil
	}}
	ops["s3:CopyObject"] = op{"s3:PutObject", onObject, func(a *ask) (O, *Fault) {
		b, f := a.bucketAt()
		if f != nil {
			return nil, f
		}
		from, key, _ := strings.Cut(strings.TrimPrefix(a.str("CopySource"), "/"), "/")
		to := a.str("Key")
		x := *a
		x.In = map[string]any{"Bucket": from, "Key": key}
		o, f := x.object()
		if f != nil {
			return nil, f
		}
		if f := a.put(b.Name+"/"+to, o.Head(), o.Size, o.ETag, o.Type); f != nil {
			return nil, f
		}
		return O{"CopyObjectResult", O{"ETag", `"` + o.ETag + `"`, "LastModified", a.Now.UTC().Truncate(time.Second)}, "ServerSideEncryption", "AES256"}, nil
	}}
	ops["s3:DeleteObject"] = op{"s3:DeleteObject", onObject, func(a *ask) (O, *Fault) {
		b, f := a.bucketAt()
		if f != nil {
			return nil, f
		}
		a.remove(b, a.str("Key"))
		a.keep(a.st)
		return O{}, nil
	}}
	ops["s3:DeleteObjects"] = ofBucket("DeleteObject", func(a *ask, b world.Bucket) (O, *Fault) {
		l := A{}
		in, _ := a.In["Delete"].(map[string]any)
		for _, x := range (&ask{Call: Call{In: in}}).items("Objects") {
			if k, ok := field(x, "Key").(string); ok {
				a.remove(b, k)
				l = append(l, O{"Key", k})
			}
		}
		a.keep(a.st)
		return O{"Deleted", l}, nil
	})
	ops["s3:CreateBucket"] = op{"s3:CreateBucket", onBucket, func(a *ask) (O, *Fault) {
		n := a.str("Bucket")
		if len(n) < 3 || len(n) > 63 || strings.ToLower(n) != n || strings.ContainsAny(n, "_/ ") {
			return nil, fault(400, "InvalidBucketName", "The specified bucket is not valid.")
		}
		if slices.ContainsFunc(a.buckets(), func(b world.Bucket) bool { return b.Name == n }) {
			return nil, fault(409, "BucketAlreadyOwnedByYou", "Your previous request to create the named bucket succeeded and you already own it.")
		}
		if len(n) < 9 {
			return nil, fault(409, "BucketAlreadyExists", "The requested bucket name is not available. The bucket namespace is shared by all users of the system. Please select a different name and try again.")
		}
		if len(a.st.Buckets) >= most {
			return nil, fault(400, "TooManyBuckets", "You have attempted to create more buckets than allowed")
		}
		a.st.back("bucket/" + n)
		a.st.Buckets = append(a.st.Buckets, madeBucket{n, a.Region, a.Now.UTC().Truncate(time.Second)})
		a.keep(a.st)
		return O{"Location", pick(a.Region == "us-east-1", "/"+n, "http://"+n+".s3.amazonaws.com/"), "BucketArn", "arn:aws:s3:::" + n}, nil
	}}
	ops["s3:DeleteBucket"] = ofBucket("DeleteBucket", func(a *ask, b world.Bucket) (O, *Fault) {
		if len(a.objects(b, "")) > 0 {
			return nil, fault(409, "BucketNotEmpty", "The bucket you tried to delete is not empty")
		}
		a.st.Buckets = slices.DeleteFunc(a.st.Buckets, func(x madeBucket) bool { return x.Name == b.Name })
		a.st.drop("bucket/" + b.Name)
		a.keep(a.st)
		return O{}, nil
	})
	ops["s3:CreateMultipartUpload"] = op{"s3:PutObject", onObject, func(a *ask) (O, *Fault) {
		b, f := a.bucketAt()
		if f != nil {
			return nil, f
		}
		if len(a.str("Key")) > 1024 {
			return nil, longKey()
		}
		if len(a.st.Uploads) >= most {
			return nil, fault(503, "SlowDown", "Please reduce your request rate.")
		}
		id := a.hex("upload/"+a.next(), 64)
		a.st.Uploads[id] = madeUpload{To: b.Name + "/" + a.str("Key")}
		a.keep(a.st)
		return O{"ServerSideEncryption", "AES256", "Bucket", b.Name, "Key", a.str("Key"), "UploadId", id}, nil
	}}
	upload := func(do func(a *ask, id string, u madeUpload) (O, *Fault)) op {
		return op{"s3:PutObject", onObject, func(a *ask) (O, *Fault) {
			id := a.str("UploadId")
			u, ok := a.st.Uploads[id]
			if !ok || u.To != a.str("Bucket")+"/"+a.str("Key") {
				return nil, fault(404, "NoSuchUpload", "The specified upload does not exist. The upload ID may be invalid, or the upload may have been aborted or completed.")
			}
			return do(a, id, u)
		}}
	}
	ops["s3:UploadPart"] = upload(func(a *ask, id string, u madeUpload) (O, *Fault) {
		if u.N++; u.N == 1 {
			u.Head = slices.Clone(a.Body[:min(len(a.Body), 16<<10)])
		}
		u.Size += a.size()
		a.st.Uploads[id] = u
		a.keep(a.st)
		h := md5.Sum(a.Body) //nolint:gosec // that is what an ETag is
		if a.Keep != nil {
			a.Keep(a.Body)
		}
		return O{"ServerSideEncryption", "AES256", "ETag", `"` + hexa.EncodeToString(h[:]) + `"`}, nil
	})
	ops["s3:CompleteMultipartUpload"] = upload(func(a *ask, id string, u madeUpload) (O, *Fault) {
		delete(a.st.Uploads, id)
		tag := a.hex("etag/"+id, 32) + "-" + fmt.Sprint(u.N)
		if f := a.put(u.To, u.Head, u.Size, tag, ""); f != nil {
			return nil, f
		}
		return O{"ServerSideEncryption", "AES256", "Location", "https://" + a.str("Bucket") + ".s3." + a.Region + ".amazonaws.com/" + a.str("Key"), "Bucket", a.str("Bucket"), "Key", a.str("Key"), "ETag", `"` + tag + `"`}, nil
	})
	ops["s3:AbortMultipartUpload"] = upload(func(a *ask, id string, _ madeUpload) (O, *Fault) {
		delete(a.st.Uploads, id)
		a.keep(a.st)
		return O{}, nil
	})
	ops["s3:GetBucketAcl"] = ofBucket("GetBucketAcl", func(a *ask, _ world.Bucket) (O, *Fault) {
		return O{"Owner", O{"ID", a.hex("canonical", 64)}, "Grants", A{O{"Grantee", O{"ID", a.hex("canonical", 64), "Type", "CanonicalUser"}, "Permission", "FULL_CONTROL"}}}, nil
	})
	for _, name := range []string{"Logging", "NotificationConfiguration", "AccelerateConfiguration"} { // nobody has set these
		ops["s3:GetBucket"+name] = ofBucket("GetBucket"+strings.TrimSuffix(name, "Configuration"), func(*ask, world.Bucket) (O, *Fault) { return O{}, nil })
	}
	ops["s3:GetBucketOwnershipControls"] = ofBucket("GetBucketOwnershipControls", func(*ask, world.Bucket) (O, *Fault) {
		return O{"OwnershipControls", O{"Rules", A{O{"ObjectOwnership", "BucketOwnerEnforced"}}}}, nil
	})
	ops["s3:GetObjectAcl"] = op{"s3:GetObjectAcl", onObject, func(a *ask) (O, *Fault) {
		if _, f := a.object(); f != nil {
			return nil, f
		}
		return ops["s3:GetBucketAcl"].do(a)
	}}
	ops["s3:GetObjectTagging"] = op{"s3:GetObjectTagging", onObject, func(a *ask) (O, *Fault) {
		_, f := a.object()
		return O{"TagSet", A{}}, f
	}}
	ops["s3:ListObjectVersions"] = ofBucket("ListBucketVersions", func(a *ask, b world.Bucket) (O, *Fault) { // it keeps none but the last
		l := A{}
		all := a.objects(b, a.str("Prefix"))
		for _, o := range all[:min(len(all), 1000)] {
			l = append(l, O{"ETag", `"` + o.ETag + `"`, "Size", o.Size, "StorageClass", "STANDARD", "Key", o.Key, "VersionId", "null", "IsLatest", true, "LastModified", o.At, "Owner", O{"ID", a.hex("canonical", 64)}})
		}
		out := O{"IsTruncated", false}
		if len(l) > 0 {
			out = out.With("Versions", l)
		}
		return out.With("Name", b.Name, "Prefix", a.str("Prefix"), "MaxKeys", 1000), nil
	})
	ops["s3:ListMultipartUploads"] = ofBucket("ListBucketMultipartUploads", func(_ *ask, b world.Bucket) (O, *Fault) {
		return O{"Bucket", b.Name, "MaxUploads", 1000, "IsTruncated", false}, nil
	})
	ops["s3:GetBucketVersioning"] = ofBucket("GetBucketVersioning", func(*ask, world.Bucket) (O, *Fault) { return O{}, nil })
	ops["s3:GetPublicAccessBlock"] = ofBucket("GetBucketPublicAccessBlock", func(*ask, world.Bucket) (O, *Fault) {
		return O{"PublicAccessBlockConfiguration", O{"BlockPublicAcls", true, "IgnorePublicAcls", true, "BlockPublicPolicy", true, "RestrictPublicBuckets", true}}, nil
	})
	ops["s3:GetBucketEncryption"] = ofBucket("GetEncryptionConfiguration", func(*ask, world.Bucket) (O, *Fault) {
		return O{"ServerSideEncryptionConfiguration", O{"Rules", A{O{"ApplyServerSideEncryptionByDefault", O{"SSEAlgorithm", "AES256"}, "BucketKeyEnabled", false}}}}, nil
	})
	for name, f := range map[string]*Fault{
		"GetBucketPolicy": fault(404, "NoSuchBucketPolicy", "The bucket policy does not exist"), "GetBucketTagging": fault(404, "NoSuchTagSet", "The TagSet does not exist"), "GetBucketWebsite": fault(404, "NoSuchWebsiteConfiguration", "The specified bucket does not have a website configuration"),
		"GetBucketReplication": fault(404, "ReplicationConfigurationNotFoundError", "The replication configuration was not found"), "GetBucketPolicyStatus": fault(404, "NoSuchBucketPolicy", "The bucket policy does not exist"),
		"GetBucketCors": fault(404, "NoSuchCORSConfiguration", "The CORS configuration does not exist"), "GetBucketLifecycleConfiguration": fault(404, "NoSuchLifecycleConfiguration", "The lifecycle configuration does not exist"),
	} {
		ops["s3:"+name] = ofBucket(name, func(*ask, world.Bucket) (O, *Fault) { return nil, f })
	}
}

// remove takes an object away, for this visitor.
func (a *ask) remove(b world.Bucket, key string) {
	name := b.Name + "/" + key
	a.st.Held -= len(a.st.Objects[name].Head)
	delete(a.st.Objects, name)
	if slices.ContainsFunc(b.Objects, func(o world.Object) bool { return o.Key == key }) { // what he made himself is only forgotten
		a.st.drop("object/" + name)
	}
}
