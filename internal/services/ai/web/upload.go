package web

import (
	"bytes"
	"io"
	"mime"
	"mime/multipart"
	"strings"
)

// Upload is a file in a form.
type Upload struct {
	Field, Name, Type string
	Data              []byte
}

// Multipart reads a multipart form: its fields and its files, up to 64 parts. The files' names are as they were sent,
// so a handler has to clean them before it uses them as paths.
func Multipart(r *Req) (fields map[string]string, files []Upload) {
	fields = map[string]string{}
	t, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || !strings.HasPrefix(t, "multipart/") || params["boundary"] == "" {
		return fields, nil
	}
	m := multipart.NewReader(bytes.NewReader(r.Body), params["boundary"])
	for range 64 {
		p, err := m.NextRawPart()
		if err != nil {
			break
		}
		// What is left of the body is memory that has been paid for already, and each part comes out of it.
		b, _ := io.ReadAll(p)
		if name, ok := fileName(p); ok {
			files = append(files, Upload{p.FormName(), name, p.Header.Get("Content-Type"), b})
		} else {
			fields[p.FormName()] = string(b[:min(len(b), 256<<10)])
		}
	}
	return fields, files
}

// fileName is the name of a part's file with its directories, which Part.FileName takes away.
func fileName(p *multipart.Part) (string, bool) {
	_, params, err := mime.ParseMediaType(p.Header.Get("Content-Disposition"))
	if err != nil {
		return "", false
	}
	n, ok := params["filename"]
	return n, ok
}
