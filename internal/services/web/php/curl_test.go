package php

import (
	"context"
	"strings"
	"testing"
)

// A script that sends what it found asks the machine's curl to do it, so it meets what a command would.
func TestWhatAScriptSends(t *testing.T) {
	for name, c := range map[string]struct{ src, want string }{
		"text":       {`$c=curl_init("https://example.com/a");curl_setopt($c,CURLOPT_POSTFIELDS,"a=1&b='2'");curl_exec($c);`, `curl -sL --data-raw 'a=1&b='\''2'\''' -- 'https://example.com/a'`},
		"headers":    {`$c=curl_init("https://example.com/a");curl_setopt_array($c,[CURLOPT_HTTPHEADER=>["A: b","C: d"],CURLOPT_CUSTOMREQUEST=>"PUT"]);curl_exec($c);`, `curl -sL -X 'PUT' -H 'A: b' -H 'C: d' -- 'https://example.com/a'`},
		"a form":     {`$c=curl_init("https://example.com/a");curl_setopt($c,CURLOPT_POSTFIELDS,["chat_id"=>5,"document"=>new CURLFile("/etc/hosts","text/plain","h.txt")]);curl_exec($c);`, `curl -sL --form-string 'chat_id=5' -F 'document=@/etc/hosts;type=text/plain;filename=h.txt' -- 'https://example.com/a'`},
		"by name":    {`$c=curl_init("https://example.com/a");curl_setopt($c,CURLOPT_POSTFIELDS,["f"=>curl_file_create("/etc/hosts")]);curl_exec($c);`, `curl -sL -F 'f=@/etc/hosts' -- 'https://example.com/a'`},
		"a context":  {`file_get_contents("https://example.com/a",false,stream_context_create(["http"=>["method"=>"POST","header"=>"A: b\r\n","content"=>"x=1"]]));`, `curl -fsSL -X 'POST' -H 'A: b' --data-raw 'x=1' -- 'https://example.com/a'`},
		"no context": {`file_get_contents("https://example.com/a?b=c");`, `curl -fsSL -- 'https://example.com/a?b=c'`},
	} {
		e, ran, _ := world()
		if r := Run(context.Background(), e, "<?php "+c.src); r.Fault != "" || strings.Join(*ran, "\n") != c.want {
			t.Errorf("%s: %s\n got %q\nwant %q", name, r.Fault, *ran, c.want)
		}
	}
}
