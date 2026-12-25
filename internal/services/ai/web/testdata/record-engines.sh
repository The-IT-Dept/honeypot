#!/bin/sh
# Records what the servers behind the products answer to every line of engines-cases.txt, each with a page at / that
# takes GET alone. It needs Docker, the Python and Node archives and Go; the tests do not.
set -eu
cd "$(dirname "$0")"
t=$(mktemp -d)
cat >"$t/main.go" <<'EOF'
package main

import (
	"io"
	"net/http"
)

func main() {
	m := http.NewServeMux()
	m.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok") })
	http.ListenAndServe(":7005", m)
}
EOF
CGO_ENABLED=0 GOOS=linux go build -o "$t/go" "$t/main.go"
cp engines-apps.py engines-probe.py engines-cases.txt "$t"
docker run --rm -v "$t:/c:ro" python:3.12-slim sh -c '
{ python -m venv /old && /old/bin/pip install aiohttp==3.13.2 && pip install uvicorn==0.58.0 h11==0.16.0 httptools==0.9.0 fastapi==0.168.4 tornado==6.6.2; } >/dev/null 2>&1
/old/bin/python /c/engines-apps.py aio & /c/go &
for k in httptools h11 tornado; do python /c/engines-apps.py $k & done
sleep 5
for x in go:7005 aio:7001 httptools:7003 h11:7002 tornado:7004; do python /c/engines-probe.py ${x#*:} /c/engines-cases.txt | sed "s/^/${x%:*}	/"; done' >engines-golden.tmp
docker run --rm -v "$t:/c:ro" node:22-slim sh -c '
node -e "require(\"http\").createServer((q,r)=>r.end(\"ok\")).listen(7006)" &
{ apt-get update && apt-get install -y python3; } >/dev/null 2>&1
python3 /c/engines-probe.py 7006 /c/engines-cases.txt | sed "s/^/node	/"' >>engines-golden.tmp
mv engines-golden.tmp engines-golden.txt
rm -r "$t"
