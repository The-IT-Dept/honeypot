#!/bin/sh
# Records what a real Ubuntu 24.04 answers to every case, as testdata for the shell. It needs Docker; the tests do not.
# Usage: test/conformance/record.sh
set -eu
cd "$(dirname "$0")"
docker build -q -t honeypot-reference . >/dev/null
docker run --rm -i --network none --hostname ref --add-host ref:127.0.1.1 --init --platform "${PLATFORM:-linux/$(uname -m | sed s/x86_64/amd64/)}" -v "$PWD:/c:ro" honeypot-reference perl /c/record.pl > golden.json.tmp
mv golden.json.tmp golden.json
