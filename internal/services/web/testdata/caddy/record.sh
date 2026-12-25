#!/bin/sh
# Records what the real Caddy answers to every line of cases.txt, into golden.txt, and what its log says of some requests,
# into access.log. It needs Docker and Go; the container has no network.
set -eu
cd "$(dirname "$0")"
t=$(mktemp -d)
CGO_ENABLED=0 GOOS=linux go build -o "$t/record" record.go
cp cases.txt Caddyfile logged.txt "$t"
go run "$(go env GOROOT)/src/crypto/tls/generate_cert.go" -host localhost -ecdsa-curve P256 >/dev/null 2>&1
mv cert.pem key.pem "$t"
box() {
	docker run --rm --network none -v "$t:/c:ro" "${CADDY:-caddy:2.11}" sh -c '
mkdir -p /run/php /var/www/html /var/log/caddy; cp /c/*.pem /tmp; echo "<?php" >/var/www/html/away.php
echo "<?php" >/var/www/html/a.php; mkdir /var/www/html/wp-admin; echo "<?php" >/var/www/html/wp-admin/index.php; echo hello >/var/www/html/robots.txt
caddy run --config /c/Caddyfile >/dev/null 2>&1 &
'"$1"
}
box '/c/record /c/cases.txt' >golden.tmp
box '/c/record /c/logged.txt log; cat /var/log/caddy/access.log' >access.tmp
mv access.tmp access.log
mv golden.tmp golden.txt
rm -r "$t"
