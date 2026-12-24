#!/bin/sh
# Records what Ubuntu 24.04's nginx answers to every line of nginx-cases.txt. It needs Docker and the Ubuntu archive; the
# tests do not.
set -eu
cd "$(dirname "$0")"
docker run --rm -i -v "$PWD:/c:ro" ubuntu:24.04 sh -c '
export DEBIAN_FRONTEND=noninteractive
{ apt-get update && apt-get install -y --no-install-recommends nginx openssl perl
openssl req -x509 -newkey rsa:2048 -nodes -keyout /k -out /p -subj /CN=x -days 9
echo "server { listen 443 ssl; ssl_certificate /p; ssl_certificate_key /k; root /var/www/html; }" >/etc/nginx/conf.d/s.conf
nginx && sleep 1; } >/dev/null 2>&1
perl /c/nginx-probe.pl </c/nginx-cases.txt' > nginx-golden.tmp
mv nginx-golden.tmp nginx-golden.txt
