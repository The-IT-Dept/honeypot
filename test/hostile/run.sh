#!/bin/sh
# run.sh BINARY [ATTACK...]: runs each attack against a fresh copy of the honeypot (a static linux build) on one CPU
# with 1600 MB, in a network with no way out, and prints what was measured. JOBS sets how many go on at once, NET where
# their networks begin: 150 is 10.151.0.0/16 and up. PREFIX goes before the names of the containers and networks.
# It needs Docker and the images debian:trixie-slim, or what TARGET_IMAGE and CLIENT_IMAGE name.
set -eu
bin=$(cd "$(dirname "$1")" && pwd)/$(basename "$1"); shift
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
work=$(mktemp -d /tmp/hostile.XXXXXX)
timage=${TARGET_IMAGE:-debian:trixie-slim} cimage=${CLIENT_IMAGE:-debian:trixie-slim}
arch=$(docker version --format '{{.Server.Arch}}')
(cd "$root" && CGO_ENABLED=0 GOOS=linux GOARCH=$arch go test -c -o "$work/hostile.test" ./test/hostile)
cp "$root/deploy/honeypot.example.yaml" "$work/example.yaml" # of the time the binary is
[ $# -gt 0 ] || set -- $(cd "$here" && sed -n 's/^\t\t{name: "\([a-z-]*\)".*/\1/p' attacks_test.go bombs_test.go thieves_test.go coins_test.go devices_test.go machines_test.go)

one() {
	n=${PREFIX:-}hostile-$$-$1 d=$work/$1
	mkdir -p "$d/state"; chmod 777 "$d/state"
	sed -e 's|^state_dir:.*|state_dir: /state|' -e 's|^bait:.*|bait: all|' -e 's|^visitor_ports:.*|visitor_ports: 8900-8999|' -e 's|^  #- {|  - {|' "$work/example.yaml" >"$d/honeypot.yaml"
	case $1 in small*) sed -i.bak -e 's|max_bytes: 8589934592|max_bytes: 134217728|' -e 's|quarantine: 2147483648|quarantine: 62914560|' "$d/honeypot.yaml";; esac
	docker network create --internal --subnet "10.$net.0.0/16" "$n" >/dev/null # room for many attackers
	docker run -d --name "$n" --network "$n" --network-alias target --cpus 1 --memory 1600m --memory-swap 1600m --pids-limit 512 \
		--read-only --cap-drop ALL --security-opt no-new-privileges --sysctl net.ipv4.ip_unprivileged_port_start=0 \
		-v "$bin:/honeypot:ro" -v "$d/honeypot.yaml:/etc/honeypot/honeypot.yaml:ro" -v "$d/state:/state" \
		--entrypoint /honeypot "$timage" run -config /etc/honeypot/honeypot.yaml >/dev/null
	i=0 # until it listens, which takes a while on a busy machine
	while [ $i -lt 60 ] && ! docker logs "$n" 2>&1 | grep -q msg=listening; do i=$((i+1)); sleep 1; done
	docker run --rm --name "$n-client" --network "$n" --pid "container:$n" --cap-add NET_ADMIN --ulimit nofile=65536 \
		-v "$work/hostile.test:/hostile.test:ro" -v "$d/state:/state:ro" -e HOSTILE_TARGET=target -e HOSTILE_STATE=/state \
		--entrypoint /hostile.test "$cimage" -test.run "^TestHostile\$/^$1\$" -test.v -test.timeout 5m >"$d/out" 2>&1 && ok=ok || ok=FAIL
	died=$(docker inspect -f '{{if .State.Running}}{{else}}DIED exit={{.State.ExitCode}} oom={{.State.OOMKilled}}{{end}}' "$n")
	docker logs "$n" >"$d/log" 2>&1
	docker rm -f "$n" "$n-client" >/dev/null 2>&1 || true
	docker network rm "$n" >/dev/null 2>&1 || true
	printf '%-5s %-20s %s %s\n' "$ok" "$1" "$(sed -n 's/.*RESULT //p' "$d/out")" "$died"
	[ -n "${KEEP_STATE:-}" ] || rm -rf "$d/state"
}

net=${NET:-150}
for a in "$@"; do
	net=$((net + 1)); [ $net -lt 255 ] || net=${NET:-150} # by now the first ones are free again
	one "$a" &
	while [ "$(jobs -r | wc -l)" -ge "${JOBS:-3}" ]; do sleep 1; done
done
wait
echo "the output of each attack is in $work"
