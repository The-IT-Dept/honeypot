#!/bin/sh
# Records the scripts, style sheets and pictures of a product's own web pages from a real one that you run, for the
# honeypot to serve them (fronts: in its configuration). Most belong to products whose licences do not let the project
# carry them; what you may do with yours is between you and their owners.
#
# Usage: capture-fronts.sh PRODUCT VERSION URL DIRECTORY
# The version must be the one that the honeypot poses as. Its own page tells it, or, before it has any files, the names
# that it answers with 404. For example:
#   docker run -d --name real -p 127.0.0.1:3001:3000 grafana/grafana:8.3.0
#   sh capture-fronts.sh grafana 8.3.0 http://127.0.0.1:3001/ /var/lib/honeypot/fronts
# Scripts name further files, which are fetched as well, four deep.
set -eu
[ $# -eq 4 ] || { echo "Usage: $0 PRODUCT VERSION URL DIRECTORY" >&2; exit 2; }
to=$4/$1/$2
origin=$(printf %s "$3" | sed -E 's#^(https?://[^/]+).*#\1#')
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$to"
to=$(cd "$to" && pwd)

# names FILE DIR prints the paths that a file at DIR may mean: from the root, from its own place, and from where it says
# that its parts are.
names() {
	grep -aoE '[A-Za-z0-9_@~./-]+\.(js|mjs|css|svg|png|gif|jpg|ico|woff2?|ttf|json|webmanifest|wasm)' "$1" | sed -E 's#^\.?/+##' | sort -u | while read -r n; do
		case $n in *..* | */ | .*) continue ;; esac
		echo "$n"
		[ -z "$2" ] || echo "$2/$n"
	done
}

curl -fsSL --max-time 60 "$3" -o "$work/page"
names "$work/page" "" >"$work/todo"
: >"$work/seen"
for deep in 1 2 3 4; do
	: >"$work/next"
	sort -u "$work/todo" | comm -23 - "$work/seen" >"$work/new"
	while read -r n; do
		[ ! -e "$to/$n" ] || continue
		# A server that answers everything with its start page has no such file.
		kind=$(curl -fsSL --max-time 120 --max-filesize 33554432 -o "$work/file" -w '%{content_type}' "$origin/$n" 2>/dev/null) || continue
		case $kind in text/html*) continue ;; esac
		mkdir -p "$to/$(dirname "$n")"
		mv "$work/file" "$to/$n"
		case $n in *.js | *.mjs | *.css) names "$to/$n" "$(dirname "$n")" >>"$work/next" ;; esac
	done <"$work/new"
	sort -u "$work/seen" "$work/new" >"$work/all"
	mv "$work/all" "$work/seen"
	mv "$work/next" "$work/todo"
done
echo "$(find "$to" -type f | wc -l | tr -d ' ') files in $to" >&2
