#!/bin/bash
# Prints the licenses of everything compiled into the app, which have to be
# distributed along with it.
set -euo pipefail
cd "$(dirname "$0")/.."
export GOTOOLCHAIN=go1.26.12
show() { # name, file
	printf '%s\n%s\n\n' "$1" "$(printf '=%.0s' {1..72})"
	cat "$2"
	printf '\n\n'
}
show "GoeVPN" LICENSE
show "The Go programming language" "$(go env GOROOT)/LICENSE"
CGO_ENABLED=1 go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Dir}}{{end}}{{end}}' ./cmd/... | sort -u |
	while read -r module dir; do
		file=$(find "$dir" -maxdepth 1 -iname 'LICENSE*' | head -1)
		[ -n "$file" ] || { echo "no license found for $module" >&2; exit 1; }
		show "$module" "$file"
	done
