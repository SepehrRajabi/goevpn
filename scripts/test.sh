#!/bin/bash
# Runs all tests with the race detector, about half a minute.
set -uo pipefail
cd "$(dirname "$0")/.."
export GOTOOLCHAIN=go1.26.12
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
go vet ./... || exit 1
go test -race -c -o "$tmp/e2e" ./internal/e2e || exit 1
# One test at a time per process: eduvpn-common has global state that only
# allows one client per process, as in the real command.
groups=('Proxied|Direct' 'Stalled|Profile|Login' 'Expiry|Failures|Cancel')
pids=()
go test -race -count=1 -timeout 60s ./internal/{engine,ipc,netcfg,wgconf} >"$tmp/unit" 2>&1 & pids+=($!)
for i in "${!groups[@]}"; do
	"$tmp/e2e" -test.v -test.timeout 90s -test.parallel 1 -test.run "${groups[$i]}" >"$tmp/e2e$i" 2>&1 & pids+=($!)
done
rc=0; for p in "${pids[@]}"; do wait "$p" || rc=1; done
if [ $rc = 0 ]; then
	cat "$tmp/unit"; grep -h '^---' "$tmp"/e2e?
	# Nothing may fall between the groups.
	want=$("$tmp/e2e" -test.list . | grep -vcE 'RealNetworkSettings|AroundFullTunnel')
	got=$(grep -h '^--- PASS' "$tmp"/e2e? | sort -u | wc -l)
	[ "$want" -eq "$got" ] || { echo "ran $got of $want end-to-end tests"; rc=1; }
else
	tail -n 60 "$tmp/unit" "$tmp"/e2e?
fi
exit $rc
