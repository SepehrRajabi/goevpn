#!/bin/bash
# Checks what needs root: tunnel interface, routes, DNS and the background
# service. Uses address ranges reserved for documentation and the domain
# goevpn.test, but interrupts the internet connection for up to a second.
# Usage: sudo scripts/root-test.sh <test binary> <helper>
set -uo pipefail
[ "$(id -u)" = 0 ] || { echo "run with sudo" >&2; exit 2; }
test=$1 helper=$2 uid=${SUDO_UID:?}
rc=0
GOEVPN_ROOT=1 "$test" -test.run 'RealNetworkSettings|AroundFullTunnel' -test.v -test.timeout 45s || rc=1
if [ -e /Library/LaunchDaemons/goevpn.helper.plist ]; then
	echo "service already installed, not testing installation"
	exit $rc
fi
cli=$(dirname "$helper")/goevpn
"$helper" install --uid "$uid" || rc=1
"$helper" install --uid "$uid" || { echo "installing twice failed"; rc=1; }
ls -l /Library/PrivilegedHelperTools/goevpn-helper /Library/LaunchDaemons/goevpn.helper.plist /var/run/goevpn.sock
sudo -u "#$uid" "$cli" status || rc=1
sudo -u nobody "$cli" status && { echo "another user got in"; rc=1; }
cat /var/log/goevpn-helper.log
"$helper" uninstall || rc=1
for f in /Library/PrivilegedHelperTools/goevpn-helper /Library/LaunchDaemons/goevpn.helper.plist /var/run/goevpn.sock /var/log/goevpn-helper.log; do
	[ -e "$f" ] && { echo "left behind: $f"; rc=1; }
done
launchctl print system/goevpn.helper >/dev/null 2>&1 && { echo "service still loaded"; rc=1; }
[ $rc = 0 ] && echo "ALL ROOT CHECKS PASSED"
exit $rc
