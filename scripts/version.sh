#!/bin/bash
# Prints the version, which is defined in the code.
set -euo pipefail
v=$(sed -n 's/^const Version = "\(.*\)"$/\1/p' "$(dirname "$0")/../internal/ipc/ipc.go")
[ -n "$v" ] && echo "$v"
