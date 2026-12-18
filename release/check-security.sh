#!/bin/sh
# Usage: sh release/check-security.sh [EXECUTABLE ...]
# Set ARA_VULN_DB to a file:/// URL for a local Go vulnerability database.
set -eu
cd "$(dirname "$0")/.."
export GOWORK=off CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOFLAGS=-mod=readonly
db=${ARA_VULN_DB:-https://vuln.go.dev}
scan=${GOVULNCHECK:-govulncheck}
go mod verify
"$scan" -db "$db" ./...
(
    cd release/engine
    go mod verify
    "$scan" -db "$db" -tags "$(cat tags)" github.com/sagernet/sing-box/cmd/sing-box
)
for binary in "$@"; do
    test -f "$binary" || { echo "Missing binary" >&2; exit 1; }
    "$scan" -db "$db" -mode=binary "$binary"
done
