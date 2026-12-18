#!/bin/sh
set -eu
[ "$#" -eq 1 ] || { echo "usage: ./build.sh OUTPUT"; exit 1; }
case "$1" in /*) output=$1 ;; *) output=$PWD/$1 ;; esac
cd "$(dirname "$0")"
export CGO_ENABLED=0 GOWORK=off
go build -mod=readonly -trimpath -tags "$(cat tags)" \
  -ldflags '-X github.com/sagernet/sing-box/constant.Version=1.14.9 -checklinkname=0 -s -w' \
  -o "$output" github.com/sagernet/sing-box/cmd/sing-box
