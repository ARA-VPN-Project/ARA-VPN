#!/bin/sh
# ARA VPN 0.1.6: pinned GitHub bootstrap. No user data is embedded here.
set -eu
die() { printf 'ARA VPN: %s\n' "$*" >&2; exit 1; }
[ "$#" -le 2 ] || die 'usage: install.sh [server|control|edge|ingress|exit|exit-site|client] [--check]'
role=${1:-server}
case "$role" in server|control) mode=--setup-panel;; edge|ingress|exit|exit-site|client) mode=--apply;; *) die 'choose server, control, ingress, edge, exit, exit-site or client';; esac
if [ "$#" -eq 2 ]; then [ "$2" = --check ] || die 'second argument must be --check'; mode=--check; fi
if [ "$mode" != --check ]; then [ "$(id -u)" = 0 ] || die 'run through sudo sh (or sh as root)'; fi
command -v dpkg >/dev/null 2>&1 || die 'Debian with dpkg is required'
command -v curl >/dev/null 2>&1 || die 'install curl first'
command -v sha256sum >/dev/null 2>&1 || die 'sha256sum is required'
arch=$(dpkg --print-architecture)
case "$arch" in
    armhf) manifest=c715311c9f5b14cb4c7b601f338071451337558107eabbee55666c1be3b04cb1 ;;
    arm64) manifest=cad4ac7e513dd5bde7dfc77b512fe64454f48c6946a23a861009d0f2630e5d86 ;;
    amd64) manifest=cd3ec6ab4a94102728928cde2aa1e3b5ae6a587a87f7476a943ce31a416079de ;;
    *) echo 'Supported Debian architectures are amd64, arm64 and armhf' >&2; exit 1 ;;
esac
# curl | sudo sh leaves stdin at EOF. Use the controlling terminal for the
# interactive wizard, and reject non-interactive setup before installing.
if [ "$mode" = --setup-panel ]; then
    ( : </dev/tty ) 2>/dev/null || die 'interactive setup requires a terminal; use --check for unattended verification'
fi
base=https://github.com/ARA-VPN-Project/ARA-VPN/releases/download/v0.1.6
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
trap 'exit 1' HUP INT TERM
curl -q --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
    --connect-timeout 10 --max-time 300 "$base/install.sh" -o "$stage/install.sh"
printf '%s  %s\n' 'dd4c38617c5598dcf982d5803c43d989fcb40af2d9fedb3dc96c72c15a7fb574' "$stage/install.sh" | sha256sum -c - >/dev/null || die 'installer checksum mismatch'
if [ "$mode" = --setup-panel ]; then
    sh "$stage/install.sh" "$base" 0.1.6 "$manifest" "$role" "$mode" </dev/tty
else
    sh "$stage/install.sh" "$base" 0.1.6 "$manifest" "$role" "$mode"
fi
