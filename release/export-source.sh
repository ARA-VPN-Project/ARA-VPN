#!/bin/sh
# Create the review tree for a public release. Repository-local
# history, evidence and operational inventory are intentionally outside it.
set -eu
cd "$(dirname "$0")/.."
[ "$#" -eq 1 ] || { echo 'usage: export-source.sh OUTPUT_DIRECTORY' >&2; exit 1; }
out=$1
mkdir -- "$out"
root=$(pwd -P)
out=$(cd "$out" && pwd -P)
case "$out/" in "$root/"*) rmdir -- "$out"; echo 'choose a directory outside the project' >&2; exit 1 ;; esac
paths='LICENSE NOTICE TRADEMARKS.md SOURCES.md CONTRIBUTING.md licenses README.md README.en.md CHANGELOG.md SECURITY.md install.sh VERSION AGENTS.md .github .dockerignore .editorconfig .gitignore go.mod go.sum third_party.lock.json cmd core internal netplan configs contracts deploy design/locales release docs/assets docs/GETTING_STARTED.md docs/PROTOCOLS.md docs/PROTOCOLS.en.md docs/AGENT_QUICKSTART.md docs/RELEASE_0.1.2.md docs/RELEASE_NOTES_0.1.2.md docs/ACCEPTANCE_0.1.2.md docs/RELEASE_0.1.1.md docs/RELEASE_NOTES_0.1.1.md docs/PUBLIC_PAGE.md docs/USE_CASES.md docs/PUBLICATION.md docs/PUBLICATION_SECURITY_0.1.1.md docs/PUBLIC_INSTALL_0.1.1.md docs/SBOM.md docs/LICENSE_REVIEW.md docs/LICENSE_ACCEPTANCE_0.1.1.md docs/ACCEPTANCE_0.1.1.md docs/SCREENSHOTS.md docs/SCREENSHOTS.en.md docs/screenshots tests/transport/federation_e2e.sh tests/transport/topology.sh tests/transport/fileserver.go tests/upgrade/share_wire.py tests/upgrade/legacy_wire.py docs/DEVICE_LINKS_013.md tests/upgrade/compatibility.py tests/upgrade/v012_test.go.in tests/upgrade/install_roles.py tests/transport/ingress_next.py tests/transport/standby_lab.sh tests/transport/standbyfixture/main.go tests/transport/standby/panel.py tests/transport/standby/e2e.py tests/transport/standby/large_transfer.py tests/transport/standby/verify_routes.py tests/transport/standby/private_ssh.sh tests/transport/standby/README.md tests/transport/release_arch.py tests/transport/revoke_next.py docs/QUICK_START_013.md docs/EXIT_REPORT.md docs/EXIT_SITE.md docs/EMERGENCY_PATHS.md docs/EMERGENCY_PATHS.en.md docs/FAILOVER_NEXT.md docs/SUBSCRIPTIONS_NEXT.md docs/TRANSIT_NEXT.md docs/INGRESS_CLI.md docs/NODE_EVENTS.md docs/INSTALL_ROLES.md docs/PRESET_EVENTS_CLI.md docs/PRESET_SOURCES.md docs/FEDERATION_IPV6.md docs/RELEASE_0.1.3.md docs/RELEASE_NOTES_0.1.3.md docs/RELEASE_0.1.4.md docs/RELEASE_NOTES_0.1.4.md docs/RELEASE_0.1.5.md docs/RELEASE_NOTES_0.1.5.md docs/RELEASE_0.1.6.md docs/RELEASE_0.1.6.en.md docs/GETTING_STARTED.en.md docs/USE_CASES.en.md docs/RELEASE_NOTES_0.1.6.md docs/RELEASE_0.1.7.md docs/RELEASE_0.1.7.en.md docs/RELEASE_NOTES_0.1.7.md docs/UPDATE_CHANNEL.md docs/channel.html'
if [ -n "$(find $paths -name '*.seed' -print)" ]; then
    echo 'private seed files are forbidden in release sources' >&2
    exit 1
fi
if [ -n "$(find $paths -type l -print)" ]; then
    echo 'symlinks are forbidden in the release export' >&2
    exit 1
fi
COPYFILE_DISABLE=1 tar --no-xattrs --no-acls -cf - $paths | (cd "$out" && tar -xf -)
