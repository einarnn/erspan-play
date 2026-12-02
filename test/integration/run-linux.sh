#!/usr/bin/env bash
# Runs the Linux live integration suite in a privileged container.
# The source is sent as the build context (no bind mount), so it works with
# remote/VM container engines that cannot see this directory.
#
#   test/integration/run-linux.sh
#   ENGINE=docker test/integration/run-linux.sh
#   PODMAN_CONNECTION=<rootful connection> test/integration/run-linux.sh
set -euo pipefail
cd "$(dirname "$0")/../.."
ENGINE=${ENGINE:-podman}
args=()
if [[ $ENGINE == podman && -n ${PODMAN_CONNECTION:-} ]]; then
  args+=(--connection "$PODMAN_CONNECTION")
fi
img=erspan-integration
git ls-files -co --exclude-standard -z | tar --null -T - -cf - |
  "$ENGINE" "${args[@]}" build -q -t "$img" -f test/integration/Containerfile - >/dev/null
exec "$ENGINE" "${args[@]}" run --rm --privileged -v erspan-gocache:/root/.cache "$img"
