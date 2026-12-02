#!/usr/bin/env bash
# Regenerate docker/wolfi-runtime.lock and docker/wolfi-build.lock: the exact
# Wolfi package versions the Dockerfile installs into the runtime image and
# into its build stage.
#
# The Dockerfile's `lock` target resolves the newest version of each package
# it names, plus what those pull in, and this script copies the two lists
# out. Nothing else is needed on the host but Docker with BuildKit.
#
# Usage: scripts/wolfi-lock.sh
#
# Review the diff, then build the image and run the Docker smokes before
# committing: a lock is only a list until an image has been built from it.
set -euo pipefail

cd "$(dirname "$0")/.."

out="$(mktemp -d)"
trap 'rm -rf "${out}"' EXIT

# --no-cache-filter: the resolve step's inputs do not change when the
# repository does, so a cached layer would hand back yesterday's answer.
docker buildx build \
    --target lock \
    --no-cache-filter wolfi-resolve \
    --output "type=local,dest=${out}" \
    .

for name in wolfi-runtime.lock wolfi-build.lock; do
    if [ ! -s "${out}/${name}" ]; then
        echo "Error: the lock target produced no ${name}" >&2
        exit 1
    fi
    cp "${out}/${name}" "docker/${name}"
done

git --no-pager diff --stat -- docker/
