#!/usr/bin/env bash
# Regenerate docker/wolfi-runtime.lock and docker/wolfi-build.lock: the exact
# Wolfi package versions the Dockerfile installs into the runtime image and
# into its build stage.
#
# The Dockerfile's `lock` target resolves the newest version of each package
# it names, plus what those pull in, and this script copies the two lists
# out. Nothing else is needed on the host but Docker with BuildKit.
#
# Usage: scripts/wolfi-lock.sh [--min-age-hours N]
#
# With no option every package moves to its newest build. That is the form
# to run by hand when a fix is needed today. --min-age-hours N pins each
# package to its newest build at least N hours old instead, which is what
# the scheduled refresh (wolfi-lock-refresh.yml) passes; docker/wolfi-resolve
# says how. When no set of builds that old fits together, the script changes
# nothing and exits 3.
#
# Review the diff, then build the image and run the Docker smokes before
# committing: a lock is only a list until an image has been built from it.
set -euo pipefail

cd "$(dirname "$0")/.."

min_age_hours=0
if [ "${1:-}" = "--min-age-hours" ] && [[ "${2:-}" =~ ^[0-9]+$ ]]; then
    min_age_hours="$2"
elif [ "$#" -ne 0 ]; then
    echo "Usage: scripts/wolfi-lock.sh [--min-age-hours N]" >&2
    exit 2
fi

out="$(mktemp -d)"
trap 'rm -rf "${out}"' EXIT

# --no-cache-filter: the resolve step's inputs do not change when the
# repository does, so a cached layer would hand back yesterday's answer.
docker buildx build \
    --target lock \
    --no-cache-filter wolfi-resolve \
    --build-arg "WOLFI_MIN_AGE_HOURS=${min_age_hours}" \
    --output "type=local,dest=${out}" \
    .

status="$(cat "${out}/status" 2>/dev/null || true)"
if [ "${status}" != "ok" ]; then
    echo "No lock written: ${status:-the lock target wrote no status}" >&2
    exit 3
fi

for name in wolfi-runtime.lock wolfi-build.lock; do
    if [ ! -s "${out}/${name}" ]; then
        echo "Error: the lock target produced no ${name}" >&2
        exit 1
    fi
    cp "${out}/${name}" "docker/${name}"
done

git --no-pager diff --stat -- docker/
