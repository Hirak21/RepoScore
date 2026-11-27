#!/usr/bin/env bash
# Build the RepoScore polyglot sandbox image.
# Usage: ./docker/build_sandbox.sh [tag]
set -euo pipefail

TAG="${1:-reposcore/sandbox-polyglot:latest}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if ! command -v docker >/dev/null 2>&1; then
  echo "error: docker is not installed or not on PATH" >&2
  echo "RepoScore still runs offline: execution checks degrade to SKIPPED_NO_DOCKER." >&2
  exit 1
fi

if ! docker info >/dev/null 2>&1; then
  echo "error: docker daemon is not reachable (is it running / are you in the docker group?)" >&2
  exit 1
fi

echo "==> building ${TAG} from Dockerfile.sandbox-polyglot"
docker build \
  --file "${SCRIPT_DIR}/Dockerfile.sandbox-polyglot" \
  --tag "${TAG}" \
  --label "reposcore.sandbox=polyglot" \
  "${SCRIPT_DIR}"

echo "==> verifying non-root user and toolchain"
docker run --rm --network none "${TAG}" sh -lc '
  echo "user=$(id -u):$(id -g)";
  node --version; npm --version; python --version;
  pytest --version | head -1; semgrep --version; bandit --version | head -1; ruff --version
'

echo "==> done: ${TAG}"
