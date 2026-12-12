#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
command -v docker >/dev/null || { echo 'Docker Engine/CLI is required.' >&2; exit 1; }
docker info >/dev/null

docker build --pull -f Dockerfile --build-arg BASE_IMAGE=ubuntu:24.04 -t azmal/ubuntu:24.04 .
docker build --pull -f Dockerfile --build-arg BASE_IMAGE=debian:13 -t azmal/debian:13 .
echo 'Azmal native Docker VPS images built successfully.'
