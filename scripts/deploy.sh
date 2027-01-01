#!/usr/bin/env bash
# Usage: COSIGN_PUBLIC_KEY="$(cat cosign.pub)" bash scripts/deploy.sh IMAGE
set -euo pipefail

docker pull "$1"
IMAGE=$(docker inspect --format='{{index .RepoDigests 0}}' "$1")

echo "== Check 1: signature"
docker run --rm --network host -e COSIGN_PUBLIC_KEY \
    ghcr.io/sigstore/cosign/cosign:v2.4.1 \
    verify --insecure-ignore-tlog=true --key env://COSIGN_PUBLIC_KEY "$IMAGE"

echo "== Check 2: critical CVEs"
docker run --rm -v /var/run/docker.sock:/var/run/docker.sock \
    aquasec/trivy:0.58.1 \
    image --severity CRITICAL --ignore-unfixed --exit-code 1 "$IMAGE"

echo "== Deploy"
docker rm -f notes-api 2>/dev/null || true
docker run -d --name notes-api -p 8000:8000 \
    -e JWT_SECRET="$(head -c 32 /dev/urandom | base64)" \
    -e DATABASE_URL=sqlite:////tmp/dev.db \
    "$IMAGE"
sleep 5
docker exec notes-api python -c "import urllib.request; print(urllib.request.urlopen('http://localhost:8000/health').read())"
