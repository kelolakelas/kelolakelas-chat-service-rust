#!/usr/bin/env bash
set -euo pipefail

docker build -t kel284-chat .
python3 ci/image_smoke.py
docker build --target https-check -t kel284-chat-https .
docker run --rm --read-only kel284-chat-https
echo "HTTPS with native roots passed"
