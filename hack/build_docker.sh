#!/bin/sh

set -euo

IMAGE_NAME="${CI_REGISTRY}/${CI_PROJECT_PATH}:${CI_COMMIT_TAG#v}"

docker build \
  --tag "${IMAGE_NAME}" \
    --label "org.opencontainers.image.source=${CI_PROJECT_URL}" \
    --label "org.opencontainers.image.revision=${CI_COMMIT_SHA}" \
    --label "org.opencontainers.image.created=$(date -Iseconds)" \
    --label "org.opencontainers.image.vendor=ndkprd" \
    .
