#!/bin/sh

set -euo

IMAGE_NAME_VERSIONED="${CI_REGISTRY}/${CI_PROJECT_PATH}:${CI_COMMIT_TAG#v}"
IMAGE_NAME_LATEST="${CI_REGISTRY}/${CI_PROJECT_PATH}:latest"

# Push versioned image tag.
docker push "${IMAGE_NAME_VERSIONED}"

# Generate latest tag.
docker buildx imagetools create --tag "${IMAGE_NAME_LATEST}" "${IMAGE_NAME_VERSIONED}"
