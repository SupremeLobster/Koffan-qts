#!/bin/bash

docker buildx build \
  --pull \
  --platform linux/amd64 \
  --file Dockerfile \
  --tag supremelobsterdocker/koffan:qts-amd64 \
  --load . \
  --push