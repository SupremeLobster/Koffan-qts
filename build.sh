#!/bin/bash

docker buildx build \
  --pull \
  --platform linux/amd64 \
  --tag supremelobsterdocker/koffan:oidc \
  --push .
