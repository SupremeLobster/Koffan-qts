#!/bin/bash

docker build \
  --pull \
  --tag supremelobsterdocker/koffan:oidc \
  --push .
