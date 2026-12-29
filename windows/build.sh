#!/bin/sh
# Builds dist/network-atlas-VERSION-setup.exe with Docker. Nothing is installed on this computer.  sh windows/build.sh [FOLDER]
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
out=${1:-$here/dist}
licence=$here
[ -f "$licence/LICENSE" ] || licence=$here/..  # in the repository where it is developed, the licence is one folder up
DOCKER_BUILDKIT=1 docker build --pull --build-context "license=$licence" -f "$here/windows/Dockerfile" -o "$out" "$here"
ls -l "$out"
