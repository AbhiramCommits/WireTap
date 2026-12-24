#!/bin/sh
# Measure on two Linux guests joined by a virtual cable. macOS on Apple silicon, with Docker.
# Usage: vm/run.sh CELLS_FILE ITCH_FILE ["receiver kernel arguments"]
# Logs go to .vm/receive.log and .vm/send.log; vm/parse.py turns them into JSON.
set -eu
cd "$(dirname "$0")/.."
mkdir -p .vm
docker build -q -t wiretap-vm vm > /dev/null
docker run --rm -m 4g -v "$PWD":/w:ro -v "${BUILD_VOLUME:-wiretap-build}":/b -v "$PWD/.vm":/out -w /w wiretap-vm vm/pack.sh "$1"
if [ vm/twovm.swift -nt .vm/twovm ]; then
  swiftc -O -o .vm/twovm vm/twovm.swift
  printf '%s' '<plist version="1.0"><dict><key>com.apple.security.virtualization</key><true/></dict></plist>' > .vm/e.plist
  codesign -s - --entitlements .vm/e.plist -f .vm/twovm
fi
# The disk of the sending guest: the first 700 MB of the day, up to about 9:45.
if [ ! -f .vm/disk ] || [ "$2" -nt .vm/disk ]; then
  head -c 734003200 "$2" > .vm/disk
fi
.vm/twovm .vm/kernel .vm/initrd .vm/disk .vm "${LIMIT:-900}" "${CPUS:-4}" "${3:-}"
grep -q '^@done' .vm/receive.log
