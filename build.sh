#!/bin/sh
# Builds for Windows, macOS and Linux (x64 + arm64) into dist/.
set -e
cd "$(dirname "$0")"
go vet ./...
go test ./...
rm -rf dist
mkdir dist
build() { GOOS=$1 GOARCH=$2 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o "dist/$3" .; }
build windows amd64 umbra.exe
build windows arm64 umbra-arm64.exe
build darwin arm64 umbra-mac
build darwin amd64 umbra-mac-intel
build linux amd64 umbra-linux
build linux arm64 umbra-linux-arm64
cp config.example.json LICENSE NOTICE THIRD_PARTY_NOTICES.txt web/fonts/OFL.txt dist/
# ./umbra is the copy run on this Mac: keep it current. Moved into place so a running one is not disturbed.
if [ "$(uname -sm)" = "Darwin arm64" ]; then cp dist/umbra-mac .umbra.new && mv -f .umbra.new umbra; fi
ls -lh dist
