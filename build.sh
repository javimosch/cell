#!/bin/sh
# Builds cell into build/. One static-ish native binary, no runtime deps.
set -eu
cd "$(dirname "$0")"
mkdir -p build
machin encode src/cell.src src/proxy.src > cell.mfl
machin build cell.mfl -o build/cell --cflags "-I$PWD/src"
echo "built build/cell"
