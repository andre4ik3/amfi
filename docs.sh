#!/usr/bin/env bash
# The book: ./docs.sh (serve, at http://localhost:3000) or ./docs.sh build (into book/).
cd "$(dirname "$0")"
nix-shell -p mdbook --run "mdbook ${1:-serve}"
