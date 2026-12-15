#!/usr/bin/env bash
# Regenerate Go code from proto/. Needs protoc v36.2 in ~/.local/protoc-36.2 and
# protoc-gen-go v1.36.12 / protoc-gen-go-grpc v1.6.1 in ~/go/bin (as in QTIM).
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
export PATH=$HOME/.local/protoc-36.2/bin:$HOME/go/bin:$HOME/go-sdk/go/bin:$PATH
cd "$ROOT"
protoc -I proto \
  --go_out=. --go_opt=module=github.com/budisentana/qsrm \
  --go-grpc_out=. --go-grpc_opt=module=github.com/budisentana/qsrm \
  proto/qsrm/v1/qsrm.proto
