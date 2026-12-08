#!/usr/bin/env bash
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
export PATH="$HOME/.local/src/aeneas/charon/bin:$HOME/.local/src/aeneas/bin:$HOME/.elan/bin:$PATH"

mkdir -p "$repo_root/proofs/lean4-extracted/Extracted"
(
  cd "$repo_root/crates/enclave-verified-core"
  charon cargo --preset=aeneas --dest-file "$repo_root/proofs/lean4-extracted/enclave_verified_core.llbc"
)
aeneas -backend lean \
  -dest "$repo_root/proofs/lean4-extracted/Extracted" \
  "$repo_root/proofs/lean4-extracted/enclave_verified_core.llbc"

(
  cd "$repo_root/proofs/lean4-extracted"
  lake build
)
