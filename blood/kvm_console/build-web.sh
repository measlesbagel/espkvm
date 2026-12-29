#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 ESP-KVM contributors
# SPDX-License-Identifier: Apache-2.0
#
# Builds the Blood WASM console (`kvm_console`) and compresses `/next` assets into
# `components/kvm_web/assets/next.{html,wasm}.gz`.
# Always uses host LLVM/wasm-ld (never esp-clang) so it works even after sourcing ESP-IDF.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BLOOD_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
REPO_ROOT="$(cd "$BLOOD_DIR/.." && pwd)"
ASSETS_DIR="$REPO_ROOT/components/kvm_web/assets"

BLOOD_BIN="${BLOOD:-/home/measles/Projects/blood-esp-lab/out/blood-esp-0.0.25/blood-esp}"
STD_STORE="${BLOOD_STD_STORE:-/home/measles/Projects/blood-esp-lab/out/blood-esp-0.0.25/std-esp}"
WASM_LD="${BLOOD_WASM_LD:-/usr/bin/wasm-ld}"

TMP_WASM="$(mktemp --suffix=.wasm)"
TMP_HTML="$(mktemp --suffix=.html)"
trap 'rm -f "$TMP_WASM" "$TMP_HTML"' EXIT

(
    cd "$BLOOD_DIR"
    env -u BLOOD_CC \
        PATH="/usr/bin:/bin:$PATH" \
        BLOOD_STD_STORE="$STD_STORE" \
        BLOOD_WASM_LD="$WASM_LD" \
        "$BLOOD_BIN" build kvm_console \
            --emit=cdylib \
            --target=wasm32-unknown-unknown \
            --release --opt=z \
            -o "$TMP_WASM"
)

node "$SCRIPT_DIR/web/assemble.mjs" "$TMP_HTML"

gzip -9 -n -c "$TMP_WASM" > "$ASSETS_DIR/next.wasm.gz"
gzip -9 -n -c "$TMP_HTML" > "$ASSETS_DIR/next.html.gz"

if command -v node >/dev/null 2>&1; then
    node "$SCRIPT_DIR/test_wasm.mjs" "$ASSETS_DIR/next.wasm.gz"
    node "$SCRIPT_DIR/web/test_web.mjs" "$ASSETS_DIR/next.wasm.gz"
fi

ls -lh "$ASSETS_DIR/next.html.gz" "$ASSETS_DIR/next.wasm.gz"
