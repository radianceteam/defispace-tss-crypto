#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.cargo/bin:$PATH"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
OUT_DIR="${1:-$ROOT_DIR/dist-wasm}"

for cmd in cargo rustc wasm-bindgen; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "Error: required command '$cmd' not found in PATH" >&2
    exit 1
  fi
done

echo "==> Toolchain:"
rustc --version
wasm-bindgen --version

mkdir -p "$OUT_DIR"

echo "==> Building tss-wasm (wasm32-unknown-unknown, +simd128, release)..."
RUSTFLAGS="-C target-feature=+simd128 --remap-path-prefix=$ROOT_DIR=/src" \
  cargo build \
  --manifest-path "$ROOT_DIR/Cargo.toml" \
  --locked \
  -p tss-wasm \
  --target wasm32-unknown-unknown \
  --release

WASM_INPUT="$ROOT_DIR/target/wasm32-unknown-unknown/release/tss_wasm.wasm"

echo "==> Running wasm-bindgen (--target web --out-name tss_rust)..."
rm -rf "$OUT_DIR"/tss_rust*
wasm-bindgen \
  --target web \
  --out-dir "$OUT_DIR" \
  --out-name tss_rust \
  "$WASM_INPUT"

cp -f "$ROOT_DIR/crates/tss-wasm/js/wasm-worker.js" "$OUT_DIR/wasm-worker.js"
cp -f "$ROOT_DIR/browser/tss-key-crypto.js" "$OUT_DIR/tss-key-crypto.js"

echo "==> SHA-256 Checksums:"
(cd "$OUT_DIR" && shasum -a 256 tss_rust_bg.wasm wasm-worker.js tss-key-crypto.js)
