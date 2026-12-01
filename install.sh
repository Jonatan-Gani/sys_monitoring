#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN_DIR="${HOME}/.local/bin"

echo "==> sysmon v2 (Rust) installer"
echo "    repo: ${REPO_DIR}"

if ! command -v cargo >/dev/null 2>&1; then
  if [ -x "${HOME}/.cargo/bin/cargo" ]; then
    export PATH="${HOME}/.cargo/bin:${PATH}"
  else
    echo "==> Rust toolchain not found; installing minimal rustup profile..."
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
    export PATH="${HOME}/.cargo/bin:${PATH}"
  fi
fi

echo "==> Building release binary (this takes ~1-2 min on first run)..."
cargo build --release --manifest-path "${REPO_DIR}/Cargo.toml"

mkdir -p "${BIN_DIR}"
ln -sf "${REPO_DIR}/target/release/sysmon" "${BIN_DIR}/sysmon"
echo "==> Installed symlink: ${BIN_DIR}/sysmon -> ${REPO_DIR}/target/release/sysmon"

if [[ ":${PATH}:" != *":${BIN_DIR}:"* ]]; then
  echo "    NOTE: Add ${BIN_DIR} to your PATH (e.g. export PATH=\"\$HOME/.local/bin:\$PATH\")."
fi

echo "==> Launching interactive setup..."
"${BIN_DIR}/sysmon" --config "${REPO_DIR}/config.toml" init
