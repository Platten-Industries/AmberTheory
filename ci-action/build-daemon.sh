#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Builds the Community daemon the CI action carries: the public crate, unchanged, with libelf, zlib
# and zstd linked in (the crate's `portable` feature), so a runner needs nothing installed beside it.
# glibc stays dynamic; the oldest glibc the binary accepts is printed, never assumed.
#
#   bash ci-action/build-daemon.sh <repo-root> <out-dir>
set -euo pipefail
export PATH="$HOME/.cargo/bin:$PATH"

REPO_ROOT="${1:?usage: build-daemon.sh <repo-root> <out-dir>}"
OUT_DIR="${2:?usage: build-daemon.sh <repo-root> <out-dir>}"
cd "$REPO_ROOT/native/ambertheory-agent"

export EXTRA_CFLAGS=-Wno-error CFLAGS=-Wno-error
# Its own target directory: a publish of the Windows client may be building the same crate.
export CARGO_TARGET_DIR="$HOME/.cache/ambertheory-agent-ci"
# libbpf-sys links libelf and zlib statically only from a directory it is told about, and the
# distribution's libelf.a references zstd, which it never links (see the crate's Cargo.toml).
LIBBPF_SYS_LIBRARY_PATH="$(pkg-config --variable=libdir libelf)"
export LIBBPF_SYS_LIBRARY_PATH
# The remaps keep the builder's home directory out of a binary strangers download: without them
# every panic location carries it. The BPF object still names the checkout it was compiled in
# (clang's debug info, set by build.rs), which says where the repository sat and nothing else.
export RUSTFLAGS="-C link-arg=-l:libzstd.a --remap-path-prefix=$HOME=/build --remap-path-prefix=$REPO_ROOT=/src"

cargo build --release --features portable --bin ambertheory-agent
B="$CARGO_TARGET_DIR/release/ambertheory-agent"
if ldd "$B" | grep -E 'libelf|libz\.so|libzstd'; then
  echo "the build still loads libelf, zlib or zstd from the system" >&2
  exit 5
fi
"$B" --help > /dev/null
if grep -a -q -F -e "$HOME/" "$B"; then
  echo "the build still carries the builder's home directory" >&2
  exit 6
fi

mkdir -p "$OUT_DIR"
install -m 0755 "$B" "$OUT_DIR/ambertheory-agent"
echo "BPF_SOURCE_SHA256=$(sha256sum src/bpf/lease_lsm.bpf.c | cut -d" " -f1)"
echo "GLIBC_FLOOR=$(objdump -T "$B" | grep -o 'GLIBC_[0-9.]*' | sort -uV | tail -1)"
( cd "$OUT_DIR" && sha256sum ambertheory-agent | tee ambertheory-agent.sha256 )
stat -c '%s bytes' "$OUT_DIR/ambertheory-agent"
