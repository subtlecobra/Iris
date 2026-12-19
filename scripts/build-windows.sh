#!/usr/bin/env bash
# Builds iris.exe (64-bit Windows) on Linux, in a Podman container that has Rust and the MinGW C compiler. The first run
# downloads them.
#
#   scripts/build-windows.sh
#
# Writes target/windows/x86_64-pc-windows-gnu/release/iris.exe
set -euo pipefail
repo=$(dirname "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")")
command -v podman >/dev/null || { echo "podman is required" >&2; exit 1; }

target=x86_64-pc-windows-gnu
image=iris-windows-build
out="$repo/target/windows"
mkdir -p "$out"

podman build --tag "$image" - <<EOF
FROM docker.io/library/rust:1-slim
RUN apt-get update && apt-get install --yes --no-install-recommends gcc-mingw-w64-x86-64 \\
  && rm -rf /var/lib/apt/lists/*
RUN rustup target add $target
EOF

# The source is mounted read-only. Labels are off rather than changed, so SELinux leaves the files as they are.
podman run --rm --security-opt label=disable \
  --volume "$repo:/src:ro" \
  --volume "$out:/out" \
  --volume iris-windows-cargo:/usr/local/cargo/registry \
  --workdir /src --env CARGO_TARGET_DIR=/out \
  "$image" cargo build --release --locked --target "$target"

echo "wrote: $out/$target/release/iris.exe"
