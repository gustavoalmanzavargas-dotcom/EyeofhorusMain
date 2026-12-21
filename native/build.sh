#!/usr/bin/env bash
# Builds the horus-scan native sidecar for one or more agent targets
# into agent/native/<target>/horus-scan[.exe] (gitignored build output;
# packaging scripts stage it into agent bundles and the integrity
# manifest). Targets: linux-x64 linux-arm64 windows-x64 macos-arm64
# macos-x64 (default: all). Linux builds are static musl binaries.
#
# Toolchain: cargo/rustup (https://rustup.rs). Cross targets also need
# zig as the linker driver (https://ziglang.org; set ZIG=/path/to/zig
# or put zig on PATH). Without zig only the host target builds, and
# the script says so instead of silently skipping.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/.cargo/bin:$PATH"
command -v cargo >/dev/null || { echo "cargo not found; install rustup first" >&2; exit 1; }

ZIG_BIN="${ZIG:-$(command -v zig || true)}"
if [ -z "$ZIG_BIN" ]; then
  for cand in "$HOME"/workspace/.tools/zig-*/zig; do
    [ -x "$cand" ] && ZIG_BIN="$cand" && break
  done
fi

if ! command -v cargo-zigbuild >/dev/null 2>&1; then
  for cand in "$HOME"/workspace/.tools/cargo-zigbuild-*/cargo-zigbuild; do
    [ -x "$cand" ] && PATH="$(dirname "$cand"):$PATH" && break
  done
fi

triple_for() {
  case "$1" in
    linux-x64) echo x86_64-unknown-linux-musl ;;
    linux-arm64) echo aarch64-unknown-linux-musl ;;
    windows-x64) echo x86_64-pc-windows-gnu ;;
    macos-arm64) echo aarch64-apple-darwin ;;
    macos-x64) echo x86_64-apple-darwin ;;
    *) echo "unknown target: $1" >&2; return 1 ;;
  esac
}
zig_target_for() {
  case "$1" in
    linux-x64) echo x86_64-linux-musl ;;
    linux-arm64) echo aarch64-linux-musl ;;
    windows-x64) echo x86_64-windows-gnu ;;
    macos-arm64) echo aarch64-macos ;;
    macos-x64) echo x86_64-macos ;;
  esac
}

TARGETS=("$@")
[ ${#TARGETS[@]} -eq 0 ] && TARGETS=(linux-x64 linux-arm64 windows-x64 macos-arm64 macos-x64)

for target in "${TARGETS[@]}"; do
  triple="$(triple_for "$target")"
  echo "== horus-scan $target ($triple) =="
  rustup target add "$triple" >/dev/null 2>&1 || true
  exe="horus-scan"; [ "$target" = windows-x64 ] && exe="horus-scan.exe"
  if [ "$target" = linux-x64 ] || [ "$target" = linux-arm64 ]; then
    # Static musl via rustc's bundled lld (self-contained crt); zig cc
    # would duplicate the musl startup objects.
    lld="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/rust-lld"
    RUSTFLAGS="-C linker=$lld -C linker-flavor=ld.lld"       cargo build --release --manifest-path native/horus-scan/Cargo.toml         --target "$triple"
  elif [ -n "$ZIG_BIN" ] && command -v cargo-zigbuild >/dev/null 2>&1; then
    # cargo-zigbuild drives zig cc with the right linker flavour and
    # library paths for windows-gnu / apple-darwin targets.
    PATH="$(dirname "$ZIG_BIN"):$PATH" cargo zigbuild --release \
      --manifest-path native/horus-scan/Cargo.toml --target "$triple"
  elif [ -n "$ZIG_BIN" ]; then
    wrap="$(mktemp -d)"
    cat > "$wrap/cc" <<EOF
#!/bin/sh
# Filter linker args zig cc does not accept (rustc emits the ARM
# Cortex-A53 erratum workaround flag for aarch64 musl).
args=""
for a in "\$@"; do
  case "\$a" in
    -Wl,--fix-cortex-a53-843419|--fix-cortex-a53-843419) ;;
    *) args="\$args '\$a'" ;;
  esac
done
eval exec "$ZIG_BIN" cc -target $(zig_target_for "$target") "\$args"
EOF
    cat > "$wrap/ar" <<EOF
#!/bin/sh
exec "$ZIG_BIN" ar "\$@"
EOF
    chmod +x "$wrap/cc" "$wrap/ar"
    env_name="$(echo "$triple" | tr 'a-z-' 'A-Z_')"
    env "CARGO_TARGET_${env_name}_LINKER=$wrap/cc" \
        "CARGO_TARGET_${env_name}_AR=$wrap/ar" \
        cargo build --release --manifest-path native/horus-scan/Cargo.toml \
          --target "$triple"
    rm -rf "$wrap"
  else
    echo "zig not found; trying cargo's default linker for $triple" >&2
    cargo build --release --manifest-path native/horus-scan/Cargo.toml \
      --target "$triple"
  fi
  mkdir -p "agent/native/$target"
  cp "native/horus-scan/target/$triple/release/$exe" "agent/native/$target/$exe"
  chmod 755 "agent/native/$target/$exe"
  file "agent/native/$target/$exe" || true
done
echo "Native sidecar built: ${TARGETS[*]}"
