# shellcheck shell=bash
# Shared helper: stage a pinned, checksum-verified Node.js runtime into an
# agent package so endpoints need NO pre-installed Node (self-contained
# agent). Sourced by the build-*.sh scripts in this directory.
#
#   stage_node_runtime <platform-arch> <dest-dir>
#     platform-arch: linux-x64 | linux-arm64 | darwin-arm64 | darwin-x64 | win-x64
#     dest-dir:      receives runtime/node/bin/node (+ LICENSE)
#                    or runtime/node/node.exe on Windows
#
# Downloads are cached in $BUILD_CACHE (default agent/packaging/.cache)
# and verified against the official nodejs.org SHASUMS256.txt values
# pinned below for Node 24.22.1. Keep these in sync with
# server/agentChannel.ts (console Deploy Agent flow) and installer/*.

EOH_NODE_VERSION="24.22.1"

eoh_node_sha256() {
  case "$1" in
    linux-x64)    echo "eb6728e77c576a35162c122c45ccadf224d89ff00abc8dae46cc2897c6002d7c" ;;
    linux-arm64)  echo "33c37be234ba8bee041961047b19160f4d7d0f164e8e246f78bdd10feff148b3" ;;
    darwin-arm64) echo "89c682593d76cd44233fa53b1563264e7de9cbb189cad169135c5b4fadfbc0a7" ;;
    darwin-x64)   echo "d132557e7ee2b85af08b0c8c34338e65c6430f2238d01f727728ef42dc83b035" ;;
    win-x64)      echo "d2046d28c2c3dcd211ac5145c0bf30e2047ef9dfb306693c8c6e2eccd8b95fa5" ;;
    *) echo "unknown platform-arch: $1" >&2; return 1 ;;
  esac
}

eoh_sha256_check() { # file expected
  if command -v sha256sum >/dev/null 2>&1; then
    echo "$2  $1" | sha256sum -c - >/dev/null
  else
    echo "$2  $1" | shasum -a 256 -c - >/dev/null
  fi
}

stage_node_runtime() {
  _plat="$1"; _dest="$2"
  _cache="${BUILD_CACHE:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/.cache}"
  mkdir -p "$_cache"
  case "$_plat" in
    win-x64) _file="node-v$EOH_NODE_VERSION-win-x64.zip" ;;
    *)       _file="node-v$EOH_NODE_VERSION-$_plat.tar.gz" ;;
  esac
  _url="https://nodejs.org/dist/v$EOH_NODE_VERSION/$_file"
  if [ ! -f "$_cache/$_file" ]; then
    echo "Downloading $_url"
    curl -fL --retry 3 -o "$_cache/$_file.part" "$_url"
    mv "$_cache/$_file.part" "$_cache/$_file"
  fi
  eoh_sha256_check "$_cache/$_file" "$(eoh_node_sha256 "$_plat")"
  echo "Node $EOH_NODE_VERSION ($_plat) checksum verified"
  _extract="$(mktemp -d "$_cache/.extract.XXXXXX")"
  if [ "$_plat" = "win-x64" ]; then
    mkdir -p "$_dest/runtime/node"
    unzip -q "$_cache/$_file" -d "$_extract"
    cp "$_extract/node-v$EOH_NODE_VERSION-win-x64/node.exe" "$_dest/runtime/node/node.exe"
    cp "$_extract/node-v$EOH_NODE_VERSION-win-x64/LICENSE" "$_dest/runtime/node/LICENSE"
  else
    mkdir -p "$_dest/runtime/node/bin"
    chmod 755 "$_dest/runtime" "$_dest/runtime/node" "$_dest/runtime/node/bin"
    tar --no-same-owner -xzf "$_cache/$_file" -C "$_extract" --strip-components=1
    cp "$_extract/bin/node" "$_dest/runtime/node/bin/node"
    cp "$_extract/LICENSE" "$_dest/runtime/node/LICENSE"
    chmod 755 "$_dest/runtime/node/bin/node"
  fi
  rm -rf "$_extract"
}
