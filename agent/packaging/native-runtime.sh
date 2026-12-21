# shellcheck shell=bash
# Shared helper: stage the Rust native scan sidecar (phase 18) into an
# agent package so scans run the parallel native engine out of the box.
# Sourced by the build-*.sh scripts in this directory.
#
#   stage_native <target> <dest-dir>
#     target:   linux-x64 | linux-arm64 | windows-x64 | macos-arm64 | macos-x64
#     dest-dir: receives native/horus-scan[.exe] beside the daemon
#
# The binary is built by native/build.sh into agent/native/<target>/.
# It is an accelerator only: the agent falls back to the identical JS
# scanner when it is missing/wrong-arch/tampered. Packaging therefore
# warns (and ships JS-only) when the binary was not built, unless
# EOH_REQUIRE_NATIVE=1 (release builds), which fails the build instead
# of silently shipping a slower agent.

stage_native() {
  _target="$1"; _dest="$2"
  _exe="horus-scan"; [ "$_target" = windows-x64 ] && _exe="horus-scan.exe"
  _src="agent/native/$_target/$_exe"
  if [ -f "$_src" ]; then
    mkdir -p "$_dest/native"
    chmod 755 "$_dest/native"
    cp "$_src" "$_dest/native/$_exe"
    chmod 755 "$_dest/native/$_exe"
    echo "Native scan sidecar staged: $_target ($(du -h "$_src" | cut -f1))"
  elif [ "${EOH_REQUIRE_NATIVE:-0}" = "1" ]; then
    echo "ERROR: $_src missing and EOH_REQUIRE_NATIVE=1; run native/build.sh $_target" >&2
    return 1
  else
    echo "WARNING: $_src not built; agent will use the JS scanner (run native/build.sh $_target for the native engine)" >&2
  fi
}
