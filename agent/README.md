# Cyverax Horus Shield endpoint agent

Zero-dependency Node.js daemon: `eyeofhorus-agent.mjs`. **Self-contained
packages bundle their own pinned Node.js runtime** (24.22.1, SHA-256
verified at build time), so endpoints need no pre-installed Node:
Linux tarball/.deb (x64/arm64), macOS tarball (arm64/x64; `.pkg` built on
a Mac), Windows NSIS setup. The console Deploy Agent one-liner likewise
downloads + checksum-verifies the pinned runtime when the endpoint has no
Node >= 18. See `docs/AGENT.md` in the repository root for deployment,
the command channel, AV signatures, tamper lock, and break-glass recovery.

Build packages: `agent/packaging/build-linux-tarball.sh`,
`build-linux-deb.sh`, `build-macos-pkg.sh`, `build-windows-exe.sh`
(shared runtime staging: `agent/packaging/node-runtime.sh`).

Quick local run (development):
`node eyeofhorus-agent.mjs enroll --server http://localhost:3000 --key <key> --config ./agent-config.json`
then `node eyeofhorus-agent.mjs run --config ./agent-config.json`.
