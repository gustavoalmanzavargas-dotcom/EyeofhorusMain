# Eyeofhorus endpoint agent

Zero-dependency Node.js (>=18) daemon: `eyeofhorus-agent.mjs`.
See `docs/AGENT.md` in the repository root for deployment, the command
channel, AV signatures, tamper lock, and break-glass recovery.

Quick local run (development):
`node eyeofhorus-agent.mjs enroll --server http://localhost:3000 --key <key> --config ./agent-config.json`
then `node eyeofhorus-agent.mjs run --config ./agent-config.json`.
