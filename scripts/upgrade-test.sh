#!/usr/bin/env bash
# Cyverax Horus Shield upgrade test (workstream E: upgrade path).
#
# Boots the OLD build on a fresh SQLite database, seeds real data through
# the API (operator login, marker case, SIEM event via API key, agent
# pre-registration), stops it, boots the NEW build on the SAME database,
# and verifies the data and login survive and new-build endpoints answer.
# This is the in-place upgrade path the installers use (same data dir,
# migrations run on boot).
#
# Usage:
#   scripts/upgrade-test.sh <old-build-dir> <new-build-dir> [port]
# Each build dir must already be built (dist/server.cjs + node_modules).
# Example (0.3.0 -> current):
#   git worktree add /tmp/eoh-030 v0.3.0 && (cd /tmp/eoh-030 && npm ci && npm run build)
#   npm run build
#   scripts/upgrade-test.sh /tmp/eoh-030 . 3299
set -u
OLD_DIR="${1:?old build dir required}"
NEW_DIR="${2:?new build dir required}"
PORT="${3:-3299}"
BASE="http://127.0.0.1:${PORT}"
WORK="$(mktemp -d)"
DB="${WORK}/upgrade.sqlite"
export ADMIN_EMAIL="admin@upgrade.test" ADMIN_PASSWORD='UpgradeTest!2345'
FAIL=0
PID=""

boot() {
  (cd "$1" && PORT="$PORT" NODE_ENV=production \
    JWT_SECRET=upgrade-test-secret-0123456789abcdef \
    ADMIN_EMAIL="$ADMIN_EMAIL" ADMIN_PASSWORD="$ADMIN_PASSWORD" \
    AGENT_ENROLLMENT_KEY=upgrade-enroll-key \
    DATABASE_URL="sqlite:${DB}" REQUEST_LOG=false \
    node dist/server.cjs > "${WORK}/server.log" 2>&1 & echo $! > "${WORK}/pid")
  PID="$(cat "${WORK}/pid")"
  for _ in $(seq 1 60); do
    curl -sf "${BASE}/api/health" >/dev/null 2>&1 && return 0
    sleep 1
  done
  echo "FAIL  server did not become healthy ($1)"; tail -20 "${WORK}/server.log"; FAIL=1; return 1
}
stop() {
  [ -n "$PID" ] && kill "$PID" 2>/dev/null
  for _ in $(seq 1 20); do curl -sf -m 1 "${BASE}/api/health" >/dev/null 2>&1 || break; sleep 0.5; done
  PID=""
}
trap 'stop; rm -rf "$WORK"' EXIT

api() { # api <phase>
  BASE="$BASE" node -e '
const phase = process.argv[1];
const base = process.env.BASE;
const req = async (m, p, token, body, extra={}) => {
  const r = await fetch(base + p, { method: m, headers: {
    "content-type": "application/json",
    ...(token ? { authorization: `Bearer ${token}` } : {}), ...extra },
    body: body === undefined ? undefined : JSON.stringify(body) });
  const t = await r.text(); let j = null; try { j = JSON.parse(t); } catch {}
  return { status: r.status, json: j };
};
let fail = 0;
const check = (n, ok, d="") => { console.log(`${ok ? "PASS" : "FAIL"}  ${n}${d ? " -- " + d : ""}`); if (!ok) fail++; };
(async () => {
  const login = await req("POST", "/api/auth/login", null,
    { email: process.env.ADMIN_EMAIL, password: process.env.ADMIN_PASSWORD });
  check(`${phase}: operator login`, login.status === 200 && !!login.json?.token, `HTTP ${login.status}`);
  const token = login.json?.token;
  if (phase === "seed") {
    const c = await req("POST", "/api/cases", token,
      { title: "upgrade-marker-case", description: "seeded pre-upgrade", status: "OPEN" });
    check("seed: marker case", c.status === 201, `HTTP ${c.status}`);
    const k = await req("POST", "/api/api-keys", token, { name: "upgrade-test", scopes: ["ingest"] });
    check("seed: api key", k.status === 201 && !!k.json?.token, `HTTP ${k.status}`);
    const ev = await req("POST", "/api/security-events", null,
      { message: "upgrade marker event failed password", host: "upgrade-host", level: 9 },
      { "x-api-key": k.json?.token || "" });
    check("seed: SIEM event ingest", ev.status === 201, `HTTP ${ev.status}`);
    const ag = await req("POST", "/api/agents", token, { name: "upgrade-marker-agent" });
    check("seed: agent pre-registration", ag.status === 201 || ag.status === 200, `HTTP ${ag.status}`);
  } else {
    const cases = await req("GET", "/api/cases", token);
    check("verify: marker case survived upgrade",
      Array.isArray(cases.json) && cases.json.some((c) => c.title === "upgrade-marker-case"));
    const dash = await req("GET", "/api/dashboard", token);
    check("verify: dashboard + seeded alert survived",
      dash.status === 200 && (dash.json?.securityAlertsTotal ?? dash.json?.stats?.totalAlerts ?? 0) >= 1,
      `alerts=${dash.json?.securityAlertsTotal ?? dash.json?.stats?.totalAlerts}`);
    const agents = await req("GET", "/api/agents", token);
    check("verify: marker agent survived upgrade",
      Array.isArray(agents.json) && agents.json.some((a) => a.name === "upgrade-marker-agent"));
    const events = await req("GET", "/api/horus-search/events?search=upgrade%20marker", token);
    check("verify: seeded SIEM event searchable post-upgrade",
      Array.isArray(events.json) && events.json.length >= 1, `hits=${events.json?.length}`);
    const ready = await req("GET", "/api/ready", null);
    check("verify: readiness (DB + migrations)", ready.status === 200, `HTTP ${ready.status}`);
  }
  process.exit(fail ? 1 : 0);
})().catch((e) => { console.error("FAIL  api phase error:", e.message); process.exit(1); });
' "$1" || FAIL=1
}

echo "== boot OLD build: $OLD_DIR"
boot "$OLD_DIR" && api seed
stop
echo "== boot NEW build on same database: $NEW_DIR"
boot "$NEW_DIR" && api verify
stop
[ "$FAIL" = 0 ] && echo "UPGRADE TEST PASS" || echo "UPGRADE TEST FAIL"
exit "$FAIL"
