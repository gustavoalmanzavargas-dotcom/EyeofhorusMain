# Cyverax Horus Shield production image (multi-stage, non-root).
#
#   docker build -t eyeofhorus .
#   docker compose up -d --build        # app + PostgreSQL (see docker-compose.yml)
#
# The app requires production configuration at runtime (JWT_SECRET and
# DATABASE_URL or DB_*; see .env.example) and refuses to boot without it.

# --- Build stage -------------------------------------------------------------
FROM node:22-bookworm-slim AS builder
WORKDIR /app

# Native dependencies (argon2, better-sqlite3) ship prebuilds for common
# platforms; the toolchain covers platforms without one.
RUN apt-get update \
  && apt-get install -y --no-install-recommends python3 make g++ \
  && rm -rf /var/lib/apt/lists/*

COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund

COPY . .
RUN npm run build && rm -f dist/*.map

# --- Production dependencies stage ---------------------------------------------
# Separate `npm ci --omit=dev` (rather than pruning the builder tree) so the
# runtime image contains exactly the production dependency set -- no vite,
# typescript, or other dev tooling. The server bundle lazy-imports vite only
# in development, so production never requires it.
FROM node:22-bookworm-slim AS prod-deps
WORKDIR /app
RUN apt-get update \
  && apt-get install -y --no-install-recommends python3 make g++ \
  && rm -rf /var/lib/apt/lists/*
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund

# --- Runtime stage -------------------------------------------------------------
FROM node:22-bookworm-slim AS runtime
ENV NODE_ENV=production \
    PORT=3000
WORKDIR /app

RUN groupadd --system eyeofhorus \
  && useradd --system --gid eyeofhorus --home-dir /app eyeofhorus \
  && mkdir -p /app/data \
  && chown eyeofhorus:eyeofhorus /app/data

COPY --from=builder --chown=eyeofhorus:eyeofhorus /app/dist ./dist
COPY --from=prod-deps --chown=eyeofhorus:eyeofhorus /app/node_modules ./node_modules
COPY --from=builder --chown=eyeofhorus:eyeofhorus /app/package.json ./package.json
# Endpoint agent bundle served by the Deploy Agent flow.
COPY --from=builder --chown=eyeofhorus:eyeofhorus /app/agent ./agent
# Content-pack marketplace catalog (integrity-verified at install time).
COPY --from=builder --chown=eyeofhorus:eyeofhorus /app/content-packs ./content-packs

USER eyeofhorus
EXPOSE 3000

# Liveness only (process up). Use /api/ready for readiness (database check)
# in orchestrators that distinguish the two.
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:'+(process.env.PORT||3000)+'/api/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["node", "dist/server.cjs"]
