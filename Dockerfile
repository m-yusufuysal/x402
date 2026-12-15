# Multi-stage production Dockerfile for Railway / Fly.io / Cloud Run
FROM node:20-alpine AS builder

WORKDIR /app

# Native build toolchain for better-sqlite3 compilation on Alpine
RUN apk add --no-cache python3 make g++

COPY package.json package-lock.json* ./
RUN npm ci || npm install

COPY tsconfig.json ./
COPY src ./src

RUN npm run build && npm prune --omit=dev

# -----------------------------------------------------------------------------
# Production runtime stage
# -----------------------------------------------------------------------------
FROM node:20-alpine AS runner

WORKDIR /app
ENV NODE_ENV=production

# Create non-root user, su-exec for volume ownership handoff, and writable data dirs
RUN apk add --no-cache su-exec \
    && addgroup -S appgroup && adduser -S appuser -G appgroup \
    && mkdir -p /app/data /data && chown -R appuser:appgroup /app /data

COPY package.json package-lock.json* ./
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/dist ./dist
COPY public ./public

EXPOSE 4021

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:' + (process.env.PORT || 4021) + '/api/v1/health').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

CMD ["sh", "-c", "mkdir -p /data /app/data && chown -R appuser:appgroup /data /app/data && exec su-exec appuser node dist/server.js"]
