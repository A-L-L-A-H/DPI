# Stage 1: Build Vite frontend
FROM oven/bun:alpine AS ui-builder

WORKDIR /ui
COPY web/package.json web/bun.lock* ./
RUN bun install --frozen-lockfile || bun install
COPY web/ ./
RUN bun run build

# Stage 2: Build static Go binary with embedded Vite bundle
FROM golang:alpine AS builder

WORKDIR /app
COPY go.mod ./
COPY . .
COPY --from=ui-builder /ui/dist ./web/dist
RUN CGO_ENABLED=0 GOOS=linux go build -o syslog-engine .

# Stage 3: Minimal Alpine runtime
FROM alpine:latest

WORKDIR /app
RUN apk add --no-cache ca-certificates curl
COPY --from=builder /app/syslog-engine .
COPY blocklists ./blocklists
COPY data ./data

EXPOSE 3000
EXPOSE 514/udp

HEALTHCHECK --interval=30s --timeout=10s --start-period=10s --retries=3 \
  CMD curl -f http://localhost:3000/health || exit 1

CMD ["./syslog-engine"]
