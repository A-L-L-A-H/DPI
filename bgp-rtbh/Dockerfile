# Build Stage
FROM golang:1.23-alpine AS builder

WORKDIR /app

# Install git and build dependencies
RUN apk add --no-cache git

# Copy go mod and sum files
COPY go.mod go.sum ./

# Download dependencies
RUN go mod download

# Copy source code
COPY . .

# Build the binary
# CGO_ENABLED=0 for static binary
RUN CGO_ENABLED=0 GOOS=linux go build -o bgp-rtbh main.go

# Runtime Stage
FROM alpine:3.19

WORKDIR /app

# Install basic network tools for debugging (optional)
RUN apk add --no-cache ca-certificates iproute2 net-tools

# Copy binary from builder
COPY --from=builder /app/bgp-rtbh .

# Create non-root user (but BGP port 179 requires root or CAP_NET_BIND_SERVICE)
# For simplicity in container, we run as root to bind port 179 easily, 
# or user can configure port > 1024 via ENV.
# USER 1000:1000 

# Default Environment Variables
ENV BGP_PORT=179
ENV BGP_LOCAL_AS=65001
ENV BGP_ROUTER_ID=127.0.0.1
ENV SYSLOG_ENDPOINT="http://syslog:3000/api/v1/blacklist"
ENV HTTP_PORT=8080

# Expose BGP port and HTTP UI
EXPOSE 179
EXPOSE 8080

# Run
CMD ["./bgp-rtbh"]
