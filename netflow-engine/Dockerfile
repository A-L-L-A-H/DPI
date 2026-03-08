# Build stage
FROM golang:1.25-alpine AS builder

WORKDIR /app

# Install git for fetching dependencies
RUN apk add --no-cache git

# Copy source code first since we need to run go mod tidy
COPY . .

# Tidy dependencies (generates go.sum and updates go.mod)
RUN go mod tidy

# Build the application
RUN CGO_ENABLED=0 GOOS=linux go build -o netflow-engine cmd/main.go

# Run stage
FROM alpine:latest

WORKDIR /app

# Install ca-certificates
RUN apk add --no-cache ca-certificates

# Copy binary from builder
COPY --from=builder /app/netflow-engine .

# Expose ports
EXPOSE 2055/udp
EXPOSE 8080

# Run the application
CMD ["./netflow-engine"]
