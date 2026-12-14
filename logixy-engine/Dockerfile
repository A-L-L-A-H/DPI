FROM golang:alpine AS builder

WORKDIR /app
COPY go.mod ./
COPY *.go ./
RUN CGO_ENABLED=0 GOOS=linux go build -o logixy-engine .

FROM alpine:latest

WORKDIR /app
RUN apk add --no-cache ca-certificates curl
COPY --from=builder /app/logixy-engine .

EXPOSE 3001
EXPOSE 5150/udp

CMD ["./logixy-engine"]
