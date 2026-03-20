# Build stage
FROM golang:1.21-alpine AS builder

# Install build dependencies
RUN apk add --no-cache git gcc musl-dev sqlite-dev

# Set working directory
WORKDIR /build

# Copy go mod files
COPY go.mod go.sum ./
RUN go mod download

# Copy source code
COPY . .

# Build the binary
RUN CGO_ENABLED=1 GOOS=linux go build \
    -ldflags="-w -s -X main.version=1.0.0 -X main.buildTime=$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    -o bonehound \
    ./cmd/bonehound

# Runtime stage
FROM alpine:3.19

# Install runtime dependencies
RUN apk add --no-cache \
    ca-certificates \
    sqlite-libs \
    tzdata

# Create non-root user
RUN addgroup -g 1000 bonehound && \
    adduser -D -u 1000 -G bonehound bonehound

# Create directories
RUN mkdir -p /app /data && \
    chown -R bonehound:bonehound /app /data

# Copy binary from builder
COPY --from=builder /build/bonehound /app/bonehound

# Set working directory
WORKDIR /app

# Switch to non-root user
USER bonehound

# Set environment variables
ENV BONEHOUND_VAULT=/data/vault
ENV BONEHOUND_CACHE=/data/cache.db
ENV BONEHOUND_CONFIG=/data/config.yaml

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD /app/bonehound version || exit 1

# Entry point
ENTRYPOINT ["/app/bonehound"]

# Default command
CMD ["--help"]
