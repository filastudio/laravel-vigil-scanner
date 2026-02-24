# ============================================================
# Stage 1: Build
# ============================================================
FROM golang:1.24-alpine AS builder

# Install git (needed for go modules with VCS)
RUN apk add --no-cache git ca-certificates tzdata

WORKDIR /build

# Copy go module files first for better layer caching
COPY go.mod go.sum ./
RUN go mod download

# Copy source code
COPY . .

# Build the binary with version information
ARG VERSION=dev
ARG COMMIT=unknown
ARG BUILD_DATE=unknown

RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build \
    -ldflags="-w -s \
      -X github.com/filastudio/laravel-vigil-scanner/cmd.Version=${VERSION} \
      -X github.com/filastudio/laravel-vigil-scanner/cmd.Commit=${COMMIT} \
      -X github.com/filastudio/laravel-vigil-scanner/cmd.BuildDate=${BUILD_DATE}" \
    -o vigil \
    .

# ============================================================
# Stage 2: Final minimal image
# ============================================================
FROM scratch

# Copy CA certificates for HTTPS (needed for OSV.dev API calls)
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/

# Copy timezone data
COPY --from=builder /usr/share/zoneinfo /usr/share/zoneinfo

# Copy the binary
COPY --from=builder /build/vigil /usr/local/bin/vigil

# The project to scan is mounted at /app
WORKDIR /app

# Default entrypoint
ENTRYPOINT ["/usr/local/bin/vigil"]
CMD ["scan", "."]

# Metadata labels (OCI Image Spec)
LABEL org.opencontainers.image.title="Laravel Vigil" \
      org.opencontainers.image.description="Security scanner for Laravel applications — detects misconfigurations, vulnerabilities, and exposed secrets" \
      org.opencontainers.image.url="https://github.com/filastudio/laravel-vigil-scanner" \
      org.opencontainers.image.source="https://github.com/filastudio/laravel-vigil-scanner" \
      org.opencontainers.image.vendor="Laravel Vigil" \
      org.opencontainers.image.licenses="MIT"
