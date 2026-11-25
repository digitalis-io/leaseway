# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM node:22-alpine AS web
WORKDIR /src/web
RUN corepack enable
COPY web/package.json web/pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile
COPY web/ ./
RUN pnpm build

FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build
ARG TARGETOS TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web /src/web/dist ./web/dist
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -tags ui -trimpath -ldflags="-s -w" -o /out/leaseway ./cmd/leaseway

# cqlai is downloaded from its release page and checked against a pinned hash.
FROM alpine:3.22 AS cqlai
ARG TARGETARCH
ARG CQLAI_VERSION=0.4.4
ARG CQLAI_SHA256_AMD64=a100f3a6352e678650bb4eca1d7442c8d2bfa46d321d5e0c5500ea83a3606e5f
ARG CQLAI_SHA256_ARM64=16bb404cd675500ab01c134c83f9fa50f556e75c2aef63ae334aeed27295db47
RUN apk add --no-cache curl && \
    case "$TARGETARCH" in \
      amd64) sum="$CQLAI_SHA256_AMD64" ;; \
      arm64) sum="$CQLAI_SHA256_ARM64" ;; \
      *) echo "unsupported architecture $TARGETARCH" >&2; exit 1 ;; \
    esac && \
    curl -fsSL -o /tmp/cqlai.tgz "https://github.com/axonops/cqlai/releases/download/v${CQLAI_VERSION}/cqlai-${CQLAI_VERSION}-linux-${TARGETARCH}.tar.gz" && \
    echo "${sum}  /tmp/cqlai.tgz" | sha256sum -c - && \
    tar -xzf /tmp/cqlai.tgz -C /usr/local/bin cqlai

FROM alpine:3.22
RUN apk add --no-cache ca-certificates postgresql17-client && \
    addgroup -S leaseway && adduser -S -G leaseway -H -h /nonexistent leaseway
COPY --from=cqlai /usr/local/bin/cqlai /usr/local/bin/cqlai
COPY --from=build /out/leaseway /usr/local/bin/leaseway
USER leaseway
EXPOSE 8080
# Binding a non-loopback address needs TLS or LEASEWAY_ALLOW_INSECURE_LISTEN=true
# behind a proxy that terminates TLS. Neither is assumed here.
ENV LEASEWAY_LISTEN=0.0.0.0:8080
ENTRYPOINT ["/usr/local/bin/leaseway"]
