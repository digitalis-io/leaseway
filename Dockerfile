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
ARG CQLAI_VERSION=0.4.5
ARG CQLAI_SHA256_AMD64=6b937ca7a580b01b8a7cb28fba9b5aa0e7192893f54fd4de6377c357f0d08b97
ARG CQLAI_SHA256_ARM64=6547416a96e7a1abd4f58f1f1d93985083141c222889c51636efc5f9eb5a89cb
RUN apk add --no-cache curl && \
    case "$TARGETARCH" in \
      amd64) sum="$CQLAI_SHA256_AMD64" ;; \
      arm64) sum="$CQLAI_SHA256_ARM64" ;; \
      *) echo "unsupported architecture $TARGETARCH" >&2; exit 1 ;; \
    esac && \
    curl -fsSL -o /tmp/cqlai.tgz "https://github.com/axonops/cqlai/releases/download/v${CQLAI_VERSION}/cqlai-${CQLAI_VERSION}-linux-${TARGETARCH}.tar.gz" && \
    echo "${sum}  /tmp/cqlai.tgz" | sha256sum -c - && \
    tar -xzf /tmp/cqlai.tgz -C /usr/local/bin cqlai

FROM alpine:3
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
