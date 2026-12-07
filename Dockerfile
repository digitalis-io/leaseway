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

# kubectl and k9s for Kubernetes consoles, checked against pinned hashes.
FROM alpine:3.22 AS kube
ARG TARGETARCH
ARG KUBECTL_VERSION=1.37.3
ARG KUBECTL_SHA256_AMD64=9a1b55af2795b25dd288dbef62387db9b5530087ab918d28c6ad067f2e3cb07c
ARG KUBECTL_SHA256_ARM64=da160b41491cc5c5e575d78bb665810fb900f70fad666d834094b24ec56d304f
ARG K9S_VERSION=0.51.0
ARG K9S_SHA256_AMD64=c3752ad51a5a4015a113819c4eeb6e55a4d0e4b8e652494797532f6fc8161dd7
ARG K9S_SHA256_ARM64=3ee05c82e5f9198928a4e86133608ba6a2c10a2244d6a7789e820f78319d640c
RUN apk add --no-cache curl && \
    case "$TARGETARCH" in \
      amd64) kubectl_sum="$KUBECTL_SHA256_AMD64"; k9s_sum="$K9S_SHA256_AMD64" ;; \
      arm64) kubectl_sum="$KUBECTL_SHA256_ARM64"; k9s_sum="$K9S_SHA256_ARM64" ;; \
      *) echo "unsupported architecture $TARGETARCH" >&2; exit 1 ;; \
    esac && \
    curl -fsSL -o /usr/local/bin/kubectl "https://dl.k8s.io/release/v${KUBECTL_VERSION}/bin/linux/${TARGETARCH}/kubectl" && \
    echo "${kubectl_sum}  /usr/local/bin/kubectl" | sha256sum -c - && \
    chmod 0755 /usr/local/bin/kubectl && \
    curl -fsSL -o /tmp/k9s.tgz "https://github.com/derailed/k9s/releases/download/v${K9S_VERSION}/k9s_Linux_${TARGETARCH}.tar.gz" && \
    echo "${k9s_sum}  /tmp/k9s.tgz" | sha256sum -c - && \
    tar -xzf /tmp/k9s.tgz -C /usr/local/bin k9s

FROM alpine:3
RUN apk add --no-cache ca-certificates postgresql17-client tini && \
    addgroup -S leaseway && adduser -S -G leaseway -H -h /nonexistent leaseway
COPY --from=cqlai /usr/local/bin/cqlai /usr/local/bin/cqlai
COPY --from=kube /usr/local/bin/kubectl /usr/local/bin/k9s /usr/local/bin/
COPY --from=build /out/leaseway /usr/local/bin/leaseway
USER leaseway
EXPOSE 8080
# Binding a non-loopback address needs TLS or LEASEWAY_ALLOW_INSECURE_LISTEN=true
# behind a proxy that terminates TLS. Neither is assumed here.
ENV LEASEWAY_LISTEN=0.0.0.0:8080
# tini is the init process: consoles can leave orphaned children behind, and
# something has to reap them.
ENTRYPOINT ["/sbin/tini", "--", "/usr/local/bin/leaseway"]
