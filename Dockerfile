ARG VERSION=dev

FROM --platform=$BUILDPLATFORM node:22-alpine AS web-builder
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build && test -s dist/index.html

FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS server-builder
WORKDIR /src/server
COPY server/go.mod server/go.sum ./
RUN go mod download
COPY server/ ./
COPY --from=web-builder /src/web/dist/ ./webdist/dist/
COPY scripts/install-agent.sh ./webdist/dist/install-agent.sh
ARG TARGETOS
ARG TARGETARCH
ARG VERSION
ARG COMMIT=none
ARG BUILD_DATE=unknown
RUN test -s webdist/dist/index.html && test -s webdist/dist/install-agent.sh && \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -mod=readonly -trimpath \
    -ldflags="-s -w -X singfleet/server/internal/version.Version=${VERSION} -X singfleet/server/internal/version.Commit=${COMMIT} -X singfleet/server/internal/version.Date=${BUILD_DATE}" \
    -o /out/singfleet-server ./cmd/singfleet-server

FROM alpine:3.21
ARG VERSION
LABEL org.opencontainers.image.title="SingFleet" \
      org.opencontainers.image.description="SingFleet server with embedded web portal" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="${VERSION}"
RUN apk add --no-cache ca-certificates tzdata && \
    addgroup -S -g 10001 singfleet && \
    adduser -S -D -H -u 10001 -G singfleet singfleet && \
    mkdir -p /var/lib/singfleet && \
    chown 10001:10001 /var/lib/singfleet && chmod 700 /var/lib/singfleet
COPY --from=server-builder /out/singfleet-server /usr/local/bin/singfleet-server
USER singfleet
WORKDIR /var/lib/singfleet
ENV SINGFLEET_LISTEN=0.0.0.0:3002 \
    SINGFLEET_DB_PATH=/var/lib/singfleet/singfleet.db
EXPOSE 3002
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["wget", "-qO-", "http://127.0.0.1:3002/healthz"]
ENTRYPOINT ["/usr/local/bin/singfleet-server"]
