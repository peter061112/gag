# syntax=docker/dockerfile:1

ARG GO_BUILDER_IMAGE=golang:1.27-alpine
ARG BUILD_TAGS=noembedui
ARG VERSION=0.2.0-dev
ARG REVISION=unknown
ARG BUILD_DATE=unknown

FROM --platform=$BUILDPLATFORM ${GO_BUILDER_IMAGE} AS builder

ARG TARGETOS=linux
ARG TARGETARCH=amd64
ARG BUILD_TAGS
ARG VERSION
ARG REVISION
ARG BUILD_DATE

RUN if [ ! -f /etc/ssl/certs/ca-certificates.crt ] || [ ! -d /usr/share/zoneinfo ]; then \
      apk add --no-cache ca-certificates tzdata; \
    fi

WORKDIR /src
COPY go.mod go.sum* ./
COPY cmd ./cmd
COPY internal ./internal
COPY pkg ./pkg
COPY sdk ./sdk

RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -buildvcs=false \
    -tags "${BUILD_TAGS}" \
    -ldflags="-s -w -buildid= -X github.com/peter061112/gag/internal/buildinfo.Version=${VERSION} -X github.com/peter061112/gag/internal/buildinfo.Commit=${REVISION} -X github.com/peter061112/gag/internal/buildinfo.BuildDate=${BUILD_DATE}" \
    -o /out/gag ./cmd/gag

FROM scratch

ARG VERSION=0.2.0-dev
ARG REVISION=unknown

LABEL org.opencontainers.image.title="gag" \
      org.opencontainers.image.description="Standalone Go-first agent execution CLI and server runtime" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.source="https://github.com/peter061112/gag" \
      org.opencontainers.image.licenses="0BSD"

COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder /usr/share/zoneinfo /usr/share/zoneinfo
COPY --from=builder /out/gag /gag

USER 65532:65532
ENV TZ=UTC
EXPOSE 8080 9091

ENTRYPOINT ["/gag"]
