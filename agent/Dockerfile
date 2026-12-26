# Образ агента для Kubernetes: init-контейнер и спутник пода (deploy/kubernetes).
#
# Бинарь собирается так же, как тот, что раздает панель (backend/Dockerfile):
# тот же Go и те же флаги, поэтому хеш совпадает с подписанным manifest.json.
# Сборка идет на платформе сборщика, а GOARCH берется из целевой: без этого
# arm64 собирался бы в эмуляции, долго и тем же самым результатом.
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
ARG TARGETARCH
WORKDIR /src
COPY . ./
RUN CGO_ENABLED=0 GOOS=linux GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w -buildid= -X main.Version=$(cat VERSION) -X main.PublicKey=$(cat pubkey.txt)" \
    -o /out/sekvyr .

# alpine, а не scratch: --on-change выполняется через /bin/sh, а корневые
# сертификаты для TLS к панели в alpine уже есть.
FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
# Fixes for the packages of the pinned base (openssl, busybox). The agent
# binary comes from the build stage and does not change.
RUN apk upgrade --no-cache
COPY --from=build /out/sekvyr /usr/local/bin/sekvyr
# The agent uses nothing but the Go standard library.
COPY --from=build /usr/local/go/LICENSE /usr/share/licenses/go/LICENSE
USER 65534:65534
ENTRYPOINT ["/usr/local/bin/sekvyr"]
CMD ["help"]

# Версия здесь - агента (agent/VERSION), ее передает release.yml.
ARG VERSION=dev
ARG REVISION=
LABEL org.opencontainers.image.title="Sekvyr agent" \
      org.opencontainers.image.description="Sekvyr agent for Kubernetes: an init container and a sidecar that write values from the panel" \
      org.opencontainers.image.source="https://github.com/mihsergeev/Sekvyr" \
      org.opencontainers.image.url="https://sekvyr.ru" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.licenses="AGPL-3.0"
