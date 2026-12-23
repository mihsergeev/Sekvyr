FROM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS gosu

# The upstream PostgreSQL image includes gosu 1.20 built with Go 1.24.6.
# Rebuild the same source with the patched standard library and Go checksum DB.
RUN CGO_ENABLED=0 GOTOOLCHAIN=local go install -trimpath github.com/tianon/gosu@29b939aa5bd4dc588af765b8248f6e39150d2565

FROM postgres:18.7-alpine@sha256:8b91ad9fee480dd9c050dd82285299bd6922db2a7cf19afb00fdb936ec561ce5
# Apply stable fixes for the libraries bundled in the pinned base.
RUN apk upgrade --no-cache libxml2 busybox ssl_client libcrypto3 libssl3 krb5-libs
COPY --from=gosu --chown=0:0 --chmod=0755 /go/bin/gosu /usr/local/bin/gosu
RUN gosu nobody true

ARG VERSION=dev
ARG REVISION=
LABEL org.opencontainers.image.title="Sekvyr postgres" \
      org.opencontainers.image.source="https://github.com/mihsergeev/Sekvyr" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"
