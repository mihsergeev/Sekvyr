# caddy with the caddy-docker-proxy plugin, the TLS edge that ops/quickstart.sh
# puts in front of the panel.
#
# The upstream image is rebuilt rarely, and the last one carries a Caddy, a Go
# and libraries with known vulnerabilities, while this container holds the
# Docker socket. So it is built here from the same sources: main.go, and every
# module fixed in go.mod and go.sum.
#
# go.mod raises the smallstep modules above what Caddy asks for: with the older
# ones the build carries go-jose v3, which has a known denial of service and no
# fixed version.
FROM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN GOTOOLCHAIN=local go mod download
COPY main.go ./
# The tags are those of the official Caddy builds: they leave out database
# drivers of the built-in certificate authority that Caddy does not use.
RUN CGO_ENABLED=0 GOTOOLCHAIN=local go build -mod=readonly -trimpath \
    -tags nobadger,nomysql,nopgx -ldflags "-s -w" -o /out/caddy .
# License texts of every module in the binaries, and of Go itself.
RUN { echo "Go standard library"; cat /usr/local/go/LICENSE; \
      go list -tags nobadger,nomysql,nopgx -deps -f '{{with .Module}}{{.Path}} {{.Version}} {{.Dir}}{{end}}' ./... | sort -u | \
      while read -r path version dir; do [ -n "$dir" ] || continue; \
        find "$dir" -type f \( -iname 'license*' -o -iname 'licence*' -o -iname 'notice*' -o -iname 'copying*' \) \
          ! -name '*.go' ! -path '*/testdata/*' | sort | while read -r file; do \
          printf '\n\n===== %s %s: %s\n\n' "$path" "$version" "${file#$dir/}"; cat "$file"; done; done; \
    } > /out/THIRD-PARTY-LICENSES

FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
# Fixes for the packages of the pinned base (openssl, busybox).
RUN apk upgrade --no-cache
COPY --from=build /out/caddy /bin/caddy
COPY --from=build /out/THIRD-PARTY-LICENSES /usr/share/licenses/sekvyr-caddy/
RUN caddy version && caddy docker-proxy --help >/dev/null

# Paths, ports and the command are those of the upstream image: it is replaced
# by changing one line in /srv/caddy/compose.yml, with the same ./data.
ENV XDG_CONFIG_HOME=/config XDG_DATA_HOME=/data
EXPOSE 80 443 2019
ENTRYPOINT ["/bin/caddy"]
CMD ["docker-proxy"]

ARG VERSION=dev
ARG REVISION=
LABEL org.opencontainers.image.title="Sekvyr caddy" \
      org.opencontainers.image.description="Caddy with caddy-docker-proxy, the TLS edge of a Sekvyr installation" \
      org.opencontainers.image.source="https://github.com/mihsergeev/Sekvyr" \
      org.opencontainers.image.url="https://sekvyr.ru" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.licenses="Apache-2.0 AND MIT"
