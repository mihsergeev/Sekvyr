FROM node:26.15.1-alpine@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33 AS build

WORKDIR /build
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
# COPY keeps the modes: from a checkout made under umask 077 nginx could not read them.
RUN npm run build && chmod -R a+rX dist
# What went into the bundle, as package.json files: an image scanner cannot see
# npm packages in a bundle, and the SBOM of the release had none.
RUN node -e 'const fs = require("fs"); \
  for (const { name } of JSON.parse(fs.readFileSync("dist/licenses.json"))) \
    fs.cpSync(`node_modules/${name}/package.json`, `/packages/node_modules/${name}/package.json`)' && \
  test -f /packages/node_modules/react/package.json

# Официальный nginx стартует мастер-процесс от root - только чтобы занять 80-й
# порт, который панели не нужен: наружу её публикует обратный прокси. Этот образ
# собран под работу от uid 101 и порт 8080.
FROM ghcr.io/nginx/nginx-unprivileged:1.31.11-alpine@sha256:7ed6972cf804e680256d3dabe6e60e74eb47ea5ca385e9bb82e49d534cc9d6c5

# Apply stable fixes for every package bundled in the pinned base. A fixed
# list missed openssl and busybox, so fixes for them never reached the image.
USER root
RUN apk upgrade --no-cache
USER 101

COPY --chmod=0644 nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /build/dist /usr/share/nginx/html
COPY --from=build /packages /usr/share/sekvyr-frontend
EXPOSE 8080

# Без своих меток образ панели нес бы метки nginx-unprivileged: реестр и
# сканер показывали бы его источник, описание и версию 1.31 как наши. Удалить
# унаследованную метку нельзя, поэтому каждая из них задана заново.
ARG VERSION=dev
ARG REVISION=
LABEL maintainer="" \
      org.opencontainers.image.created="" \
      org.opencontainers.image.title="Sekvyr frontend" \
      org.opencontainers.image.description="Sekvyr web UI and the proxy in front of the panel API" \
      org.opencontainers.image.source="https://github.com/mihsergeev/Sekvyr" \
      org.opencontainers.image.url="https://sekvyr.ru" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.licenses="AGPL-3.0"
