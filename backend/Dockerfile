# Агент собирается здесь же: панель раздает его нодам. Версия у него своя
# (agent/VERSION) - правка интерфейса панели не меняет бинарь и не требует новой
# подписи, а подпись здесь единственное, что отделяет обновление от "панель
# прислала что угодно и это выполнилось от root".
#
# -buildid= обязателен: build ID считается от содержимого исходников, и без
# него правка одного комментария давала другой бинарь, а с ним и 500 вместо
# агента, пока сборку не подпишут заново.
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS agent
WORKDIR /src
COPY agent/ ./
RUN set -eu; \
    for arch in amd64 arm64; do \
        CGO_ENABLED=0 GOOS=linux GOARCH=$arch \
        go build -trimpath -ldflags "-s -w -buildid= -X main.Version=$(cat VERSION) -X main.PublicKey=$(cat pubkey.txt)" \
            -o /out/sekvyr-linux-$arch .; \
    done

FROM python:3.12.16-alpine3.25@sha256:3ed2b2d6f92e4b4fce1ae0ea0e6759f05799626387ec288962e947565ab7d3dc AS runtime

# Панель работает не от root. su-exec нужен entrypoint'у: он стартует от root ровно
# затем, чтобы выровнять владельца смонтированного тома, и сразу сбрасывает
# привилегии. su/sudo для этого не годятся - они плодят промежуточный процесс и
# ломают доставку сигналов первому процессу контейнера.
RUN set -eu; \
    apk upgrade --no-cache; \
    apk add --no-cache su-exec=0.3-r0; \
    addgroup -S -g 10001 sekvyr; \
    adduser -S -D -H -u 10001 -G sekvyr -h /srv -s /sbin/nologin sekvyr; \
    su-exec nobody true

# SQLite is the stock Alpine package. The build stops if the package is older than
# the one with the fixes the panel needs or lost a compile option.
RUN --network=none \
    --mount=type=bind,source=backend/runtime/verify-sqlite.py,target=/tmp/verify-sqlite.py,ro \
    python /tmp/verify-sqlite.py

WORKDIR /srv

# В site-packages ставятся только зависимости, а не сам пакет: иначе код панели
# лежал бы в образе дважды, в /srv/app и в site-packages, и какая копия
# работает, зависело бы от каталога запуска. Версии и хеши - из constraints.txt:
# образ, собранный на сервере, совпадает с проверенным, а файл, подмененный
# по дороге или на индексе, не встанет. constraints.txt - полный список, и
# ставится он целиком: pip этого образа требования без == (fastapi>=0.115 из
# pyproject) в режиме хешей не принимает, даже если версия закреплена рядом.
# Что список покрывает pyproject, проверяет второй шаг, уже без сети. pip после
# установки не нужен, а в образе он только добавляет находок сканерам и
# способов что-то доставить в работающий контейнер.
COPY --chmod=0644 backend/pyproject.toml backend/constraints.txt ./
RUN python -c "import tomllib; print('\n'.join(tomllib.load(open('pyproject.toml', 'rb'))['project']['dependencies']))" > /tmp/requirements.txt && \
    pip install --no-cache-dir --root-user-action=ignore --require-hashes -r constraints.txt && \
    pip install --no-cache-dir --root-user-action=ignore --no-index --dry-run -q -r /tmp/requirements.txt && \
    pip check && \
    pip uninstall -y --root-user-action=ignore pip && \
    rm -rf /tmp/requirements.txt /root/.cache

# Код принадлежит root: процесс панели (uid 10001) его только читает, а пишет в
# /data, /secret и /tmp. Захвативший процесс не перепишет код, который
# выполнится после перезапуска. Байт-код собирается здесь же: во время работы
# его некуда записать.
COPY backend/app ./app
COPY --chmod=0644 backend/alembic.ini ./
COPY backend/alembic ./alembic
# Normalize access even when the source was staged inside a private directory:
# COPY keeps the modes of a checkout made under umask 077. Single files get
# theirs from --chmod.
RUN chmod -R a+rX,go-w app alembic && python -m compileall -q app alembic
# Пакет app находится из любого каталога: alembic, uvicorn и разовые python -c
# из ops/*.sh.
ENV PYTHONPATH=/srv

# Бинари агента и скрипт установки: их раздает машинный контур.
COPY --from=agent /out/ /srv/agent/
COPY --chmod=0644 agent/install.sh /srv/agent/install.sh
# Подписанное описание версии: по нему нода решает, ставить ли обновление.
COPY --chmod=0644 agent/manifest.json /srv/agent/manifest.json

COPY --chmod=0755 backend/docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh

EXPOSE 8000
ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
CMD ["sh", "-c", "alembic upgrade head && exec uvicorn app.main:app --host 0.0.0.0 --port 8000"]

# Метки в конце: смена версии не должна сбрасывать кэш слоев выше. Значения
# передает release.yml, у сборки из исходников версия dev.
ARG VERSION=dev
ARG REVISION=
LABEL org.opencontainers.image.title="Sekvyr backend" \
      org.opencontainers.image.description="Sekvyr panel API: secrets and environment values for servers and clusters" \
      org.opencontainers.image.source="https://github.com/mihsergeev/Sekvyr" \
      org.opencontainers.image.url="https://sekvyr.ru" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.licenses="AGPL-3.0"
