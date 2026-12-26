#!/bin/sh
# Sekvyr: обновление панели на месте.
#
#   ops/update.sh            обновить до последнего выпуска (или main при сборке)
#   ops/update.sh v1.2.0     обновить до метки
#
# Панель на готовых образах (compose.ghcr.yml в COMPOSE_FILE) обновляется до
# выпуска, а не до main: код рядом и образы должны быть одной версии.
#
# Порядок такой: сначала бэкап, потом обновление. Миграции необратимы, и
# "откатимся, если что" без свежего дампа - это не план, а надежда. Образы
# нового выпуска скачиваются еще раньше бэкапа: не скачались - не меняется
# ничего.
set -eu

# git pull ниже переписывает и этот файл, а sh читает скрипт по ходу
# выполнения: после обновления он дочитал бы уже другой текст со старого места.
# Поэтому работаем из копии, а каталог панели передаем ей явно.
if [ -z "${SEKVYR_UPDATE_COPY:-}" ]; then
    _app="${SEKVYR_APP:-$(cd "$(dirname "$0")/.." 2>/dev/null && pwd || true)}"
    _copy="$(mktemp)"
    cp "$0" "$_copy"
    SEKVYR_UPDATE_COPY="$_copy" SEKVYR_APP="$_app" exec sh "$_copy" "$@"
fi
trap 'rm -f "$SEKVYR_UPDATE_COPY"' EXIT

# Язык вывода: SEKVYR_LANG из окружения или из .env панели, иначе русская
# локаль, иначе английский.
pick_lang() {
    L="${SEKVYR_LANG:-}"
    if [ -z "$L" ] && [ -n "${APP:-}" ] && [ -r "${APP:-}/.env" ]; then
        L="$(grep '^SEKVYR_LANG=' "$APP/.env" | tail -n 1 | cut -d= -f2- | tr -d "\"' \r")"
    fi
    case "$L" in
        ru|en) ;;
        *) case "${LC_ALL:-${LC_MESSAGES:-${LANG:-}}}" in ru*) L=ru ;; *) L=en ;; esac ;;
    esac
}
# msg "по-русски" "in English"
msg() { if [ "$L" = ru ]; then printf '%s\n' "$1"; else printf '%s\n' "$2"; fi; }
pick_lang

REF="${1:-}"
APP="${SEKVYR_APP:-}"
if [ -z "$APP" ]; then
    APP="$(cd "$(dirname "$0")/.." 2>/dev/null && pwd || true)"
fi
pick_lang
# Разбираем аргумент до всего остального: --help, ушедший в git checkout и в
# SEKVYR_IMAGE_TAG, сломал бы .env, причем уже после бэкапа.
case "$REF" in
    -h|--help)
        msg "Обновление панели на месте, с бэкапом перед миграциями:

  ops/update.sh            до последнего выпуска (или main при сборке)
  ops/update.sh v1.2.0     до метки" "Upgrade the panel in place, with a backup before the migrations:

  ops/update.sh            to the latest release (or main when building)
  ops/update.sh v1.2.0     to a tag"
        exit 0 ;;
    -*) msg "неизвестный ключ: $REF" "unknown option: $REF" >&2; exit 2 ;;
esac
[ -f "$APP/compose.yml" ] || { msg "не найдена установка панели: $APP" "panel installation not found: $APP" >&2; exit 1; }
cd "$APP"
pick_lang

# .env закрыт правами 0600, каталог панели и git принадлежат его владельцу
# (обычно root). Без доступа скрипт ошибался молча и посреди работы: не
# прочитав .env, он принимал панель на готовых образах за сборку из исходников,
# а git не мог перейти на новую версию уже после бэкапа.
if { [ -e .env ] && { [ ! -r .env ] || [ ! -w .env ]; }; } || [ ! -w . ]; then
    msg "✗ у $(id -un) нет доступа к $APP/.env или к каталогу панели: запустите скрипт от root (sudo $APP/ops/update.sh${REF:+ $REF})" \
        "✗ $(id -un) has no access to $APP/.env or the panel directory: run the script as root (sudo $APP/ops/update.sh${REF:+ $REF})" >&2
    exit 1
fi

if docker compose ps >/dev/null 2>&1; then DC="docker compose"
elif sudo -n docker compose ps >/dev/null 2>&1; then DC="sudo docker compose"
else msg "docker compose недоступен из-под $(id -un)" "docker compose is not available to $(id -un)" >&2; exit 1; fi

command -v python3 >/dev/null 2>&1 || {
    msg "Для проверки сетей перед обновлением установите python3." "Install python3 to check Docker networks before updating." >&2
    exit 1
}
NETWORK_CHECK=$(cat "$APP/ops/check_compose_networks.py") || exit 1
check_networks() {
    if [ "$DC" = "docker compose" ]; then
        SEKVYR_LANG="$L" python3 -c "$NETWORK_CHECK"
    else
        SEKVYR_LANG="$L" python3 -c "$NETWORK_CHECK" --sudo
    fi
}
check_networks || exit 1

# Каталог другого владельца git не читает, и дальше это выглядело бы как
# "изменены файлы" с советом git stash.
if ! GIT_ERROR="$(git rev-parse HEAD 2>&1 >/dev/null)"; then
    msg "✗ git не читает каталог панели:" "✗ git cannot read the panel directory:" >&2
    printf '%s\n' "$GIT_ERROR" >&2
    exit 1
fi
WAS="$(git rev-parse --short HEAD 2>/dev/null || echo '?')"

# Сборка из исходников после "update.sh vX.Y.Z" стоит на теге, а не на ветке, и
# git pull там не работает. Говорим об этом до бэкапа, а не после.
if ! grep -q '^COMPOSE_FILE=.*compose\.ghcr\.yml' .env 2>/dev/null && [ -z "$REF" ] \
    && ! git symbolic-ref -q HEAD >/dev/null 2>&1; then
    msg "✗ установка стоит на теге $(git describe --tags --match 'v[0-9]*' 2>/dev/null || echo '?'), а не на ветке: укажите выпуск явно, например ops/update.sh v1.2.0" \
        "✗ the installation is on tag $(git describe --tags --match 'v[0-9]*' 2>/dev/null || echo '?'), not on a branch: name the release, e.g. ops/update.sh v1.2.0" >&2
    exit 1
fi

GHCR=0
grep -q '^COMPOSE_FILE=.*compose\.ghcr\.yml' .env 2>/dev/null && GHCR=1

# Измененные файлы репозитория сорвали бы checkout и merge уже после бэкапа.
if ! git diff --quiet HEAD -- 2>/dev/null; then
    msg "✗ в каталоге панели изменены файлы из репозитория: $(git diff --name-only HEAD | head -n 3 | tr '\n' ' ')- уберите правки (git stash) и запустите снова" \
        "✗ files from the repository were changed in the panel directory: $(git diff --name-only HEAD | head -n 3 | tr '\n' ' ')- drop the edits (git stash) and run again" >&2
    exit 1
fi

# Обновления забираем до бэкапа: куда идем, надо знать раньше, чем что-то
# менять.
msg "→ забираю обновления" "→ fetching the update"
git fetch --tags --quiet
# Без аргумента в сборке из исходников дальше будет git pull: ветка без
# upstream или разошедшаяся с ним сорвала бы его уже после бэкапа.
if [ "$GHCR" = "0" ] && [ -z "$REF" ]; then
    if ! git rev-parse -q --verify '@{u}' >/dev/null 2>&1; then
        msg "✗ у ветки $(git symbolic-ref -q --short HEAD) нет upstream: укажите ветку или метку явно" \
            "✗ the branch $(git symbolic-ref -q --short HEAD) has no upstream: name a branch or a tag" >&2
        exit 1
    fi
    if ! git merge-base --is-ancestor HEAD '@{u}' 2>/dev/null \
        && ! git merge-base --is-ancestor '@{u}' HEAD 2>/dev/null; then
        msg "✗ ветка разошлась с upstream: сведите их вручную и запустите снова" \
            "✗ the branch has diverged from its upstream: reconcile them by hand and run again" >&2
        exit 1
    fi
fi
ASKED="$REF"
if [ "$GHCR" = "1" ]; then
    REF="${REF:-$(git tag -l 'v*' --sort=-v:refname | grep -E '^v[0-9]+[.][0-9]+[.][0-9]+$' | head -n 1)}"
    [ -n "$REF" ] || { msg "✗ в репозитории нет ни одного выпуска" "✗ the repository has no releases" >&2; exit 1; }
fi

# ver_lt A B: версия A раньше B (v1.2.3, v1.2.3-rc1). Пре-релиз раньше выпуска
# той же базы; sort -V сам ставил бы 1.1.0 раньше 1.1.0-rc1.
ver_lt() {
    _a="${1#v}"; _b="${2#v}"
    [ "$_a" = "$_b" ] && return 1
    _ab="${_a%%-*}"; _bb="${_b%%-*}"
    if [ "$_ab" = "$_bb" ]; then
        [ "$_a" = "$_ab" ] && return 1
        [ "$_b" = "$_bb" ] && return 0
        [ "$(printf '%s\n%s\n' "$_a" "$_b" | sort -V | head -n 1)" = "$_a" ]
        return
    fi
    [ "$(printf '%s\n%s\n' "$_ab" "$_bb" | sort -V | head -n 1)" = "$_ab" ]
}

# Назад код не уводим: миграции необратимы, и старый код на новой схеме базы
# не поднимается. Установка на пре-релизе (v1.1.0-rc1) новее последнего
# выпуска, и "обновление" без метки переводило ее на v1.0.x. Сравниваем и
# версии меток (выпуски бывают коммитами без общей истории, и предков у них
# нет), и историю - для веток.
if [ -n "$REF" ]; then
    # Ветку - по origin: локальная после fetch стоит там, где была.
    TAG_TARGET=""
    if [ "$GHCR" = "1" ]; then
        TAG_TARGET="$(git rev-parse -q --verify "refs/tags/$REF^{commit}" 2>/dev/null || true)"
    fi
    TARGET="$TAG_TARGET"
    if [ -z "$TARGET" ]; then
        TARGET="$(git rev-parse -q --verify "origin/$REF^{commit}" 2>/dev/null \
            || git rev-parse -q --verify "$REF^{commit}" 2>/dev/null || true)"
    fi
    [ -n "$TARGET" ] || { msg "✗ нет такой метки или ветки: $REF" "✗ no such tag or branch: $REF" >&2; exit 1; }
    CUR="$(git describe --tags --exact-match --match 'v[0-9]*' HEAD 2>/dev/null || true)"
    OLDER=""
    case "$REF" in
        v[0-9]*) [ -n "$CUR" ] && ver_lt "$REF" "$CUR" && OLDER=1 ;;
    esac
    # Локальная ветка впереди origin (свои коммиты на сервере): цель - она
    # сама, иначе "origin позади" выглядел бы откатом. Разошедшиеся локальная
    # и origin - отказ до бэкапа: fast-forward тут невозможен.
    if [ -z "$TAG_TARGET" ] && git show-ref -q --verify "refs/heads/$REF" && git show-ref -q --verify "refs/remotes/origin/$REF"; then
        if git merge-base --is-ancestor "refs/remotes/origin/$REF" "refs/heads/$REF" 2>/dev/null; then
            TARGET="$(git rev-parse "refs/heads/$REF")"
        elif ! git merge-base --is-ancestor "refs/heads/$REF" "refs/remotes/origin/$REF" 2>/dev/null; then
            msg "✗ ветка $REF разошлась с origin/$REF: сведите их вручную и запустите снова" \
                "✗ the branch $REF has diverged from origin/$REF: reconcile them by hand and run again" >&2
            exit 1
        fi
    fi
    # По истории - для всех: и метка, и ветка, оказавшиеся позади
    # установленного кода, увели бы его назад под уже переведенной базой.
    if [ "$TARGET" != "$(git rev-parse HEAD)" ] && git merge-base --is-ancestor "$TARGET" HEAD 2>/dev/null; then
        OLDER=1
    fi
    if [ -n "$OLDER" ]; then
        if [ -z "$ASKED" ]; then
            msg "✓ установка ($WAS) новее последнего выпуска $REF - обновлять нечего" \
                "✓ the installation ($WAS) is newer than the latest release $REF, nothing to update"
            exit 0
        fi
        msg "✗ $REF старше установленной версии ($WAS): код назад не переводится, база уже на новой схеме." \
            "✗ $REF is older than the installed version ($WAS): the code is not moved back, the database is already on the new schema." >&2
        msg "  Вернуть прежнее состояние целиком: ops/restore.sh с бэкапом, снятым до обновления." \
            "  To return to the previous state entirely: ops/restore.sh with the backup taken before the update." >&2
        exit 1
    fi
fi

# compose с меткой образов не из .env: переменная окружения перебивает .env.
# sudo окружение сбрасывает, поэтому под ним метка передается через env.
dc_tag() {
    _tag="$1"; shift
    if [ "$DC" = "docker compose" ]; then
        SEKVYR_IMAGE_TAG="$_tag" docker compose "$@"
    else
        sudo env SEKVYR_IMAGE_TAG="$_tag" docker compose "$@"
    fi
}

panel_image_config() {
    # config --images включает зависимости, в том числе отдельно закрепленную БД.
    { dc_tag "$1" config backend frontend && printf '\n# compose-config-complete\n'; } | awk '
        /^services:$/ { services = 1; next }
        /^[^ ]/ { services = 0 }
        services && /^  [^ ]/ { service = $1 }
        services && service == "backend:" && /^    image: / { backend = $2 }
        services && service == "frontend:" && /^    image: / { frontend = $2 }
        /^# compose-config-complete$/ { complete = 1 }
        END {
            if (!complete || backend == "" || frontend == "") exit 1
            print backend
            print frontend
        }
    '
}

# Образы новой версии берем до бэкапа и до checkout. Раньше их скачивал up,
# когда код уже стоял на новой метке, а в .env был новый SEKVYR_IMAGE_TAG:
# без доступа к ghcr.io или с выпуском, образы которого еще не опубликованы, обновление
# обрывалось на полпути, и следующий же docker compose up искал образы,
# которых нет. Теперь такой сбой не меняет ничего.
OLD_TAG=""
NEW_TAG=""
if [ "$GHCR" = "1" ]; then
    OLD_TAG="$(grep -m1 '^SEKVYR_IMAGE_TAG=' .env | cut -d= -f2-)"
    NEW_TAG="${REF#v}"
    # Переопределение image в Compose может сохранить старый digest при смене тега.
    if ! panel_images="$(panel_image_config "$NEW_TAG")"; then
        msg "✗ не удалось определить оба образа панели в конфигурации Compose." \
            "✗ both panel images must be present in the Compose configuration." >&2
        exit 1
    fi
    case "$panel_images" in
        *@*)
            msg "✗ образы панели закреплены по дайджесту. Используйте порядок обновления из docs/panel-rc.md." \
                "✗ panel images are pinned by digest. Follow the upgrade procedure in docs/panel-rc.md." >&2
            exit 1 ;;
    esac
    if ! printf '%s\n' "$panel_images" | awk -v suffix=":$NEW_TAG" '
        substr($0, length($0) - length(suffix) + 1) != suffix { exit 1 }
    '; then
        msg "✗ тег в конфигурации образов панели не совпадает с $NEW_TAG." \
            "✗ the configured panel images do not use the requested tag $NEW_TAG." >&2
        exit 1
    fi
    msg "→ беру образы $REF" "→ pulling the $REF images"
    if ! dc_tag "$NEW_TAG" pull backend frontend; then
        msg "✗ образы $REF не скачались. Ничего не изменено: панель работает на прежней версии ($WAS)." \
            "✗ the $REF images could not be pulled. Nothing was changed: the panel runs the previous version ($WAS)." >&2
        msg "  Проверьте, что сервер достает до ghcr.io. Образы выпуска появляются там не вместе с меткой, а после проверки и публикации выпуска (docs/panel-rc.md)." \
            "  Check that the server reaches ghcr.io. The release images appear there not with the tag but once the release is reviewed and published (docs/panel-rc.md)." >&2
        exit 1
    fi
fi

msg "→ бэкап перед обновлением" "→ backup before the update"
[ -x ops/backup.sh ] || {
    msg "  ops/backup.sh не найден — обновление отменено" "  ops/backup.sh not found, the update is cancelled" >&2
    exit 1
}
# 75 - идет другой бэкап (ночной по расписанию). Ждем его и делаем свой:
# миграциям нужен дамп, снятый прямо перед ними.
# Путь к снятому файлу backup.sh пишет в BACKUP_RESULT: он нужен в подсказке
# об откате, если новая версия не поднимется.
BACKUP_RESULT="$(mktemp)"
trap 'rm -f "$SEKVYR_UPDATE_COPY" "$BACKUP_RESULT"' EXIT
tries=0
while :; do
    rc=0
    SEKVYR_APP="$APP" SEKVYR_BACKUP_RESULT="$BACKUP_RESULT" ops/backup.sh || rc=$?
    [ "$rc" = "0" ] && break
    # 74 - бэкап снят и лежит здесь, не уехала только копия на другую машину.
    # Для отката он годится, и чужая недоступная машина обновление не держит.
    if [ "$rc" = "74" ]; then
        msg "  ВНИМАНИЕ: бэкап снят, но копия на другую машину не уехала (причина выше). Продолжаю обновление." \
            "  WARNING: the backup was taken, but its copy did not reach the other machine (see above). Continuing the update." >&2
        break
    fi
    if [ "$rc" = "75" ] && [ $tries -lt 60 ]; then
        [ $tries = 0 ] && msg "  идет другой бэкап, жду его окончания" "  another backup is running, waiting for it to finish"
        tries=$((tries + 1))
        sleep 10
        continue
    fi
    msg "✗ бэкап не сделан — обновление отменено" "✗ the backup failed, the update is cancelled" >&2
    exit 1
done
# backup.sh прежней версии файла не называет: тогда подсказка говорит общими словами.
BACKUP_FILE="$(head -n 1 "$BACKUP_RESULT" 2>/dev/null || true)"

# Откуда уходим - в файл рядом с .env: если новая версия не поднимется, скрипт
# запускают еще раз, а к тому времени и код, и .env уже новые, и назвать
# прежнюю версию без записи нечем. Запись прошлой неудачной попытки остается,
# пока код стоит там, куда она его привела: её бэкап снят до миграций, а
# сегодняшний может быть уже после них. Удачное обновление запись убирает, а
# если панель с тех пор починили руками и она отвечает, запись не в счет:
# откат к давнему бэкапу стер бы все, что сделано после него.
# Мимо прокси: compose передает в контейнеры прокси из ~/.docker/config.json, и
# запрос к localhost уходил бы туда.
panel_answers() {
    $DC exec -T backend python -c \
        "import urllib.request as r; r.build_opener(r.ProxyHandler({})).open('http://localhost:8000/api/health', timeout=3)" \
        </dev/null >/dev/null 2>&1
}
container() { $DC ps -q backend 2>/dev/null </dev/null || true; }
# Запуск, оборванный до подъема новой версии, оставляет отвечать прежний
# контейнер: это не починка руками, и запись нужна.
interrupted() {
    [ -n "$(undo_field container)" ] && [ "$(container)" = "$(undo_field container)" ]
}
UNDO="$APP/.update-undo"
undo_field() { sed -n "s/^$1=//p" "$UNDO" 2>/dev/null | head -n 1; }
FROM="$WAS"
FROM_TAG="$OLD_TAG"
CONTAINER="$(container)"
LATER_BACKUP=""
RETRY=0
HERE="$(git rev-parse HEAD)"
if [ -f "$UNDO" ] && [ ! -L "$UNDO" ] && { [ "$(undo_field to)" = "$HERE" ] || [ "$(undo_field next)" = "$HERE" ]; } \
    && [ -n "$(undo_field from)" ] && { ! panel_answers || interrupted; }; then
    RETRY=1
    FROM="$(undo_field from)"
    FROM_TAG="$(undo_field tag)"
    CONTAINER="$(undo_field container)"
    # Прежняя версия еще отвечает - миграций не было, и сегодняшний бэкап
    # полнее. Иначе нужен снятый до них, но панель могла с тех пор поработать.
    if ! panel_answers; then
        LATER_BACKUP="$BACKUP_FILE"
        BACKUP_FILE="$(undo_field backup)"
    fi
fi
# keep_undo КОММИТ [КУДА]. Первый раз - до смены кода: после обрыва между сменой
# кода и подъемом повтор иначе назвал бы прежней уже новую версию. Второй коммит
# в записи - тот, куда идем: если код вернулся назад, запись к нему не относится.
keep_undo() {
    rm -f "$UNDO"
    (umask 077 && printf 'from=%s\ntag=%s\nbackup=%s\nto=%s\nnext=%s\ncontainer=%s\n' \
        "$FROM" "$FROM_TAG" "$BACKUP_FILE" "$1" "${2:-}" "$CONTAINER" > "$UNDO") || true
}

# Миграции могли уже пройти: прежний код на новой схеме не поднимется, и
# откат - это код, метка образов и база вместе. Сначала код и метка, потом
# restore.sh: он перезапускает бэкенд, и новый перевел бы базу снова. Прежний
# бэкенд на новой схеме падает по кругу, и restore.sh прежнего выпуска мог
# зайти в него посреди перезапуска, поэтому его останавливаем.
undo_hint() {
    [ "$SAME" != "1" ] || [ "$RETRY" = "1" ] || return 0
    if [ "$GHCR" = "1" ]; then
        msg "  В .env уже новая метка образов: SEKVYR_IMAGE_TAG=$NEW_TAG (была ${FROM_TAG:-latest})." \
            "  .env already has the new image tag: SEKVYR_IMAGE_TAG=$NEW_TAG (it was ${FROM_TAG:-latest})." >&2
        UNDO_RU="git checkout --detach $FROM, SEKVYR_IMAGE_TAG=${FROM_TAG:-latest} в .env, $DC up -d, $DC stop backend"
        UNDO_EN="git checkout --detach $FROM, SEKVYR_IMAGE_TAG=${FROM_TAG:-latest} in .env, $DC up -d, $DC stop backend"
    else
        UNDO_RU="git checkout $FROM, $DC up -d --build, $DC stop backend"
        UNDO_EN="git checkout $FROM, $DC up -d --build, $DC stop backend"
    fi
    if [ -n "$BACKUP_FILE" ]; then
        msg "  Вернуть прежнее состояние целиком: $UNDO_RU, затем ops/restore.sh $BACKUP_FILE (бэкап, снятый перед обновлением)." \
            "  To return to the previous state entirely: $UNDO_EN, then ops/restore.sh $BACKUP_FILE (the backup taken before the update)." >&2
        [ -z "$LATER_BACKUP" ] ||
            msg "  Этот бэкап снят перед первой попыткой. Если панель после нее работала, сделанное с тех пор есть только в $LATER_BACKUP, а он подходит к новой версии, не к прежней." \
                "  That backup was taken before the first attempt. If the panel worked after it, what was done since is only in $LATER_BACKUP, and that one fits the new version, not the previous one." >&2
    else
        msg "  Вернуть прежнее состояние целиком: $UNDO_RU, затем ops/restore.sh с бэкапом, снятым перед обновлением (самый свежий в каталоге бэкапов)." \
            "  To return to the previous state entirely: $UNDO_EN, then ops/restore.sh with the backup taken before the update (the newest one in the backup directory)." >&2
    fi
}

# git, остановленный посередине (кончилось место), оставляет часть файлов новой
# версии. Следующий запуск отказывал уже из-за них, а git stash новые файлы не
# убирает. Прежний код возвращаем сами: правок в нем нет, проверено выше.
move_code() {
    _to="$1"; shift
    _new="$(git diff --no-renames --name-only --diff-filter=A HEAD "$_to" | while IFS= read -r f; do
        [ -e "$f" ] || [ -L "$f" ] || printf '%s\n' "$f"
    done)"
    "$@" && return 0
    printf '%s\n' "$_new" | while IFS= read -r f; do [ -z "$f" ] || rm -f -- "$f"; done
    if git checkout --quiet -f HEAD; then
        [ "$RETRY" = "1" ] || rm -f "$UNDO"
        msg "✗ код новой версии не лег в каталог панели, причина выше. Вернул прежний, .env и контейнеры не изменены." \
            "✗ the code of the new version could not be written to the panel directory, the reason is above. Restored the previous code; .env and containers were not changed." >&2
    else
        msg "✗ код новой версии не лег в каталог панели, и прежний вернулся не весь. Контейнеры не изменены. Устраните причину выше и выполните git checkout -f HEAD" \
            "✗ the code of the new version could not be written to the panel directory, and the previous code is not fully back. Containers were not changed. Fix the reason above and run git checkout -f HEAD" >&2
    fi
    exit 1
}

NEXT="${TARGET:-}"
[ -n "$REF" ] || NEXT="$(git rev-parse -q --verify '@{u}^{commit}' 2>/dev/null || true)"
if [ -n "$NEXT" ] && { [ "$NEXT" != "$HERE" ] || [ "$OLD_TAG" != "$NEW_TAG" ] || [ "$RETRY" = "1" ]; }; then
    if [ "$RETRY" = "1" ]; then keep_undo "$HERE" "$NEXT"; else keep_undo "" "$NEXT"; fi
fi
if [ "$GHCR" = "1" ]; then
    PREVIOUS_COMMIT="$(git rev-parse HEAD)"
    PREVIOUS_BRANCH="$(git symbolic-ref -q --short HEAD || true)"
    move_code "$TARGET" git checkout --quiet --detach "$TARGET"
    # A release can change a Compose file that was used for the preflight.
    # Keep the old checkout and .env if this would start an unverified pair.
    PROBLEM=""
    if ! check_networks; then
        PROBLEM=networks
    elif ! checkout_images="$(panel_image_config "$NEW_TAG")" || [ "$checkout_images" != "$panel_images" ]; then
        PROBLEM=images
    fi
    if [ -n "$PROBLEM" ]; then
        if [ -n "$PREVIOUS_BRANCH" ]; then
            git checkout --quiet "$PREVIOUS_BRANCH"
        else
            git checkout --quiet --detach "$PREVIOUS_COMMIT"
        fi
        [ "$RETRY" = "1" ] || rm -f "$UNDO"
        if [ "$PROBLEM" = networks ]; then
            msg "Конфигурация сети нового выпуска небезопасна. Вернул прежний checkout." \
                "The new release has an unsafe network configuration. Restored the previous checkout." >&2
        else
            msg "✗ метка меняет образы в Compose. Вернул прежний checkout, .env и контейнеры не изменены." \
                "✗ the release changes the Compose image references. Restored the previous checkout; .env and containers were not changed." >&2
        fi
        exit 1
    fi
    if grep -q '^SEKVYR_IMAGE_TAG=' .env; then
        sed -i "s|^SEKVYR_IMAGE_TAG=.*|SEKVYR_IMAGE_TAG=${REF#v}|" .env
    else
        printf 'SEKVYR_IMAGE_TAG=%s\n' "${REF#v}" >> .env
    fi
elif [ -n "$REF" ]; then
    move_code "$TARGET" git checkout --quiet "$REF"
    # Ветка: подтянуть до origin, иначе "update.sh main" оставлял отставшую
    # локальную main как есть. Без pull: у ветки без upstream он падал уже
    # после бэкапа.
    if git symbolic-ref -q HEAD >/dev/null 2>&1 \
        && git show-ref -q --verify "refs/remotes/origin/$REF"; then
        git merge --ff-only --quiet "origin/$REF"
    fi
else
    move_code '@{u}' git pull --ff-only --quiet
fi
NOW="$(git rev-parse --short HEAD)"
# Та же версия - это и тот же код, и та же метка образов: на готовых образах
# код мог уже стоять на выпуске, а .env отставать.
SAME=0
[ "$WAS" = "$NOW" ] && [ "$OLD_TAG" = "$NEW_TAG" ] && SAME=1
if [ "$SAME" != "1" ] || [ "$RETRY" = "1" ]; then keep_undo "$(git rev-parse HEAD)"; fi
[ "$SAME" = "1" ] && msg "  версия та же ($NOW)" "  same version ($NOW)"

# Без COMPOSE_FILE compose берет один compose.yml. Если панель стоит за caddy
# (оверлей compose.caddy.yml), такое обновление пересоздало бы фронтенд без
# меток и сети caddy, и панель пропала бы снаружи. Ручная установка эту строку
# не пишет, поэтому смотрим на работающий фронтенд и дописываем ее сами.
if ! grep -q '^COMPOSE_FILE=' .env 2>/dev/null && [ -f compose.caddy.yml ]; then
    FRONT="$($DC ps -q frontend 2>/dev/null || true)"
    if [ -n "$FRONT" ] && ${DC% compose} inspect --format '{{index .Config.Labels "caddy"}}' "$FRONT" 2>/dev/null | grep -q .; then
        if [ -w .env ]; then
            printf 'COMPOSE_FILE=compose.yml:compose.caddy.yml\n' >> .env
            msg "  панель стоит за caddy, а в .env не было COMPOSE_FILE - дописал" \
                "  the panel is behind caddy and .env had no COMPOSE_FILE: added it"
        else
            msg "✗ панель стоит за caddy, а в .env нет строки COMPOSE_FILE=compose.yml:compose.caddy.yml." \
                "✗ the panel is behind caddy, but .env has no COMPOSE_FILE=compose.yml:compose.caddy.yml line." >&2
            msg "  Без нее обновление снимет панель с caddy. Допишите ее и запустите снова." \
                "  Without it the update would take the panel off caddy. Add it and run again." >&2
            exit 1
        fi
    fi
fi

check_networks || { undo_hint; exit 1; }
if [ "$GHCR" = "1" ]; then
    msg "→ поднимаю $REF" "→ starting $REF"
    set -- dc_tag "$NEW_TAG" up -d --pull missing
else
    msg "→ собираю и поднимаю" "→ building and starting"
    # shellcheck disable=SC2086 # "sudo docker compose" - это три слова
    set -- $DC up -d --build
fi
if ! "$@"; then
    msg "✗ новая версия не запустилась, причина выше. Когда она устранена, запустите обновление еще раз." \
        "✗ the new version did not start, the reason is above. Once it is fixed, run the update again." >&2
    undo_hint
    exit 1
fi
# Обновление, прерванное на пересоздании, оставляет рядом старый контейнер и
# новый, еще не запущенный. Compose v5 тогда убирает старый, а новый только
# оставляет созданным, и панель лежала до следующего запуска.
if [ -n "$($DC ps -a --status created -q 2>/dev/null </dev/null || true)" ]; then
    if [ "$GHCR" = "1" ]; then dc_tag "$NEW_TAG" up -d --pull missing; else $DC up -d; fi || true
fi

msg "→ жду ответа панели" "→ waiting for the panel to answer"
i=0
while [ $i -lt 90 ]; do
    if panel_answers; then
        echo ""
        $DC exec -T backend python -c \
            "import urllib.request as r; print(r.build_opener(r.ProxyHandler({})).open('http://localhost:8000/api/health', timeout=3).read().decode())" \
            </dev/null
        rm -f "$UNDO"
        if [ "$SAME" = "1" ]; then
            msg "✓ версия прежняя ($NOW), панель отвечает" "✓ the version is unchanged ($NOW), the panel answers"
        elif [ "$WAS" = "$NOW" ]; then
            msg "✓ образы приведены к $REF (были ${OLD_TAG:-latest})" "✓ the images now match $REF (they were ${OLD_TAG:-latest})"
        else
            msg "✓ обновлено: $WAS → $NOW" "✓ updated: $WAS → $NOW"
        fi
        exit 0
    fi
    i=$((i + 1))
    sleep 2
done

msg "✗ панель не ответила за три минуты. Журнал: $DC logs --tail=80 backend" \
    "✗ the panel did not answer within three minutes. Log: $DC logs --tail=80 backend" >&2
undo_hint
exit 1
