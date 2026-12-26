#!/bin/sh
# Sekvyr: бэкап базы - дамп, шифрование, ротация, отметка для панели.
#
# Что важно понимать про этот бэкап. В базе лежит шифротекст: без корневого
# ключа из дампа не достать ни одного значения. Значит бэкап нужно хранить
# ОТДЕЛЬНО от корневого ключа (и от долей), а восстановление - это всегда две
# части: дамп плюс ключ. Дамп при этом все равно шифруется своим паролем: в нем
# хеши паролей людей, ключи машин и вся структура хранилища.
#
# Расписание запускает скрипт прямо из каталога панели: установку он находит по
# своему месту, а обновление панели обновляет и его. quickstart ставит так:
#   echo '17 3 * * * root /opt/sekvyr/ops/backup.sh' > /etc/cron.d/sekvyr-backup
#   chmod 644 /etc/cron.d/sekvyr-backup
#
# Настройки - строками в .env панели или переменными окружения:
#   SEKVYR_BACKUP_DIR      куда складывать (по умолчанию <установка>/backups)
#   SEKVYR_BACKUP_KEEP     сколько файлов держать (по умолчанию 14)
#   SEKVYR_BACKUP_OFFSITE  "user@host:/path" - куда отправлять копию (rsync)
#   SEKVYR_APP             каталог панели, если скрипт лежит не в ней
#
# Пароль шифрования лежит в <установка>/secret/backup.pass. Если файла нет,
# скрипт создает его сам: пароль нужно сохранить там же, где доли
# корневого ключа. Без него бэкап не открыть - ни вам, ни кому-либо еще.
#
# Код возврата: 0 - бэкап снят (и копия отправлена, если она настроена),
# 74 - снят, но копия не уехала, 75 - уже идет другой бэкап, 1 - не снят.
set -eu
# Все, что скрипт создает сам (.part дампа, файлы ошибок, каталог бэкапов),
# закрыто с рождения. Под umask cron (022) файл дампа до chmod 600 в конце
# был читаем всем на хосте, пока писался. Отметку для панели write_host_state
# пишет со своей маской.
umask 077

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

APP="${SEKVYR_APP:-}"
if [ -z "$APP" ]; then
    APP="$(cd "$(dirname "$0")/.." 2>/dev/null && pwd || true)"
fi
[ -f "$APP/compose.yml" ] || { msg "не найдена установка панели: $APP" "panel installation not found: $APP" >&2; exit 1; }
HOST_IO="$(dirname "$0")/host-io.sh"
[ -r "$HOST_IO" ] || HOST_IO="$APP/ops/host-io.sh"
. "$HOST_IO"

pick_lang

# .env закрыт правами 0600, каталог secret тоже читает только владелец (обычно
# root). Без доступа скрипт молча брал настройки по умолчанию (и копия на
# другую машину выключалась), а пароль шифрования, которого не видно,
# принимал за отсутствующий и пытался завести новый. Оповещения нет: это
# ошибка запуска, а не провал бэкапа.
if { [ -e "$APP/.env" ] && [ ! -r "$APP/.env" ]; } \
    || { [ -d "$APP/secret" ] && [ ! -x "$APP/secret" ]; }; then
    msg "✗ у $(id -un) нет доступа к $APP/.env или $APP/secret: запустите скрипт от root (sudo $APP/ops/backup.sh)" \
        "✗ $(id -un) has no access to $APP/.env or $APP/secret: run the script as root (sudo $APP/ops/backup.sh)" >&2
    exit 1
fi

DEST="$(setting SEKVYR_BACKUP_DIR "$APP/backups")"
KEEP="$(setting SEKVYR_BACKUP_KEEP 14)"
OFFSITE="$(setting SEKVYR_BACKUP_OFFSITE "")"
PASS_FILE="$APP/secret/backup.pass"
STATE="$APP/data/backup.json"
STAMP="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
# Время в имени не единственное: у всех панелей одно расписание, и с общим
# каталогом на принимающей машине одна молча затирала копии другой.
NAME="sekvyr-$(date -u +%Y%m%d-%H%M%S)-$(hostname | tr -cd 'A-Za-z0-9.-' | cut -c1-40)-$(od -An -N3 -tx1 /dev/urandom | tr -d ' \n').sql.sealed"

cd "$APP"

# --- отметка и оповещение --------------------------------------------------
# Оповещать умеем сами, реквизиты берем из пульса панели: если бэкап сломался,
# а панель жива, сообщение уйдет по её же каналу. Если мертва и она - тем более
# нужен независимый путь.
HB="$APP/data/heartbeat"

notify() {
    _heartbeat=$(read_host_state "$HB") || return 0
    send_host_alert "$_heartbeat" "$1" || true
}

mark() {
    # Отметку панель читает и показывает в разделе "Обслуживание". Пишем её и
    # при удаче, и при провале: "бэкап не удался" надо видеть так же ясно, как
    # "бэкапа нет вообще". Текст ошибки экранируется: сообщение docker с
    # кавычками ломало JSON, и панель вместо причины писала "отметка не
    # читается".
    _detail="$(printf '%s' "$4" | tr '\n\r\t' '   ' | sed 's/\\/\\\\/g; s/"/\\"/g')"
    # Каталог data общий с панелью: если его создаем мы, то с прежними правами.
    (umask 022 && mkdir -p "$(dirname "$STATE")")
    printf '{"at": "%s", "ok": %s, "file": "%s", "size": %s, "detail": "%s"}\n' \
        "$STAMP" "$1" "$2" "$3" "$_detail" | write_host_state "$STATE" 022
}

fail() {
    echo "✗ $1" >&2
    # Сначала оповещение: если отметку записать не выйдет (кончилось место -
    # частая причина провала бэкапа), о провале все равно узнают.
    notify "$(msg "🔥 Sekvyr: бэкап не сделан — $1" "🔥 Sekvyr: the backup failed: $1")"
    mark false "$NAME" 0 "$1" || true
    exit 1
}

# Docker бывает доступен только под sudo - не угадываем, а проверяем.
if docker compose ps >/dev/null 2>&1; then DC="docker compose"
elif sudo -n docker compose ps >/dev/null 2>&1; then DC="sudo docker compose"
else fail "$(msg "docker compose недоступен из-под $(id -un)" "docker compose is not available to $(id -un)")"; fi

# Два бэкапа разом (cron и ручной запуск) писали в одни и те же файлы ошибок
# и могли оставить испорченный файл с отметкой "ok". Второй выходит с кодом 75
# (EX_TEMPFAIL), а не 0: update.sh по нулю считал, что свежий бэкап есть, и
# шел в миграции без него.
# Каталог, куда нельзя писать (смонтированный диск отвалился, права), - это
# провал с оповещением, а не молчаливый выход по set -e.
mkdir -p "$DEST" 2>/dev/null && [ -w "$DEST" ] ||
    fail "$(msg "в каталог бэкапов нельзя писать: $DEST" "the backup directory is not writable: $DEST")"
if command -v flock >/dev/null 2>&1; then
    exec 9>"$DEST/.backup.lock"
    if ! flock -n 9; then
        msg "бэкап уже идет, этот запуск пропущен" "a backup is already running, this run is skipped" >&2
        exit 75
    fi
    # Недописанный файл от прерванного запуска: ротация его не видит. Под
    # блокировкой чужой работающий бэкап сюда не попадет.
    rm -f "$DEST"/sekvyr-*.sql.sealed.part
fi

# --- пароль ----------------------------------------------------------------
if ! regular_or_absent "$PASS_FILE"; then
    fail "$(msg 'файл пароля бэкапов должен быть обычным файлом' 'the backup password file must be a regular file')"
fi
if [ ! -s "$PASS_FILE" ]; then
    if ! backup_password="$(openssl rand -base64 33)" || [ -z "$backup_password" ]; then
        fail "$(msg 'не удалось создать пароль бэкапов' 'could not generate the backup password')"
    fi
    if ! (
        umask 077
        # Apply ownership while the file is still private to the host. The
        # container can replace entries in the mounted secret directory.
        tmp="$(mktemp -d "${TMPDIR:-/tmp}/sekvyr-backup-pass.XXXXXXXXXX")" || exit 1
        trap 'rm -f "$tmp/password"; rmdir "$tmp"' EXIT
        mkdir -p "$APP/secret" && printf '%s' "$backup_password" > "$tmp/password" || exit 1
        chown 10001:10001 "$tmp/password" 2>/dev/null || true
        # mv сохраняет метку SELinux из /tmp, и контейнер пароль не прочел бы.
        chcon --reference="$APP/secret" "$tmp/password" 2>/dev/null || true
        mv -fT -- "$tmp/password" "$PASS_FILE"
    ); then
        fail "$(msg 'не удалось сохранить пароль бэкапов' 'could not save the backup password')"
    fi
    unset backup_password
    echo "════════════════════════════════════════════════════════"
    msg "  Создан пароль шифрования бэкапов: $PASS_FILE" "  Created the backup encryption password: $PASS_FILE"
    msg "  СОХРАНИТЕ его там же, где доли корневого ключа." "  SAVE it where you keep the root key shares."
    msg "  Без него ни один бэкап не открыть." "  Without it no backup can be opened."
    echo "════════════════════════════════════════════════════════"
    # Из cron также отправляем путь к файлу, чтобы пароль сохранили отдельно.
    notify "$(msg "🔑 Sekvyr: создан новый пароль бэкапов, он в $PASS_FILE на сервере. Сохраните его там же, где доли ключа: без него бэкапы не открыть" \
        "🔑 Sekvyr: a new backup password was created, it is in $PASS_FILE on the server. Store it with the key shares: backups cannot be opened without it")"
fi

# --- дамп ------------------------------------------------------------------
DB_USER="$(setting SEKVYR_DB_USER sekvyr)"
DB_NAME="$(setting SEKVYR_DB_NAME sekvyr)"

# Дамп шифруется на лету: открытый файл не должен лежать на диске даже секунду.
# Шифрует python напрямую, мимо entrypoint образа: тот пишет в stdout (строка
# попала бы в начало файла бэкапа) и сбрасывает права до uid 10001, которому
# пароль, созданный не им, может быть не прочесть.
# Пароль передается файлом внутри контейнера, а не аргументом: командная строка
# видна в `ps` любому процессу на хосте.
# Код возврата pg_dump сохраняется отдельно: в sh у конвейера код последней
# команды, и дамп, оборвавшийся на середине (перезапуск базы, битая таблица),
# аккуратно запечатывался и считался удачным. Через KEEP таких ночей ротация
# стерла бы последний полный бэкап.
set +e
rm -f "$DEST/.pg_dump.rc"
{
    $DC exec -T db pg_dump -U "$DB_USER" -d "$DB_NAME" --clean --if-exists \
        2>"$DEST/.pg_dump.err"
    echo $? > "$DEST/.pg_dump.rc"
} | panel_python -m app.cli seal \
        --password-file /secret/backup.pass --note "$(hostname)" \
        > "$DEST/$NAME.part" 2>"$DEST/.seal.err"
STATUS=$?
DUMP_RC="$(cat "$DEST/.pg_dump.rc" 2>/dev/null || echo 1)"
set -e
if [ "$STATUS" != "0" ] || [ "$DUMP_RC" != "0" ]; then
    # Место меряем до уборки. Тексты ошибок пишутся на тот же диск, и на полном
    # они пустые: причиной тогда назовем его, а не пустую строку.
    free="$(df -Pk "$DEST" 2>/dev/null | awk 'NR==2 {print $4}')"
    why="$(cat "$DEST/.pg_dump.err" "$DEST/.seal.err" 2>/dev/null | tail -c 300 | tr '\n' ' ')"
    rm -f "$DEST/$NAME.part" "$DEST/.pg_dump.rc"
    if [ "${free:-999999}" -lt 10240 ]; then
        why="$(msg "на диске с $DEST кончилось место (свободно ${free} КБ)" "no space left on the disk of $DEST (${free} KB free)")${why:+: $why}"
    fi
    fail "${why:-$(msg "дамп оборвался, причина не записана" "the dump broke off, no reason was recorded")}"
fi
rm -f "$DEST/.pg_dump.rc"

SIZE=$(wc -c < "$DEST/$NAME.part" | tr -d ' ')
# Пустой или подозрительно короткий файл - это провал, который иначе заметят
# через месяц. Заголовок один занимает около трехсот байт.
[ "$SIZE" -gt 4096 ] || fail "$(msg "дамп получился слишком маленьким ($SIZE байт)" "the dump is too small ($SIZE bytes)")"
mv "$DEST/$NAME.part" "$DEST/$NAME"
chmod 600 "$DEST/$NAME"
rm -f "$DEST/.pg_dump.err" "$DEST/.seal.err"

# --- ротация ---------------------------------------------------------------
# Хранятся последние KEEP файлов: место кончается тихо, и первым от этого
# страдает как раз бэкап.
# KEEP=0 или не число - хранить все: "0" читается как "без предела", а
# tail -n +1 стер бы и только что сделанный файл. Ведущие нули убираем: "00"
# не совпадало с "0" и стирало все бэкапы, включая сегодняшний.
case "$KEEP" in
    ''|*[!0-9]*) ;;
    *) KEEP="$(printf '%s' "$KEEP" | sed 's/^0*//')" ;;
esac
case "$KEEP" in
    '') ;;
    *[!0-9]*)
        msg "SEKVYR_BACKUP_KEEP=$KEEP - не число, храню все бэкапы" \
            "SEKVYR_BACKUP_KEEP=$KEEP is not a number, keeping all backups" >&2 ;;
    *)
        # Только что снятый бэкап не трогаем никогда: если часы ушли назад
        # (сброс RTC, ВМ из снимка), у прежних файлов время в будущем, и
        # свежий оказывался последним по списку - ротация стирала его сразу,
        # а отметка говорила "ок".
        # И тот, которым возвращаются с неудачного обновления: update.sh назвал
        # его в подсказке, а повторы снимают новые, уже после миграций.
        undo="$(sed -n 's/^backup=//p' "$APP/.update-undo" 2>/dev/null | head -n 1)"
        ls -1t "$DEST"/sekvyr-*.sql.sealed 2>/dev/null | grep -vxF "$DEST/$NAME" \
            | grep -vxF "${undo:-$DEST/$NAME}" \
            | tail -n +"$KEEP" | while read -r old; do
            rm -f "$old"
        done ;;
esac

# update.sh спрашивает, какой файл снят: его имя нужно в подсказке об откате.
# Говорим до отправки копии: файл уже готов, даже если копия не уедет.
if [ -n "${SEKVYR_BACKUP_RESULT:-}" ]; then
    printf '%s\n' "$DEST/$NAME" > "$SEKVYR_BACKUP_RESULT" || true
fi

# --- офсайт ----------------------------------------------------------------
# Копия на другой машине: пожар, шифровальщик и "удалили не тот сервер" бьют по
# всему хосту сразу, и бэкап рядом с базой от них не спасает.
if [ -n "$OFFSITE" ]; then
    # BatchMode: в cron спросить пароль или подтвердить ключ хоста некому, и
    # ssh должен сразу сказать, чего не хватает. Первая строка ошибки идет в
    # сообщение: "Host key verification failed" или "Permission denied" сразу
    # говорят, что чинить, а голое "не уехала" заставляет гадать.
    #
    # Уходят все бэкапы, что лежат здесь, а не только сегодняшний: rsync
    # пропускает те, что уже на месте, а ночь, когда копия не уехала (сеть,
    # выключенная машина), досылается следующей. Удалять на той стороне скрипт
    # не умеет нарочно: захваченный сервер не должен уметь стереть и копии.
    # Ротация там - дело принимающей машины.
    if ! rsync -a --timeout=120 -e "ssh -o BatchMode=yes -o ConnectTimeout=20" \
            "$DEST"/sekvyr-*.sql.sealed "$OFFSITE/" >/dev/null 2>"$DEST/.rsync.err"; then
        why="$(head -n 1 "$DEST/.rsync.err" | cut -c1-200)"
        rm -f "$DEST/.rsync.err"
        why="$(msg "копия не уехала на $OFFSITE: $why" "the copy did not reach $OFFSITE: $why")"
        echo "✗ $why" >&2
        notify "$(msg "🔥 Sekvyr: бэкап снят, но $why" "🔥 Sekvyr: the backup was taken, but $why")"
        mark false "$NAME" "$SIZE" "$why" || true
        msg "  Сам бэкап готов: $DEST/$NAME ($SIZE байт)" "  The backup itself is ready: $DEST/$NAME ($SIZE bytes)" >&2
        # 74 (EX_IOERR), а не 1: бэкап есть, нет только копии. Обновление по
        # этому коду предупреждает и продолжает, недоступная чужая машина не
        # должна его запрещать.
        exit 74
    fi
    rm -f "$DEST/.rsync.err"
fi

mark true "$NAME" "$SIZE" ""
msg "✓ $DEST/$NAME ($SIZE байт)" "✓ $DEST/$NAME ($SIZE bytes)"
