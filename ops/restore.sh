#!/bin/sh
# Sekvyr: восстановление базы из бэкапа.
#
#   ops/restore.sh backups/sekvyr-20260908-031700.sql.sealed
#
# Что этот скрипт НЕ восстанавливает: корневой ключ. Его в бэкапе нет и быть не
# должно - иначе дамп и ключ ездят вместе, и шифрование базы становится
# украшением. После восстановления панель поднимется запертой и попросит доли
# (или ключ из вашего файла). Если доли потеряны, значения не вернуть ничем -
# на этот случай существует аварийный архив, см. docs/backup.ru.md.
#
# Восстановление затирает текущую базу целиком. Скрипт спрашивает подтверждение
# и перед заливкой снимает дамп того, что было: передумать после `psql` уже
# нельзя, а "я думал, там пусто" случается чаще, чем хотелось бы. Этот дамп
# возвращается этим же скриптом, а заливка идет одной транзакцией: если она
# сорвется, база останется такой, какой была. Страховочный дамп запечатан
# паролем бэкапов, хранятся пять последних.
set -eu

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

# Каталог панели нужен еще до справки: язык вывода записан в ее .env.
APP="${SEKVYR_APP:-}"
if [ -z "$APP" ]; then
    APP="$(cd "$(dirname "$0")/.." 2>/dev/null && pwd || true)"
fi
pick_lang

FILE="${1:-}"
HELP_RC=2
case "$FILE" in
    -h|--help) FILE=""; HELP_RC=0 ;;
    -*) msg "неизвестный ключ: $FILE" "unknown option: $FILE" >&2; exit 2 ;;
esac
if [ -z "$FILE" ]; then
    msg "Восстановление базы панели из бэкапа:

  ops/restore.sh backups/sekvyr-20260908-031700.sql.sealed

Текущая база затирается целиком: скрипт спросит подтверждение и сначала снимет
дамп того, что было. Корневого ключа в бэкапе нет, поэтому после восстановления
панель заперта и ждет доли или ключ." "Restore the panel database from a backup:

  ops/restore.sh backups/sekvyr-20260908-031700.sql.sealed

The current database is replaced entirely: the script asks for confirmation and
takes a dump of what was there first. The root key is not in the backup, so
after a restore the panel is sealed and waits for the shares or the key." >&2
    exit "$HELP_RC"
fi
[ -r "$FILE" ] || { msg "файл не читается: $FILE" "cannot read the file: $FILE" >&2; exit 1; }
# Путь проверяется здесь, а читается после cd в каталог установки: относительный
# путь из другого каталога ломался уже после подтверждения.
case "$FILE" in /*) ;; *) FILE="$(pwd)/$FILE" ;; esac

[ -f "$APP/compose.yml" ] || { msg "не найдена установка панели: $APP" "panel installation not found: $APP" >&2; exit 1; }
HOST_IO="$(dirname "$0")/host-io.sh"
[ -r "$HOST_IO" ] || HOST_IO="$APP/ops/host-io.sh"
. "$HOST_IO"
cd "$APP"
pick_lang
PASS_FILE="$APP/secret/backup.pass"
if ! regular_or_absent "$PASS_FILE"; then
    msg 'файл пароля бэкапов должен быть обычным файлом' 'the backup password file must be a regular file' >&2
    exit 1
fi

# .env закрыт правами 0600, а страховочный дамп пишется в каталог панели. Без
# доступа к ним скрипт брал имя базы по умолчанию, спрашивал подтверждение и
# падал уже после него, на страховочном дампе.
if { [ -e .env ] && [ ! -r .env ]; } || ! { mkdir -p backups 2>/dev/null && [ -w backups ]; }; then
    msg "✗ у $(id -un) нет доступа к $APP/.env или $APP/backups: запустите скрипт от root (sudo $APP/ops/restore.sh $FILE)" \
        "✗ $(id -un) has no access to $APP/.env or $APP/backups: run the script as root (sudo $APP/ops/restore.sh $FILE)" >&2
    exit 1
fi

if docker compose ps >/dev/null 2>&1; then DC="docker compose"
elif sudo -n docker compose ps >/dev/null 2>&1; then DC="sudo docker compose"
else msg "docker compose недоступен из-под $(id -un)" "docker compose is not available to $(id -un)" >&2; exit 1; fi

DB_USER="$(setting SEKVYR_DB_USER sekvyr)"
DB_NAME="$(setting SEKVYR_DB_NAME sekvyr)"

msg "Восстановить базу «$DB_NAME» из $FILE?" "Restore the database \"$DB_NAME\" from $FILE?"
msg "Текущее содержимое будет затёрто. Введите имя базы для подтверждения: " \
    "The current contents will be overwritten. Type the database name to confirm: " | tr -d '\n'
read -r answer || true
[ "$answer" = "$DB_NAME" ] || { msg "не подтверждено — выходим" "not confirmed, exiting"; exit 1; }

WORK="$(mktemp -d "${TMPDIR:-/tmp}/sekvyr-restore.XXXXXXXXXX")"
# Обрыв сеанса (HUP), Ctrl-C и TERM - это выход, а не продолжение: раньше после
# Ctrl-C скрипт шел дальше уже без своих файлов, а обрыв ssh оставлял бэкенд
# остановленным и открытый дамп в /tmp. Незавершенная заливка откатывается сама:
# вся она - одна транзакция. Писать может быть уже некуда, поэтому вывод команд
# уборки закрыт, а отказ msg ничего не меняет.
BACKEND_STOPPED=0
ECHO_OFF=0
SAFETY=""
cleanup() {
    _rc=$?
    trap - EXIT
    trap '' HUP INT TERM
    [ "$ECHO_OFF" = "0" ] || stty echo 2>/dev/null || true
    rm -rf "$WORK"
    [ -z "$SAFETY" ] || rm -f "$SAFETY.part"
    if [ "$BACKEND_STOPPED" = "1" ]; then
        # Прерванная остановка доходит до конца и без нас: start, поданный в
        # это время, видел живой контейнер, а тот следом завершался.
        $DC stop backend >/dev/null 2>&1 </dev/null || true
        $DC start backend >/dev/null 2>&1 </dev/null || $DC up -d backend >/dev/null 2>&1 </dev/null || true
    fi
    exit "$_rc"
}
interrupted() {
    trap '' HUP INT TERM
    if [ "$BACKEND_STOPPED" = "1" ]; then
        msg "✗ прервано, поднимаю бэкенд. Если заливка не успела завершиться, база осталась прежней. Страховочный дамп: $SAFETY" \
            "✗ interrupted, starting the backend. If the load did not finish, the database is as it was. Safety dump: $SAFETY" >&2 2>/dev/null || true
    else
        msg "✗ прервано, база не изменена" "✗ interrupted, the database was not changed" >&2 2>/dev/null || true
    fi
    exit "$1"
}
trap cleanup EXIT
trap 'interrupted 129' HUP
trap 'interrupted 130' INT
trap 'interrupted 143' TERM

# --- распечатываем, если файл запечатан ------------------------------------
if head -c 15 "$FILE" | grep -q '^SEKVYR-SEALED'; then
    # Открываем внутри контейнера панели: там уже есть cryptography, и на хосте
    # ставить ничего не нужно. Пароль и файл идут одним потоком - первой строкой
    # пароль, дальше содержимое. Так он не появляется ни в аргументах команды
    # (их видно в `ps` любому на хосте), ни временным файлом на диске.
    FROM_LABEL="$(msg "файл от" "file from")"
    unseal_with() {
        # Мимо entrypoint образа: его строка в stdout попала бы в начало дампа.
        { printf '%s\n' "$1"; cat "$FILE"; } | panel_python -c "
import sys
from app import sealedfile
password = sys.stdin.buffer.readline().decode().strip()
head = sealedfile.unseal(sys.stdin.buffer, sys.stdout.buffer, password=password)
print('$FROM_LABEL', head.get('created', '?'), file=sys.stderr)
" > "$WORK/dump.sql"
    }
    ask_password() {
        msg "Пароль файла: " "File password: " | tr -d '\n'
        ECHO_OFF=1
        stty -echo 2>/dev/null || true
        # без "|| true" пароль, поданный в stdin без перевода строки в конце,
        # молча обрывал скрипт: read возвращает ошибку, а set -e выходит
        read -r PASSWORD || true
        stty echo 2>/dev/null || true
        ECHO_OFF=0
        echo ""
    }
    PASSWORD="$(read_host_state "$PASS_FILE")" || PASSWORD=''
    msg "→ распечатываю" "→ unsealing"
    if [ -n "$PASSWORD" ] && unseal_with "$PASSWORD" 2>"$WORK/unseal.log"; then
        cat "$WORK/unseal.log" >&2
    else
        # На новом сервере в secret/backup.pass уже лежит пароль этой установки:
        # quickstart заводит его сразу. А бэкап зашифрован паролем старой.
        [ -n "$PASSWORD" ] && msg "  пароль из secret/backup.pass не подошел - бэкап, видимо, с другой установки" \
            "  the password from secret/backup.pass does not fit: the backup seems to come from another installation"
        ask_password
        unseal_with "$PASSWORD" || {
            msg "✗ файл не распечатался: пароль не тот или файл поврежден" "✗ the file did not open: wrong password or a damaged file" >&2
            exit 1
        }
    fi
else
    cp "$FILE" "$WORK/dump.sql"
fi

# pg_dump writes this footer after all database objects and data. A file
# truncated on a statement boundary (including an empty file) can otherwise
# run without a SQL error and replace the live database with an incomplete one.
if ! tail -n 8 "$WORK/dump.sql" | grep -Fxq -- '-- PostgreSQL database dump complete'; then
    msg "✗ файл пуст, оборван или не является SQL-дампом PostgreSQL" \
        "✗ the file is empty, truncated, or not a PostgreSQL SQL dump" >&2
    exit 1
fi

# --- страховка -------------------------------------------------------------
# Страховочный дамп запечатывается паролем бэкапов, как ночные: в нем те же
# хеши паролей и ключи машин, а открытый .sql лежал в backups/, пока его не
# удалят руками. Распечатывает его этот же скрипт. Если пароля бэкапов нет
# (ops/backup.sh еще не запускался), дамп остается открытым, с правами 0600,
# и скрипт говорит об этом.
SAFETY="$APP/backups/before-restore-$(date -u +%Y%m%d-%H%M%S)-${WORK##*.}.sql"
SEAL=0
[ -s "$PASS_FILE" ] && { SEAL=1; SAFETY="$SAFETY.sealed"; }
mkdir -p "$APP/backups"
# Недописанные дампы запусков, которые убили: сами они не исчезнут.
find "$APP/backups" -maxdepth 1 -name 'before-restore-*.part' -mmin +1440 -exec rm -f {} + 2>/dev/null || true
msg "→ снимаю дамп текущей базы: $SAFETY" "→ taking a dump of the current database: $SAFETY"
# --clean --if-exists, как у ops/backup.sh: без них страховочный дамп не
# ложится поверх живой базы, и вернуть его этим же скриптом было нельзя.
# Код pg_dump сохраняется отдельно, как в ops/backup.sh: у конвейера код
# последней команды, и оборванный дамп запечатался бы как удачный. Пишется
# дамп в .part: оборванный не должен лежать под именем, которое предлагают
# вернуть.
set +e
(
    umask 077
    if [ "$SEAL" = "1" ]; then
        {
            $DC exec -T db pg_dump -U "$DB_USER" -d "$DB_NAME" --clean --if-exists
            echo $? > "$WORK/pg_dump.rc"
        } | panel_python -m app.cli seal \
            --password-file /secret/backup.pass --note "before-restore $(hostname)" > "$SAFETY.part"
    else
        $DC exec -T db pg_dump -U "$DB_USER" -d "$DB_NAME" --clean --if-exists > "$SAFETY.part"
        echo $? > "$WORK/pg_dump.rc"
    fi
)
SAFETY_RC=$?
set -e
if [ "$SAFETY_RC" != "0" ] || [ "$(cat "$WORK/pg_dump.rc" 2>/dev/null)" != "0" ]; then
    rm -f "$SAFETY.part"
    msg "не удалось снять страховочный дамп — восстановление отменено" "could not take the safety dump, the restore is cancelled" >&2
    msg "  Если повреждена сама база: $DC down, mv data/postgres data/postgres.bad, $DC up -d - панель поднимется с пустой базой, и восстановление запустится. Прежние файлы останутся в data/postgres.bad." \
        "  If the database itself is damaged: $DC down, mv data/postgres data/postgres.bad, $DC up -d. The panel starts with an empty database and the restore works; the previous files stay in data/postgres.bad." >&2
    exit 1
fi
mv "$SAFETY.part" "$SAFETY"
[ "$SEAL" = "1" ] || msg "  пароля бэкапов (secret/backup.pass) нет, поэтому дамп не запечатан: удалите его, когда он станет не нужен" \
    "  there is no backup password (secret/backup.pass), so the dump is not sealed: delete it once it is no longer needed"
# Страховочные дампы копятся с каждым восстановлением. Держим пять последних,
# считая только что снятый; его и файл, из которого идет восстановление, не
# трогаем никогда (часы могли уйти назад, см. ротацию в ops/backup.sh).
ls -1t "$APP/backups"/before-restore-*.sql "$APP/backups"/before-restore-*.sql.sealed 2>/dev/null \
    | grep -vxF -e "$SAFETY" -e "$FILE" | tail -n +5 | while read -r old; do
    rm -f "$old"
done

# --- заливка ---------------------------------------------------------------
# Бэкенд на время заливки останавливаем: миграции и живые запросы к базе,
# которую сейчас пересоздают, дают ошибки, которые потом долго объясняют.
msg "→ останавливаю бэкенд" "→ stopping the backend"
BACKEND_STOPPED=1
$DC stop backend >/dev/null

msg "→ заливаю дамп" "→ loading the dump"
# Одной транзакцией: дамп сначала удаляет таблицы, и сорвавшаяся на середине
# заливка без нее оставила бы базу наполовину пустой. Схема пересоздается
# целиком: --clean удаляет только то, что есть в дампе, и бэкап, снятый до
# появления новой таблицы, иначе не ложился в базу новой версии.
# COMMIT must travel through the same stream as the dump. If that stream
# ends early, psql closes the connection with the transaction still open.
if ! { printf 'BEGIN;\nDROP SCHEMA public CASCADE;\nCREATE SCHEMA public;\n' &&
        cat "$WORK/dump.sql" &&
        printf '\nCOMMIT;\n\\echo SEKVYR_RESTORE_COMMITTED\n'; } \
    | $DC exec -T db psql -X -q -v ON_ERROR_STOP=1 -U "$DB_USER" -d "$DB_NAME" -f - >"$WORK/restore.out" ||
    ! grep -Fxq SEKVYR_RESTORE_COMMITTED "$WORK/restore.out"; then
    msg "✗ не удалось подтвердить восстановление. Проверьте состояние базы. Страховочный дамп: $SAFETY" \
        "✗ could not confirm the restore. Check the database state. Safety dump: $SAFETY" >&2
    exit 1 # бэкенд поднимает cleanup
fi

# Сначала start: тот же контейнер, что работал. up -d - только если его нет
# (down, смена образа): на ручной установке без COMPOSE_FILE up по одному
# compose.yml пересобрал бы бэкенд из исходников.
msg "→ поднимаю бэкенд" "→ starting the backend"
$DC start backend >/dev/null 2>&1 || $DC up -d backend >/dev/null
BACKEND_STOPPED=0

i=0
while [ $i -lt 60 ]; do
    if $DC exec -T backend python -c \
        "import urllib.request as r; r.build_opener(r.ProxyHandler({})).open('http://localhost:8000/api/health', timeout=3)" \
        </dev/null >/dev/null 2>&1; then
        break
    fi
    i=$((i + 1))
    sleep 2
done
if [ $i -ge 60 ]; then
    msg "✗ дамп залит, но панель не ответила за две минуты: $DC logs --tail=80 backend" \
        "✗ the dump is loaded, but the panel did not answer within two minutes: $DC logs --tail=80 backend" >&2
    msg "  Вернуть как было: ops/restore.sh $SAFETY" "  To go back: ops/restore.sh $SAFETY" >&2
    exit 1
fi

echo ""
msg "✓ база восстановлена. Страховочный дамп: $SAFETY" "✓ the database is restored. Safety dump: $SAFETY"
msg "  Вернуть как было: ops/restore.sh $SAFETY" "  To go back: ops/restore.sh $SAFETY"
echo ""
msg "Дальше: панель заперта — откройте сейф долями или корневым ключом (если ключ запомнен на этом сервере файлом, она отопрется сама)." \
    "Next: the panel is sealed. Open the vault with the shares or the root key (if the key is kept on this server in a file, it unseals by itself)."
msg "Корневой ключ в бэкапе не хранится, это не потеря, а замысел." \
    "The root key is not kept in backups: that is by design, not a loss."
