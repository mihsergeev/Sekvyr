#!/bin/sh
# Подключение сервера к панели Sekvyr одной командой.
#
#   curl -fsSL https://ПАНЕЛЬ/api/v1/machine/install.sh | sudo sh -s -- --token ТОКЕН
#
# Что делает: кладет бинарь агента в /opt/sekvyr-agent, меняет одноразовый токен на
# постоянную машинную личность (секрет генерится панелью и остается на ноде с
# правами 0600) и заводит systemd-юнит, который держит файл окружения свежим.
#
# Несколько приложений на одной машине обслуживает ОДИН агент. Добавить
# приложение - одна короткая команда, перезапускать ничего не нужно:
#
#   sudo sekvyr add shop/prod
#
# Пути выводятся из имени проекта: файл /run/sekvyr/shop.env, а после изменения
# выполняется docker compose -f /app/shop/compose.yml up -d.
#
# Каталог агента задается флагом --dir. Ранние версии ставили агента в
# /lib65/sekvyr; нода, где он уже там, там и остается: переезд ради нового
# умолчания сломал бы ей юнит и самообновление.
#
# На уже подключенной ноде бинарь меняет сам стоящий агент (sekvyr update): он
# ставит только версию с подписью выпуска и не откатывается назад. Сам этот
# скрипт приходит с панели и выполняется от root, поэтому на подключенной
# ноде обновлять агента лучше командой sudo sekvyr update, а этот скрипт
# запускать, когда нужен новый юнит, предварительно прочитав его.
#
# Снять агента с сервера (служба, бинарь, конфиг с секретом машины, ключ ноды,
# копия значений и файлы в /run/sekvyr):
#
#   curl -fsSL https://ПАНЕЛЬ/api/v1/machine/install.sh | sudo sh -s -- --uninstall
#
# С --unit ИМЯ снимается один экземпляр, если на сервере их несколько.
#
# Язык вывода: --lang ru или en (его добавляет панель: язык ее интерфейса),
# иначе SEKVYR_LANG, иначе русская локаль, иначе английский. Язык уходит и в
# конфиг агента: служба и `sekvyr add` говорят на нем же.
#
# Если наружу сервер ходит только через прокси, запустите установщик с
# HTTPS_PROXY (и NO_PROXY) в окружении: под sudo через sudo -E или
# export в root-шелле. Значения сохраняются для службы в
# /etc/sekvyr/proxy.env, поменять их потом - правкой этого файла и
# systemctl restart sekvyr-agent.
set -eu

# Все тело - одна функция, вызванная последней строкой. Под "curl | sh" скрипт
# приходит на stdin, и без этого оболочка выполняла бы его по мере чтения:
# дочерняя команда, читающая stdin (docker compose exec в бэкапе),
# съедала остаток скрипта, и он обрывался синтаксической ошибкой. Так же
# оборванная загрузка выполнилась бы наполовину. Функция читается целиком
# до первого действия.
main() {

PANEL="${SEKVYR_URL:-}"
TOKEN=""
PROJECT=""
ENVNAME=""
GROUP=""
# Пусто - агент берет приложения из списка в конфиге (sekvyr add). Флаг
# оставлен для нод, поставленных раньше: у них один файл, заданный явно.
OUT=""
UNIT="sekvyr-agent"
INTERVAL="60s"
ON_CHANGE=""
# Копия последних значений на диске (зашифрована ключом ноды) нужна, чтобы
# пересоздать контейнер, пока панель недоступна. Кому она не нужна - --no-cache.
NO_CACHE=""
UNINSTALL=""
# Подключить заново уже подключенный сервер: новая личность вместо прежней.
REENROLL=""
INTERVAL_SET=""
CACHE_SET=""
SKIP_ADD=""
LANG_SET=""
SECOND_OUT=""
BIN_DIR=""
CONFIG="/etc/sekvyr/agent.json"
CONFIG_SET=""
# Откуда брать личность для второго экземпляра: она уже есть, и заводить новую
# ради второго приложения на том же сервере незачем.
FROM_CONFIG="/etc/sekvyr/agent.json"

case "${SEKVYR_LANG:-}" in
    ru|en) OUT_LANG="$SEKVYR_LANG" ;;
    *) case "${LC_ALL:-${LC_MESSAGES:-${LANG:-}}}" in ru*) OUT_LANG=ru ;; *) OUT_LANG=en ;; esac ;;
esac
# msg "по-русски" "in English"
msg() { if [ "$OUT_LANG" = ru ]; then printf '%s\n' "$1"; else printf '%s\n' "$2"; fi; }

while [ $# -gt 0 ]; do
    case "$1" in
        --url) PANEL="$2"; shift 2 ;;
        --token) TOKEN="$2"; shift 2 ;;
        --out) OUT="$2"; shift 2 ;;
        --unit) UNIT="$2"; shift 2 ;;
        --config) CONFIG="$2"; CONFIG_SET=1; shift 2 ;;
        --project) PROJECT="$2"; shift 2 ;;
        --env) ENVNAME="$2"; shift 2 ;;
        --group) GROUP="$2"; shift 2 ;;
        --interval) INTERVAL="$2"; INTERVAL_SET=1; shift 2 ;;
        --on-change) ON_CHANGE="$2"; shift 2 ;;
        --name) NAME="$2"; shift 2 ;;
        --dir) BIN_DIR="$2"; shift 2 ;;
        --no-cache) NO_CACHE=1; shift ;;
        # Вернуть копию значений, выключенную прошлой установкой.
        --cache) NO_CACHE=""; CACHE_SET=1; shift ;;
        --no-service) UNIT=""; shift ;;
        --uninstall) UNINSTALL=1; shift ;;
        --reenroll) REENROLL=1; shift ;;
        --lang)
            case "$2" in ru|en) OUT_LANG="$2"; LANG_SET=1 ;; esac
            shift 2 ;;
        *) msg "неизвестный аргумент: $1" "unknown argument: $1" >&2; exit 2 ;;
    esac
done

# Файлы значений, их копии и отметки убирает сам агент.
forget_apps() {
    [ -n "$OWN_BIN" ] && [ -x "$OWN_BIN" ] || return 0
    "$OWN_BIN" ls --config "$CONFIG" 2>/dev/null | while read -r app _; do
        case "$app" in
            # Вывод показываем: файл, который агент не писал, он оставляет и
            # называет его путь. Совет запустить установщик без --out при
            # снятии лишний.
            */*) "$OWN_BIN" rm --config "$CONFIG" "$app" </dev/null 2>&1 | grep -v -- '--out$' || true ;;
        esac
    done
}

# Конфиг агента, а не чужой файл или каталог с тем же путем.
own_config() {
    [ -f "$1" ] && grep -Eq '"(client_id|kubernetes_token_file)"' "$1"
}

# /run/sekvyr у экземпляров общий, а systemd удаляет его при остановке любого,
# у кого Preserve не yes.
keep_runtime() {
    grep -q '^RuntimeDirectoryPreserve=restart$' "$1" || return 0
    sed -i 's/^RuntimeDirectoryPreserve=restart$/RuntimeDirectoryPreserve=yes/' "$1"
    systemctl daemon-reload >/dev/null 2>&1 || true
}

# Снятие агента. Учетку машины в панели скрипт не трогает: машинный контур
# нарочно не умеет ничего удалять. Ее удаляют в панели, и до этого секрет
# машины, если его копия где-то осталась, продолжает действовать.
if [ -n "$UNINSTALL" ]; then
    if [ "$(id -u)" != "0" ]; then
        msg "нужен root: запустите через sudo" "root is required: run it with sudo" >&2
        exit 2
    fi
    [ -n "$UNIT" ] || UNIT=sekvyr-agent
    OWN_UNIT="/etc/systemd/system/$UNIT.service"
    # Другие экземпляры агента на этом сервере: бинарь, ключ ноды и
    # /run/sekvyr у них общие с этим.
    OTHERS=""
    for file in /etc/systemd/system/*.service; do
        [ -f "$file" ] && [ "$file" != "$OWN_UNIT" ] || continue
        if grep -q '^ExecStart=[^ ]*/sekvyr agent' "$file"; then OTHERS="$OTHERS $file"; fi
    done
    if [ -z "$CONFIG_SET" ]; then
        # Конфиг экземпляра знает его юнит: он мог стоять не в /etc/sekvyr. Без
        # юнита при других экземплярах не угадываем: умолчание - конфиг
        # основного агента. Берем только флаг самого агента: --config бывает и
        # в команде после изменения (caddy reload --config ...), и вместо
        # своего конфига удалялся чужой файл.
        UNIT_CONFIG=""
        if [ -f "$OWN_UNIT" ]; then
            UNIT_CONFIG="$(sed -n 's/^ExecStart=[^ ]* agent --config \([^ ]*\).*/\1/p' "$OWN_UNIT" | head -n 1)"
        fi
        if [ -n "$OTHERS" ] || [ -n "$UNIT_CONFIG" ]; then CONFIG="$UNIT_CONFIG"; fi
    fi
    # Файл юнита читаем до удаления: по нему находится бинарь.
    OWN_BIN=""
    if [ -f "$OWN_UNIT" ]; then
        OWN_BIN="$(sed -n 's/^ExecStart=\([^ ]*\) agent.*/\1/p' "$OWN_UNIT" | head -n 1)"
    fi
    if command -v systemctl >/dev/null 2>&1; then
        # Остановка удалила бы общий /run/sekvyr, и остальные до перезапуска не
        # смогли бы писать файлы.
        if [ -n "$OTHERS" ] && [ -f "$OWN_UNIT" ]; then keep_runtime "$OWN_UNIT"; fi
        systemctl disable --now "$UNIT" >/dev/null 2>&1 || true
        rm -f "/etc/systemd/system/$UNIT.service"
        rm -rf "/etc/systemd/system/$UNIT.service.d"
        systemctl daemon-reload >/dev/null 2>&1 || true
    fi
    if [ -n "$OTHERS" ]; then
        # Снимаем только этот экземпляр: rm -rf ниже оставил бы остальных без
        # секрета машины, ключа ноды и самого бинаря.
        SHARED=""
        for file in $OTHERS; do
            if [ -z "$CONFIG" ] || grep -qF -- " --config $CONFIG " "$file"; then SHARED=1; fi
        done
        if [ -z "$SHARED" ] && own_config "$CONFIG"; then
            forget_apps
            rm -f "$CONFIG" "$CONFIG.lock"
            # В proxy.env бывает пароль прокси. Он лежит рядом с конфигом и
            # нужен, пока тем же каталогом пользуется другой экземпляр.
            PROXY_ENV="$(dirname "$CONFIG")/proxy.env"
            # shellcheck disable=SC2086
            if ! grep -qF -- "$(dirname "$CONFIG")/" $OTHERS; then rm -f "$PROXY_ENV"; fi
        fi
        msg "sekvyr: экземпляр $UNIT снят. На сервере остались другие:$OTHERS - бинарь, ключ ноды и учетка машины в панели нужны им и не тронуты." \
            "sekvyr: the instance $UNIT is removed. Others remain on this server:$OTHERS - they need the binary, the node key and the machine identity in the panel, which were left alone."
        exit 0
    fi
    # Файлы, заданные через --out или sekvyr add -o, лежат где угодно.
    if own_config "$CONFIG"; then forget_apps; fi
    # Удаляем только свои файлы, а каталог - если он после этого пуст: --dir
    # мог указать на общий каталог (/usr/local/bin, /opt), и rm -rf стер бы в
    # нем все чужое.
    [ -n "$OWN_BIN" ] || OWN_BIN=/opt/sekvyr-agent/sekvyr
    for dir in "${BIN_DIR:-/opt/sekvyr-agent}" "${OWN_BIN%/sekvyr}" /opt/sekvyr-agent /lib65/sekvyr; do
        if [ -f "$dir/sekvyr" ]; then
            rm -f "$dir/sekvyr" "$dir/sekvyr.new" "$dir/sekvyr.lock"
            rmdir "$dir" 2>/dev/null || true
        fi
    done
    rm -f /usr/local/bin/sekvyr
    [ -L /usr/bin/sekvyr ] && rm -f /usr/bin/sekvyr
    # Секрет машины, ключ ноды, шифрованная копия значений и файлы с самими
    # значениями: после снятия на сервере не должно остаться ничего, что
    # открывает доступ к панели или к ее значениям.
    if own_config "$CONFIG"; then rm -f "$CONFIG" "$CONFIG.lock" "$(dirname "$CONFIG")/proxy.env"; fi
    rm -rf /etc/sekvyr /var/lib/sekvyr /run/sekvyr
    msg "sekvyr: агент снят. Удалите сервер и в панели (Серверы, меню сервера): до этого его учетка действует." \
        "sekvyr: the agent is removed. Delete the server in the panel too (Servers, the server menu): until then its identity stays valid."
    exit 0
fi

# Интервал уходит в юнит как есть. С "60" без единицы агент не запускался
# вовсе, а установщик сообщал, что служба работает.
valid_interval() {
    printf '%s\n' "$1" | grep -Eq '^([0-9]+(\.[0-9]+)?(ms|s|m|h))+$'
}
if ! valid_interval "$INTERVAL"; then
    msg "--interval $INTERVAL не разобрался: нужно число с единицей, например 60s или 5m" \
        "cannot parse --interval $INTERVAL: a number with a unit is expected, for example 60s or 5m" >&2
    exit 2
fi
# Токен нужен только при первом подключении. Повторный запуск обновляет
# бинарь и оставляет прежнюю личность: тратить одноразовый токен на каждое
# обновление незачем, да и агент с 0.18.0 обновляется сам.
if [ -z "$PANEL" ]; then
    msg "нужен --url" "--url is required" >&2
    exit 2
fi
if [ -n "$REENROLL" ] && [ -z "$TOKEN" ]; then
    msg "для --reenroll нужен --token: возьмите команду \"Подключить сервер\" в панели" \
        "--reenroll needs --token: take the \"Connect a server\" command from the panel" >&2
    exit 2
fi
# Команда старого режима с одним файлом уходит в ExecStart юнита в одинарных
# кавычках, и кавычку внутри нее там не записать, как и перенос строки.
# Проверяем до установки, чтобы не оставить ноду наполовину подключенной.
if [ -n "$OUT" ] && [ -n "$UNIT" ]; then
    case "$ON_CHANGE" in
        *"'"*|*"
"*)
            msg "кавычка ' или перенос строки в --on-change ломают юнит: задайте команду через sekvyr add --on-change" \
                "a ' quote or a line break in --on-change breaks the unit: set the command with sekvyr add --on-change" >&2
            exit 2 ;;
    esac
fi
# Пути уходят в юнит как есть: systemd делит ExecStart по пробелам, а %, $ и
# обратный слеш раскрывает сам. Такой путь проще не принять, чем экранировать.
unit_path() {
    case "$2" in
        ""|/*) ;;
        *)
            msg "путь $1 должен быть полным, от корня: служба работает не из этого каталога" \
                "the $1 path must be absolute: the service does not run from this directory" >&2
            exit 2 ;;
    esac
    case "$2" in
        *" "*|*"'"*|*'"'*|*'\'*|*%*|*'$'*)
            msg "в пути $1 не должно быть пробела, кавычек, \\, % и \$: systemd прочтет его иначе" \
                "the $1 path must not contain a space, quotes, \\, % or \$: systemd would read it differently" >&2
            exit 2 ;;
    esac
}
if [ -n "$UNIT" ]; then
    unit_path --out "$OUT"
    unit_path --config "$CONFIG"
    unit_path --dir "$BIN_DIR"
fi
if [ -z "$TOKEN" ] && [ ! -f "$CONFIG" ] && [ ! -f "$FROM_CONFIG" ]; then
    msg "нужен --token: сервер ещё не подключён" "--token is required: this server is not connected yet" >&2
    exit 2
fi
if [ "$(id -u)" != "0" ]; then
    msg "нужен root: запустите через sudo" "root is required: run it with sudo" >&2
    exit 2
fi
# Без systemd служба не встанет, а узнавать это после подключения поздно:
# одноразовый токен уже потрачен, и установщик падал на записи юнита с
# невнятной ошибкой. Проверяем до всего.
if [ -n "$UNIT" ] && { ! command -v systemctl >/dev/null 2>&1 || [ ! -d /run/systemd/system ]; }; then
    msg "на сервере нет работающего systemd: поставьте агента с --no-service и запускайте его сами (sekvyr agent --config $CONFIG) - из OpenRC, supervisord или контейнера" \
        "this server has no running systemd: install the agent with --no-service and run it yourself (sekvyr agent --config $CONFIG) from OpenRC, supervisord or a container" >&2
    exit 2
fi

if [ -z "$BIN_DIR" ]; then
    BIN_DIR="/opt/sekvyr-agent"
    if [ ! -x "$BIN_DIR/sekvyr" ] && [ -x /lib65/sekvyr/sekvyr ]; then
        BIN_DIR="/lib65/sekvyr"
    fi
fi

ARCH="$(uname -m)"
case "$ARCH" in
    x86_64|amd64) ARCH="amd64" ;;
    aarch64|arm64) ARCH="arm64" ;;
    *) msg "неподдерживаемая архитектура: $ARCH" "unsupported architecture: $ARCH" >&2; exit 2 ;;
esac

# Нода уже подключена и агент на месте: бинарь ставит он сам. Скачанное
# здесь сверялось бы с описанием от той же панели, без подписи, и захваченная
# панель подменила бы агента на всех нодах, где запустили эту команду ради
# нового юнита. Стоящий агент проверяет подпись ключом, вшитым в него, и не
# откатывается на старую версию. При --reenroll нода может переезжать на
# другую панель, поэтому там прежний путь.
TRUSTED_CONFIG=""
ENROLLED=""
if [ -z "$REENROLL" ]; then
    if [ -f "$CONFIG" ]; then
        TRUSTED_CONFIG="$CONFIG"
    elif [ -f "$FROM_CONFIG" ]; then
        TRUSTED_CONFIG="$FROM_CONFIG"
    fi
fi
if [ -n "$TRUSTED_CONFIG" ] && [ -x "$BIN_DIR/sekvyr" ]; then
    msg "sekvyr: агент уже стоит - обновляю его им самим, по подписи выпуска" \
        "sekvyr: the agent is already installed, updating it with itself by the release signature"
    if ! "$BIN_DIR/sekvyr" update --config "$TRUSTED_CONFIG"; then
        msg "sekvyr: стоящий агент не принял версию с панели (подпись, откат на старую версию или связь) - установка остановлена, прежние агент и юнит не тронуты. Если сменился адрес панели, поправьте url в $TRUSTED_CONFIG и запустите снова" \
            "sekvyr: the installed agent rejected the version from the panel (signature, a downgrade or the connection), installation stopped, the previous agent and unit are untouched. If the panel address changed, fix url in $TRUSTED_CONFIG and run again" >&2
        exit 1
    fi
else
    if ! command -v sha256sum >/dev/null 2>&1; then
        msg "sekvyr: для проверки скачанного агента нужен sha256sum" \
            "sekvyr: sha256sum is required to verify the downloaded agent" >&2
        exit 1
    fi
    msg "sekvyr: качаю агента ($ARCH)" "sekvyr: downloading the agent ($ARCH)"
    mkdir -p "$BIN_DIR"
    BIN_STAGE="$(mktemp -d "$BIN_DIR/.sekvyr-install.XXXXXXXX")"
    CONFIG_STAGE=""
    STAGED_CONFIG=""
    KEEP_PREVIOUS=""
    TMP="$BIN_STAGE/sekvyr"
    cleanup_install() {
        # After the binary rename, the staged config still existing means the
        # second rename failed or the script was interrupted in between.
        if [ -n "$STAGED_CONFIG" ] && [ -f "$STAGED_CONFIG" ] && [ ! -e "$TMP" ]; then
            if [ -e "$BIN_STAGE/previous" ] || [ -L "$BIN_STAGE/previous" ]; then
                if ! mv -fT -- "$BIN_STAGE/previous" "$BIN_DIR/sekvyr"; then
                    KEEP_PREVIOUS=1
                    msg "sekvyr: не удалось вернуть прежний бинарь: $BIN_STAGE/previous" \
                        "sekvyr: could not restore the previous binary: $BIN_STAGE/previous" >&2
                fi
            else
                rm -f -- "$BIN_DIR/sekvyr"
            fi
            msg "sekvyr: новый конфиг не установлен; токен уже использован, удалите новую учетку машины в панели" \
                "sekvyr: the new config was not installed; the token was used, delete the new machine identity in the panel" >&2
        fi
        if [ -n "$CONFIG_STAGE" ]; then
            rm -f -- "$CONFIG_STAGE/agent.json" "$CONFIG_STAGE/agent.json.lock"
            rmdir -- "$CONFIG_STAGE"
        fi
        rm -f -- "$TMP"
        if [ -z "$KEEP_PREVIOUS" ]; then
            rm -f -- "$BIN_STAGE/previous"
            rmdir -- "$BIN_STAGE"
        fi
    }
    trap cleanup_install 0
    trap 'exit 1' HUP INT TERM
    curl -fsSL "$PANEL/api/v1/machine/agent?arch=$ARCH" -o "$TMP"

    # Сверяем с описанием версии. Первую установку все равно приходится
    # доверить панели и её TLS - подписи здесь проверять нечем, ключа на чистой
    # ноде еще нет. Дальше бинарь меняет только сам агент, и там подпись
    # проверяется по ключу, вшитому в него: панель уже не подсунет что угодно.
    MANIFEST="$(curl -fsSL "$PANEL/api/v1/machine/agent/manifest")"
    WANT="$(printf '%s\n' "$MANIFEST" | grep -o "\"$ARCH\"[^}]*" | grep -oE '[0-9a-f]{64}' | head -1)"
    # Хеша для этой архитектуры в описании нет - бинарь не с чем сверить, и
    # молча ставить его нельзя (описание подписывали только для одной
    # архитектуры, или панель отдала не то).
    if [ -z "$WANT" ]; then
        msg "sekvyr: в описании версии нет хеша для $ARCH - установка отменена" \
            "sekvyr: the release description has no hash for $ARCH, installation cancelled" >&2
        exit 1
    fi
    GOT="$(sha256sum < "$TMP")"
    if [ "${GOT%% *}" != "$WANT" ]; then
        msg "sekvyr: хеш скачанного агента не совпал с описанием - установка отменена" \
            "sekvyr: the downloaded agent does not match the release hash, installation cancelled" >&2
        exit 1
    fi
    msg "sekvyr: хеш сошелся с описанием" "sekvyr: the hash matches the release"

    chmod 0755 "$TMP"
    if [ -n "$TOKEN" ] && { [ -n "$REENROLL" ] || [ ! -f "$CONFIG" ]; }; then
        # Keep the running installation until the new panel accepts enrollment.
        # Stage beside each destination so publishing each file is a rename.
        if [ -d "$BIN_DIR/sekvyr" ] || [ -d "$CONFIG" ]; then
            msg "sekvyr: путь бинаря или конфига занят каталогом" \
                "sekvyr: the binary or config path is a directory" >&2
            exit 1
        fi
        if [ -e "$BIN_DIR/sekvyr" ] || [ -L "$BIN_DIR/sekvyr" ]; then
            cp -pP -- "$BIN_DIR/sekvyr" "$BIN_STAGE/previous"
        fi
        CONFIG_DIR="$(dirname "$CONFIG")"
        (umask 077 && mkdir -p -- "$CONFIG_DIR")
        CONFIG_STAGE="$(mktemp -d "$CONFIG_DIR/.sekvyr-enroll.XXXXXXXX")"
        STAGED_CONFIG="$CONFIG_STAGE/agent.json"
        if [ -f "$CONFIG" ]; then
            # --force preserves app paths and hooks from the previous config.
            (umask 077 && cat -- "$CONFIG" > "$STAGED_CONFIG")
        fi
        msg "sekvyr: подключаю сервер к панели" "sekvyr: connecting this server to the panel"
        "$TMP" enroll --url "$PANEL" --token "$TOKEN" --config "$STAGED_CONFIG" \
            ${NAME:+--name "$NAME"} --lang "$OUT_LANG" ${REENROLL:+--force}
        [ -s "$STAGED_CONFIG" ]
        "$TMP" ls --paths --config "$STAGED_CONFIG" >/dev/null
        mv -fT -- "$TMP" "$BIN_DIR/sekvyr"
        mv -fT -- "$STAGED_CONFIG" "$CONFIG"
        ENROLLED=1
    else
        mv -fT -- "$TMP" "$BIN_DIR/sekvyr"
    fi
    cleanup_install
    trap - 0 HUP INT TERM
fi
ln -sf "$BIN_DIR/sekvyr" /usr/local/bin/sekvyr 2>/dev/null || true
# На RHEL, Rocky и Alma secure_path sudo не содержит /usr/local/bin, и
# "sudo sekvyr add" из панели давал "command not found". Чужой /usr/bin/sekvyr
# не трогаем.
if [ ! -e /usr/bin/sekvyr ] || [ -L /usr/bin/sekvyr ]; then
    ln -sf "$BIN_DIR/sekvyr" /usr/bin/sekvyr 2>/dev/null || true
fi

# Язык дальше задает агенту не окружение, а этот выбор: так вывод агента
# совпадает с выводом установщика.
SEKVYR_LANG="$OUT_LANG"
export SEKVYR_LANG

if [ -n "$ENROLLED" ]; then
    : # Already enrolled with the staged binary and config.
elif [ -n "$TOKEN" ] && [ -f "$CONFIG" ] && [ -z "$REENROLL" ]; then
    # Команду "новый сервер" берут из панели и для подключенного. Новая
    # личность оставила бы старую в панели с правами, а приложения из
    # sekvyr add пропали бы из списка, и их файлы молча перестали бы
    # обновляться. Токен остается неиспользованным.
    msg "sekvyr: сервер уже подключен ($CONFIG), токен не использован, обновлен только бинарь." \
        "sekvyr: this server is already connected ($CONFIG), the token was not used, only the binary was updated."
    msg "  Окружение ему выдается в панели на странице сервера (\"Подключить приложение\"). Подключить заново с новой личностью: --reenroll" \
        "  Grant it an environment in the panel on the server page (\"Connect an application\"). To connect again with a new identity: --reenroll"
    # Окружение из этой команды выдано другой, новой машине, а не этой: add
    # дал бы 403 каждую минуту.
    SKIP_ADD=1
elif [ -n "$TOKEN" ]; then
    msg "sekvyr: подключаю сервер к панели" "sekvyr: connecting this server to the panel"
    "$BIN_DIR/sekvyr" enroll --url "$PANEL" --token "$TOKEN" --config "$CONFIG" \
        ${NAME:+--name "$NAME"} --lang "$OUT_LANG" ${REENROLL:+--force}
elif [ ! -f "$CONFIG" ] && [ -f "$FROM_CONFIG" ]; then
    # Второй экземпляр на том же сервере: личность одна, окружение другое.
    # Секрет не перевыпускаем - иначе первый агент останется без доступа.
    msg "sekvyr: беру личность из $FROM_CONFIG для нового конфига $CONFIG" \
        "sekvyr: taking the identity from $FROM_CONFIG for the new config $CONFIG"
    if [ -z "$PROJECT" ] || [ -z "$ENVNAME" ]; then
        msg "нужны --project и --env: какое окружение должен тянуть этот агент" \
            "--project and --env are required: which environment this agent should pull" >&2
        exit 2
    fi
    "$BIN_DIR/sekvyr" config --from "$FROM_CONFIG" -o "$CONFIG" \
        --project "$PROJECT" --env "$ENVNAME" ${GROUP:+--group "$GROUP"}
    # Файл по умолчанию тот же /run/sekvyr/ПРОЕКТ.env, что у основного агента
    # для другого окружения того же проекта: два агента переписывали бы его по
    # очереди, и прод получал значения stage.
    if [ -z "$OUT" ] && "$BIN_DIR/sekvyr" ls --paths --config "$FROM_CONFIG" 2>/dev/null \
        | grep -qx "/run/sekvyr/$PROJECT.env"; then
        SECOND_OUT="/run/sekvyr/$PROJECT-$ENVNAME.env"
        msg "sekvyr: файл /run/sekvyr/$PROJECT.env уже пишет основной агент, этот будет писать $SECOND_OUT" \
            "sekvyr: /run/sekvyr/$PROJECT.env is already written by the main agent, this one writes $SECOND_OUT"
    fi
else
    msg "sekvyr: сервер уже подключён, обновлён только бинарь" \
        "sekvyr: this server is already connected, only the binary was updated"
fi

# Язык из команды пишем и в конфиг, а не только в юнит: `sudo sekvyr add` и
# прочие команды руками читают его оттуда. При enroll он уже записан, повтор
# ничего не меняет.
if [ -n "$LANG_SET" ] && [ -f "$CONFIG" ]; then
    if ! "$BIN_DIR/sekvyr" lang --config "$CONFIG" "$OUT_LANG" >/dev/null 2>&1; then
        msg "sekvyr: язык $OUT_LANG в $CONFIG не записан, задать его потом: sudo sekvyr lang $OUT_LANG" \
            "sekvyr: the language $OUT_LANG was not written to $CONFIG, set it later with: sudo sekvyr lang $OUT_LANG" >&2
    fi
fi

if [ -n "$PROJECT" ] && [ -n "$ENVNAME" ] && [ -z "$OUT" ] && [ -z "$SKIP_ADD" ]; then
    # Строку о результате печатает сам add: после enroll приложение уже в
    # списке, и "добавляю" перед "уже подключено" читалось бы как противоречие.
    "$BIN_DIR/sekvyr" add --config "$CONFIG" \
        ${ON_CHANGE:+--on-change "$ON_CHANGE"} \
        ${SECOND_OUT:+-o "$SECOND_OUT"} \
        "${GROUP:+$GROUP/}$PROJECT/$ENVNAME"
fi

if [ -n "$UNIT" ]; then
    msg "sekvyr: ставлю systemd-юнит $UNIT" "sekvyr: installing the systemd unit $UNIT"
    # Юнит переписывается при каждом запуске. То, что задали при установке
    # (--no-cache, --interval), без флагов в этот раз не должно молча
    # пропадать: копия значений на диске включилась бы обратно.
    OLD_UNIT="/etc/systemd/system/$UNIT.service"
    if [ -f "$OLD_UNIT" ]; then
        # Только среди флагов агента: текст --on-change ("docker compose build
        # --no-cache") идет после --out и к копии значений отношения не имеет.
        OLD_FLAGS="$(grep -m1 '^ExecStart=' "$OLD_UNIT" | sed -e 's/ --out .*//' -e 's/ --on-change .*//')"
        if [ -z "$NO_CACHE" ] && [ -z "$CACHE_SET" ] && printf '%s\n' "$OLD_FLAGS" | grep -q -- ' --no-cache'; then
            NO_CACHE=1
            msg "sekvyr: --no-cache сохранен с прошлой установки (вернуть копию значений: --cache)" \
                "sekvyr: --no-cache kept from the previous installation (to turn the copy of values back on: --cache)"
        fi
        if [ -z "$INTERVAL_SET" ]; then
            OLD_INTERVAL="$(grep -o -- '--interval [^ ]*' "$OLD_UNIT" | head -n 1 | cut -d' ' -f2)"
            if valid_interval "$OLD_INTERVAL"; then INTERVAL="$OLD_INTERVAL"; fi
        fi
    fi
    # Второй экземпляр: перезапуск после самообновления - свой, а общий
    # /run/sekvyr при остановке одного не удаляется у остальных.
    UNIT_RESTART=""
    UNIT_PRESERVE="restart"
    if [ "$UNIT" != "sekvyr-agent" ]; then
        UNIT_RESTART=" --restart-unit $UNIT"
        UNIT_PRESERVE="yes"
    fi
    for file in /etc/systemd/system/*.service; do
        [ -f "$file" ] && [ "$file" != "$OLD_UNIT" ] || continue
        grep -q '^ExecStart=[^ ]*/sekvyr agent' "$file" || continue
        UNIT_PRESERVE="yes"
        keep_runtime "$file"
    done
    # Флаги -o и --on-change у службы нужны только старому режиму с одним
    # файлом: в режиме списка команда живет в конфиге (sekvyr add). systemd сам
    # раскрывает в ExecStart $, % и обратный слеш (\n для него перенос строки
    # даже в кавычках), поэтому в команде они удваиваются, а одинарную кавычку
    # внутри одинарных кавычек юнита не записать вовсе.
    UNIT_APP=""
    if [ -n "$OUT" ]; then
        UNIT_APP=" -o $OUT"
        if [ -n "$ON_CHANGE" ]; then
            UNIT_APP="$UNIT_APP --on-change '$(printf '%s' "$ON_CHANGE" | sed -e 's/\\/\\\\/g' -e 's/%/%%/g' -e 's/[$]/$$/g')'"
        fi
    fi
    # Каталоги файлов приложений: юнит переписывается при каждом запуске
    # установщика, и каталог файла, заданного раньше через --out или
    # sekvyr add -o, иначе пропадал из ReadWritePaths - служба переставала
    # его писать. Путь, который systemd прочел бы иначе, пропускаем с
    # предупреждением.
    APP_DIRS=""
    APP_FILES="$("$BIN_DIR/sekvyr" ls --paths --config "$CONFIG" 2>/dev/null || true)"
    if [ -n "$OUT" ]; then
        APP_FILES="$APP_FILES
$OUT"
    fi
    while IFS= read -r file; do
        [ -n "$file" ] || continue
        dir="$(dirname "$file")"
        case "$dir" in
            /run/sekvyr|/run/sekvyr/*) continue ;;
            /*) ;;
            *) continue ;;
        esac
        case "$dir" in
            *" "*|*"'"*|*'"'*|*'\'*|*%*|*'$'*)
                msg "sekvyr: каталог $dir не добавлен в ReadWritePaths: systemd прочтет его иначе" \
                    "sekvyr: $dir was not added to ReadWritePaths: systemd would read it differently" >&2
                continue ;;
        esac
        # С минусом: каталога может не быть при старте (каталог в /run после
        # перезагрузки), и без минуса systemd не поднял бы службу целиком.
        case " $APP_DIRS " in *" -$dir "*) ;; *) APP_DIRS="$APP_DIRS -$dir" ;; esac
    done <<APPFILES
$APP_FILES
APPFILES
    if [ "$OUT_LANG" = ru ]; then
        C_TMPFS="# Файл с секретами живет в tmpfs: переживает перезапуск агента, в том числе обновление, но не перезагрузку и не остановку службы (если агентов несколько, остановку переживает)."
        C_STATE="# Ключ ноды и копия значений: /etc здесь только на чтение, состояние в /var/lib/sekvyr."
        C_RW="# Писать агент может только в свои каталоги: файл со значениями, себя (обновление) и конфиг. Команда после изменения работает в тех же рамках."
        C_HOME="# Домашние каталоги только на чтение: команде после изменения нужны плагин docker compose и вход в реестр из /root/.docker."
    else
        C_TMPFS="# The secrets file lives in tmpfs: it survives agent restarts, updates included, but not a reboot or a stop of the service (with several agents it survives a stop)."
        C_STATE="# The node key and the copy of values: /etc is read-only here, state lives in /var/lib/sekvyr."
        C_RW="# The agent writes only to its own directories: the values file, itself (updates) and its config. The command after a change runs within the same limits."
        C_HOME="# Home directories are read-only: the command after a change needs the docker compose plugin and the registry login from /root/.docker."
    fi
    # Прокси - из окружения установщика в файл для службы: systemd окружение
    # шелла не наследует, и служба с прокси в профиле root каждую минуту
    # упиралась в таймаут, хотя установка прошла. Файл 0600: в адресе прокси
    # бывает пароль. Без прокси в окружении прежний файл не трогается.
    PROXY_ENV="$(dirname "$CONFIG")/proxy.env"
    PROXY_LINES=""
    for var in HTTPS_PROXY https_proxy HTTP_PROXY http_proxy NO_PROXY no_proxy; do
        eval "val=\${$var:-}"
        # В одинарных кавычках systemd берет значение как есть (обратный слеш
        # и кавычку в начале без них он съел бы). Значение с апострофом или
        # переносом строки так не записать - оно пропускается.
        case "$val" in
            "") ;;
            *"
"*|*"'"*)
                msg "sekvyr: $var не сохранен для службы: в нем апостроф или перенос строки" \
                    "sekvyr: $var was not saved for the service: it has a quote or a line break" >&2 ;;
            *) PROXY_LINES="$PROXY_LINES$var='$val'
" ;;
        esac
    done
    if [ -n "$PROXY_LINES" ]; then
        mkdir -p "$(dirname "$PROXY_ENV")"
        # Заново, а не поверх: у прежнего файла могли быть права шире 0600.
        rm -f "$PROXY_ENV"
        (umask 077 && printf '%s' "$PROXY_LINES" > "$PROXY_ENV")
        msg "sekvyr: прокси для службы сохранен в $PROXY_ENV" "sekvyr: the proxy for the service is saved to $PROXY_ENV"
    fi
    cat > "/etc/systemd/system/$UNIT.service" <<UNITFILE
[Unit]
Description=Sekvyr agent ($UNIT)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=$BIN_DIR/sekvyr agent --config $CONFIG --interval $INTERVAL${NO_CACHE:+ --no-cache}$UNIT_RESTART$UNIT_APP
Environment=SEKVYR_LANG=$OUT_LANG
EnvironmentFile=-$PROXY_ENV
Restart=always
RestartSec=10
$C_TMPFS
RuntimeDirectory=sekvyr
RuntimeDirectoryMode=0750
RuntimeDirectoryPreserve=$UNIT_PRESERVE
$C_STATE
StateDirectory=sekvyr
StateDirectoryMode=0700
NoNewPrivileges=true
ProtectSystem=strict
$C_HOME
ProtectHome=read-only
PrivateTmp=true
$C_RW
ReadWritePaths=/run/sekvyr $BIN_DIR $(dirname "$CONFIG")$APP_DIRS

[Install]
WantedBy=multi-user.target
UNITFILE
    systemctl daemon-reload
    systemctl enable "$UNIT"
    systemctl restart "$UNIT"
    # restart у Type=simple успешен, даже если агент тут же упал.
    sleep 2
    if ! systemctl is-active --quiet "$UNIT"; then
        msg "sekvyr: служба $UNIT не заработала, причина в журнале: journalctl -u $UNIT -n 20" \
            "sekvyr: the service $UNIT did not start, see the log: journalctl -u $UNIT -n 20" >&2
        exit 1
    fi
    msg "sekvyr: юнит запущен — systemctl status $UNIT" "sekvyr: the unit is running: systemctl status $UNIT"
fi

if [ -z "$UNIT" ]; then
    msg "sekvyr: служба не ставилась (--no-service): запускайте агента сами - $BIN_DIR/sekvyr agent --config $CONFIG${OUT:+ -o $OUT}" \
        "sekvyr: no service was installed (--no-service): run the agent yourself - $BIN_DIR/sekvyr agent --config $CONFIG${OUT:+ -o $OUT}"
fi
msg "sekvyr: готово" "sekvyr: done"
}

main "$@"
