#!/bin/sh
# Поведение agent/install.sh без root, systemd и сети: id, curl, ln и сам
# агент подменены заглушками, а заглушки пишут в журнал, кого и как вызвали.
#
#   sh agent/install_test.sh
#
# Главное, что здесь проверяется: на уже подключенной ноде бинарь меняет
# стоящий агент (sekvyr update, по подписи выпуска), а не скачанное с панели.
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
STUBS="$WORK/stubs"
LOG="$WORK/log"
mkdir -p "$STUBS"

# Агент-заглушка: пишет в журнал свои аргументы. update завершается с кодом из
# FAKE_UPDATE_RC. enroll пишет конфиг и может вернуть FAKE_ENROLL_RC.
fake_agent() {
    cat > "$1" <<EOF
#!/bin/sh
echo "$2 \$*" >> "$LOG"
if [ "\${1:-}" = ls ]; then printf '%s\n' "\${FAKE_LS:-}"; exit 0; fi
if [ "\${1:-}" = update ]; then exit "\${FAKE_UPDATE_RC:-0}"; fi
if [ "\${1:-}" = enroll ]; then
    while [ \$# -gt 0 ]; do
        case "\$1" in
            --config) (umask 077 && printf '%s\n' '{"url":"https://panel.example"}' > "\$2"); break ;;
            *) shift ;;
        esac
    done
    exit "\${FAKE_ENROLL_RC:-0}"
fi
exit 0
EOF
    chmod 0755 "$1"
}

fake_agent "$WORK/new-agent" "new-agent"

cat > "$STUBS/id" <<'EOF'
#!/bin/sh
if [ "${1:-}" = "-u" ]; then echo 0; exit 0; fi
exec /usr/bin/id "$@"
EOF
cat > "$STUBS/ln" <<EOF
#!/bin/sh
echo "ln \$*" >> "$LOG"
EOF
# curl отдает описание с хешем new-agent и сам new-agent вместо бинаря.
cat > "$STUBS/curl" <<EOF
#!/bin/sh
echo "curl \$*" >> "$LOG"
out=""
url=""
while [ \$# -gt 0 ]; do
    case "\$1" in
        -o) out="\$2"; shift 2 ;;
        http*) url="\$1"; shift ;;
        *) shift ;;
    esac
done
case "\$url" in
    */agent/manifest)
        sum=\$(sha256sum "$WORK/new-agent" | cut -d' ' -f1)
        printf '{"version":"9.9.9","files":{"amd64":{"sha256":"%s"},"arm64":{"sha256":"%s"}}}' "\$sum" "\$sum" ;;
    *) cp "$WORK/new-agent" "\$out" ;;
esac
EOF
REAL_MV=$(command -v mv)
cat > "$STUBS/mv" <<EOF
#!/bin/sh
for arg do :; done
if [ "\${FAKE_PUBLISH_CONFIG_RC:-0}" != 0 ] && [ "\$arg" = "$WORK/etc/agent.json" ]; then
    exit "\$FAKE_PUBLISH_CONFIG_RC"
fi
exec "$REAL_MV" "\$@"
EOF
chmod 0755 "$STUBS/id" "$STUBS/ln" "$STUBS/curl" "$STUBS/mv"

FAILED=0
fail() { echo "FAIL: $*"; FAILED=1; }

# run <имя> <ожидаемый код> [аргументы install.sh]
run() {
    name="$1"; want="$2"; shift 2
    : > "$LOG"
    rc=0
    SEKVYR_LANG=en PATH="$STUBS:$PATH" sh "$HERE/install.sh" \
        --url https://panel.example --dir "$WORK/bin" --config "$WORK/etc/agent.json" \
        --no-service "$@" > "$WORK/out" 2>&1 || rc=$?
    if [ "$rc" != "$want" ]; then
        fail "$name: exit $rc, expected $want"
        sed 's/^/    /' "$WORK/out"
    fi
}

reset_node() {
    rm -rf "$WORK/bin" "$WORK/etc"
    mkdir -p "$WORK/bin" "$WORK/etc"
}

# 1. Подключенная нода: обновляет стоящий агент, с панели ничего не качается.
reset_node
echo '{"url":"https://panel.example"}' > "$WORK/etc/agent.json"
fake_agent "$WORK/bin/sekvyr" "old-agent"
run "connected" 0
grep -q "^old-agent update --config $WORK/etc/agent.json\$" "$LOG" || fail "connected: no sekvyr update by the installed agent"
grep -q "^curl " "$LOG" && fail "connected: the binary was downloaded from the panel"
grep -q "echo \"old-agent " "$WORK/bin/sekvyr" || fail "connected: the installed binary was replaced"

# 2. Стоящий агент отклонил версию (подпись, откат): установка останавливается.
reset_node
echo '{"url":"https://panel.example"}' > "$WORK/etc/agent.json"
fake_agent "$WORK/bin/sekvyr" "old-agent"
export FAKE_UPDATE_RC=1
run "rejected" 1
unset FAKE_UPDATE_RC
grep -q "^curl " "$LOG" && fail "rejected: fell back to downloading from the panel"
grep -q "echo \"old-agent " "$WORK/bin/sekvyr" || fail "rejected: the installed binary was replaced"

# 3. Подключенная нода с токеном (команда "новый сервер"): тоже через агента.
reset_node
echo '{"url":"https://panel.example"}' > "$WORK/etc/agent.json"
fake_agent "$WORK/bin/sekvyr" "old-agent"
run "connected with a token" 0 --token tok
grep -q "^curl " "$LOG" && fail "connected with a token: the binary was downloaded from the panel"
grep -q "enroll" "$LOG" && fail "connected with a token: the token was used"

# 4. --reenroll: нода может переезжать на другую панель, бинарь с панели.
reset_node
echo '{"url":"https://old-panel.example"}' > "$WORK/etc/agent.json"
fake_agent "$WORK/bin/sekvyr" "old-agent"
run "reenroll" 0 --token tok --reenroll
grep -q "^curl .*agent?arch=" "$LOG" || fail "reenroll: the binary was not downloaded"
grep -q "^new-agent enroll .*--force" "$LOG" || fail "reenroll: no enroll by the new binary"
grep -q 'https://panel.example' "$WORK/etc/agent.json" || fail "reenroll: the new config was not installed"

# 5. Чистая нода: бинарь с панели, сверка хеша с описанием, подключение.
reset_node
run "fresh" 0 --token tok
grep -q "^curl .*agent?arch=" "$LOG" || fail "fresh: the binary was not downloaded"
grep -q "^new-agent enroll --url https://panel.example --token tok" "$LOG" || fail "fresh: no enroll"
grep -q "echo \"new-agent " "$WORK/bin/sekvyr" || fail "fresh: the binary was not installed"

# 6. Чистая нода без токена: отказ до всякого скачивания.
reset_node
run "fresh without a token" 2
grep -q "^curl " "$LOG" && fail "fresh without a token: something was downloaded"

# 7. Повторный запуск с --lang на подключенной ноде: язык уходит и в конфиг,
# иначе sudo sekvyr add говорил бы на прежнем.
reset_node
echo '{"url":"https://panel.example"}' > "$WORK/etc/agent.json"
fake_agent "$WORK/bin/sekvyr" "old-agent"
run "connected with --lang" 0 --lang ru
grep -q "^old-agent lang --config $WORK/etc/agent.json ru\$" "$LOG" || fail "connected with --lang: the language was not written to the config"

# 8. Без --lang язык конфига не трогается: его мог задать человек.
reset_node
echo '{"url":"https://panel.example"}' > "$WORK/etc/agent.json"
fake_agent "$WORK/bin/sekvyr" "old-agent"
run "connected without --lang" 0
grep -q "^old-agent lang" "$LOG" && fail "connected without --lang: the config language was changed"

check_old_pair() {
    grep -q 'echo "old-agent ' "$WORK/bin/sekvyr" || fail "$1: the old binary was lost"
    grep -q 'https://old-panel.example' "$WORK/etc/agent.json" || fail "$1: the old config was lost"
    for stage in "$WORK/bin"/.sekvyr-install.* "$WORK/etc"/.sekvyr-enroll.*; do
        [ ! -e "$stage" ] || fail "$1: a staging directory was left behind"
    done
}

reset_node
echo '{"url":"https://old-panel.example"}' > "$WORK/etc/agent.json"
fake_agent "$WORK/bin/sekvyr" "old-agent"
run "reenroll without a token" 2 --reenroll
grep -q "^curl " "$LOG" && fail "reenroll without a token: something was downloaded"
check_old_pair "reenroll without a token"

export FAKE_ENROLL_RC=1
run "reenroll rejected" 1 --token tok --reenroll
unset FAKE_ENROLL_RC
grep -q '^new-agent enroll ' "$LOG" || fail "reenroll rejected: enrollment was not attempted"
check_old_pair "reenroll rejected"

export FAKE_PUBLISH_CONFIG_RC=1
run "reenroll config could not be published" 1 --token tok --reenroll
unset FAKE_PUBLISH_CONFIG_RC
grep -q '^new-agent enroll ' "$LOG" || fail "reenroll publish failed: enrollment was not attempted"
check_old_pair "reenroll config could not be published"

# Служба и снятие агента пишут в системные каталоги. Проверяется копия
# скрипта, где эти каталоги перенесены в $ROOT.
ROOT="$WORK/root"
sed -E "s#(/etc/systemd/system|/run/systemd/system|/etc/sekvyr|/var/lib/sekvyr|/run/sekvyr|/opt/sekvyr-agent|/lib65/sekvyr|/usr/local/bin/sekvyr|/usr/bin/sekvyr)#$ROOT\\1#g" \
    "$HERE/install.sh" > "$WORK/install-root.sh"
cat > "$STUBS/systemctl" <<EOF
#!/bin/sh
echo "systemctl \$*" >> "$LOG"
[ "\$1" = is-active ] && exit "\${FAKE_ACTIVE_RC:-0}"
exit 0
EOF
printf '#!/bin/sh\nexit 0\n' > "$STUBS/sleep"
chmod 0755 "$STUBS/systemctl" "$STUBS/sleep"

# rooted <имя> <ожидаемый код> [аргументы install.sh]
rooted() {
    name="$1"; want="$2"; shift 2
    : > "$LOG"
    rc=0
    SEKVYR_LANG=en PATH="$STUBS:$PATH" sh "$WORK/install-root.sh" "$@" > "$WORK/out" 2>&1 || rc=$?
    if [ "$rc" != "$want" ]; then
        fail "$name: exit $rc, expected $want"
        sed 's/^/    /' "$WORK/out"
    fi
}

UNITS="$ROOT/etc/systemd/system"
# Нода с основным агентом и вторым экземпляром.
two_instances() {
    rm -rf "$ROOT"
    mkdir -p "$UNITS" "$ROOT/run/systemd/system" "$ROOT/etc/sekvyr" "$ROOT/var/lib/sekvyr" \
        "$ROOT/run/sekvyr" "$ROOT/opt/sekvyr-agent" "$ROOT/usr/local/bin" "$ROOT/usr/bin"
    fake_agent "$ROOT/opt/sekvyr-agent/sekvyr" "node-agent"
    echo '{"url":"https://panel.example","client_id":"m1"}' > "$ROOT/etc/sekvyr/agent.json"
    echo '{"url":"https://panel.example","client_id":"m1"}' > "$ROOT/etc/sekvyr/second.json"
    echo key > "$ROOT/var/lib/sekvyr/node.key"
    echo A=1 > "$ROOT/run/sekvyr/main.env"
    for pair in sekvyr-agent:agent sekvyr-second:second; do
        printf '[Service]\nExecStart=%s agent --config %s --interval 60s\n' \
            "$ROOT/opt/sekvyr-agent/sekvyr" "$ROOT/etc/sekvyr/${pair#*:}.json" > "$UNITS/${pair%%:*}.service"
    done
}
check_main_instance() {
    for file in "$UNITS/sekvyr-agent.service" "$ROOT/etc/sekvyr/agent.json" "$ROOT/var/lib/sekvyr/node.key" \
        "$ROOT/run/sekvyr/main.env" "$ROOT/opt/sekvyr-agent/sekvyr"; do
        [ -e "$file" ] || fail "$1: the main agent lost ${file#"$ROOT"}"
    done
}

# Снятие второго экземпляра не трогает основного, с --config и без него.
two_instances
rooted "uninstall the second instance" 0 --uninstall --unit sekvyr-second --config "$ROOT/etc/sekvyr/second.json"
check_main_instance "uninstall the second instance"
[ ! -e "$UNITS/sekvyr-second.service" ] || fail "uninstall the second instance: its unit is still there"
[ ! -e "$ROOT/etc/sekvyr/second.json" ] || fail "uninstall the second instance: its config is still there"
two_instances
rooted "uninstall by the unit name" 0 --uninstall --unit sekvyr-second
check_main_instance "uninstall by the unit name"
[ ! -e "$ROOT/etc/sekvyr/second.json" ] || fail "uninstall by the unit name: its config is still there"
# Опечатка в имени юнита не должна стоить конфига основному.
two_instances
rooted "uninstall an unknown unit" 0 --uninstall --unit sekvyr-secnod
check_main_instance "uninstall an unknown unit"

# Единственный агент снимается целиком, как раньше.
two_instances
rm -f "$UNITS/sekvyr-second.service"
rooted "uninstall the only agent" 0 --uninstall
for dir in etc/sekvyr var/lib/sekvyr run/sekvyr opt/sekvyr-agent; do
    [ ! -e "$ROOT/$dir" ] || fail "uninstall the only agent: $dir is still there"
done

# Конфиг не в /etc/sekvyr и файл значений в чужом каталоге: путь к конфигу
# берется из юнита, файлы убирает сам агент.
two_instances
rm -f "$UNITS/sekvyr-second.service"
mkdir -p "$ROOT/srv/x"
mv "$ROOT/etc/sekvyr/agent.json" "$ROOT/srv/x/agent.json"
printf '[Service]\nExecStart=%s agent --config %s --interval 60s\n' \
    "$ROOT/opt/sekvyr-agent/sekvyr" "$ROOT/srv/x/agent.json" > "$UNITS/sekvyr-agent.service"
export FAKE_LS="shop/prod /srv/app/shop.env"
rooted "uninstall with a config elsewhere" 0 --uninstall
unset FAKE_LS
[ ! -e "$ROOT/srv/x/agent.json" ] || fail "uninstall with a config elsewhere: the machine secret is still there"
grep -q "^node-agent rm --config $ROOT/srv/x/agent.json shop/prod" "$LOG" ||
    fail "uninstall with a config elsewhere: the values file was not removed"

# --config внутри команды после изменения - не конфиг агента: чужой файл или
# каталог по этому пути остается, свой конфиг уходит. Бинарь лежит в своем
# каталоге, и путь к нему известен только юниту.
for what in file dir; do
    two_instances
    rm -f "$UNITS/sekvyr-second.service"
    foreign="$ROOT/srv/caddy"
    mkdir -p "$ROOT/srv/bin"
    if [ "$what" = dir ]; then mkdir -p "$foreign"; else echo ':80' > "$foreign"; fi
    mv "$ROOT/opt/sekvyr-agent/sekvyr" "$ROOT/srv/bin/sekvyr"
    printf '[Service]\nExecStart=%s agent --config %s --interval 60s --on-change '"'"'x --config %s y'"'"'\n' \
        "$ROOT/srv/bin/sekvyr" "$ROOT/etc/sekvyr/agent.json" "$foreign" > "$UNITS/sekvyr-agent.service"
    rooted "uninstall with --config in the command ($what)" 0 --uninstall
    [ -e "$foreign" ] || fail "uninstall with --config in the command: a foreign $what was deleted"
    [ ! -e "$ROOT/etc/sekvyr" ] || fail "uninstall with --config in the command ($what): the machine secret is still there"
    [ ! -e "$ROOT/srv/bin" ] || fail "uninstall with --config in the command ($what): the binary is still there"
done
# То же у второго экземпляра. Его proxy.env лежит в своем каталоге и уходит,
# а общий с основным остается.
two_instances
mkdir -p "$ROOT/srv/x"
mv "$ROOT/etc/sekvyr/second.json" "$ROOT/srv/x/second.json"
echo ':80' > "$ROOT/srv/caddy"
echo HTTPS_PROXY=x > "$ROOT/srv/x/proxy.env"
echo HTTPS_PROXY=x > "$ROOT/etc/sekvyr/proxy.env"
printf '[Service]\nExecStart=%s agent --config %s --interval 60s --on-change '"'"'x --config %s y'"'"'\n' \
    "$ROOT/opt/sekvyr-agent/sekvyr" "$ROOT/srv/x/second.json" "$ROOT/srv/caddy" > "$UNITS/sekvyr-second.service"
rooted "uninstall the second with --config in the command" 0 --uninstall --unit sekvyr-second
check_main_instance "uninstall the second with --config in the command"
[ -e "$ROOT/srv/caddy" ] || fail "uninstall the second: a foreign file was deleted"
[ -e "$ROOT/etc/sekvyr/proxy.env" ] || fail "uninstall the second: the main agent lost proxy.env"
[ ! -e "$ROOT/srv/x/second.json" ] || fail "uninstall the second: its config is still there"
[ ! -e "$ROOT/srv/x/proxy.env" ] || fail "uninstall the second: its proxy.env is still there"

# Общий /run/sekvyr: пока экземпляров несколько, остановка одного его не
# удаляет. У старого юнита основного агента это исправляется до остановки.
two_instances
echo 'RuntimeDirectoryPreserve=restart' >> "$UNITS/sekvyr-agent.service"
cat > "$STUBS/systemctl" <<EOF
#!/bin/sh
echo "systemctl \$*" >> "$LOG"
[ "\$1" = disable ] && grep RuntimeDirectoryPreserve "$UNITS/sekvyr-agent.service" >> "$LOG"
[ "\$1" = is-active ] && exit "\${FAKE_ACTIVE_RC:-0}"
exit 0
EOF
rooted "uninstall the main agent" 0 --uninstall --unit sekvyr-agent
grep -q '^RuntimeDirectoryPreserve=yes$' "$LOG" || fail "uninstall the main agent: /run/sekvyr was not kept"
[ -e "$ROOT/run/sekvyr/main.env" ] || fail "uninstall the main agent: files of the second instance are gone"
two_instances
echo 'RuntimeDirectoryPreserve=restart' >> "$UNITS/sekvyr-agent.service"
rooted "second instance" 0 --url https://panel.example --unit sekvyr-second --config "$ROOT/etc/sekvyr/second.json"
grep -q '^RuntimeDirectoryPreserve=yes$' "$UNITS/sekvyr-agent.service" || fail "second instance: the main unit still removes /run/sekvyr"
two_instances
rm -f "$UNITS/sekvyr-second.service"
rooted "the only instance" 0 --url https://panel.example
grep -q '^RuntimeDirectoryPreserve=restart$' "$UNITS/sekvyr-agent.service" || fail "the only instance: files survive a stop"

# Интервал без единицы: отказ до любых изменений.
two_instances
rooted "interval without a unit" 2 --url https://panel.example --interval 60
[ ! -s "$LOG" ] || fail "interval without a unit: something was run"
# Относительный путь службе не подходит: она работает из /.
two_instances
rooted "relative --out" 2 --url https://panel.example --out shop.env
[ ! -s "$LOG" ] || fail "relative --out: something was run"
two_instances
rooted "valid interval" 0 --url https://panel.example --interval 1m30s
grep -q -- '--interval 1m30s' "$UNITS/sekvyr-agent.service" || fail "valid interval: not in the unit"

# Служба, которая не поднялась, - не успешная установка.
two_instances
export FAKE_ACTIVE_RC=3
rooted "service does not start" 1 --url https://panel.example
unset FAKE_ACTIVE_RC
grep -q 'the unit is running' "$WORK/out" && fail "service does not start: reported as running"

if [ "$FAILED" = 0 ]; then
    echo "install.sh: all cases passed"
fi
exit "$FAILED"
