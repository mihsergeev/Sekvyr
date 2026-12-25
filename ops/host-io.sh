# The panel owns its mounted data directory. Host jobs must treat its files as input.
read_host_state() {
    dd if="$1" iflag=nofollow,nonblock bs=8192 count=1 status=none 2>/dev/null
}

regular_or_absent() {
    [ ! -L "$1" ] && { [ ! -e "$1" ] || [ -f "$1" ]; }
}

write_host_state() (
    state="$1"
    umask "$2"
    # dd creates the staging file exclusively. Rename replaces the final entry
    # without opening it, even when the panel has made it a symlink.
    stage=$(mktemp -u -- "$state.XXXXXXXXXX") || exit 1
    trap 'rm -f -- "$stage"' EXIT
    dd of="$stage" conv=excl status=none && mv -fT -- "$stage" "$state"
)

# Python of the panel image, past its entrypoint: that one prints to stdout and
# drops to uid 10001. Callers set DC first. A running backend is used as it is:
# `compose run` starts a second copy on the same networks, and a site that pins
# the backend to a fixed address got "Address already in use" on every backup.
# Running is not enough: a backend that restarts in a loop (old code on a newer
# schema, exactly when a restore is needed) died in the middle of the command.
# It never becomes healthy.
panel_python() {
    if [ "$($DC ps --status running --format '{{.Health}}' backend </dev/null 2>/dev/null)" = healthy ]; then
        $DC exec -T backend python "$@"
    else
        $DC run --rm --no-deps -T --entrypoint python backend "$@"
    fi
}

# A setting from the environment, otherwise its line in the panel .env ($APP).
# .env is never executed: the value is taken as it is, without substitutions.
# Of a repeated key the last line counts, as in compose.
setting() {
    _v="$(printenv "$1" 2>/dev/null || true)"
    if [ -z "$_v" ] && [ -r "$APP/.env" ]; then
        # Read as compose reads it: export, an indent and spaces around the sign
        # are allowed, a comment at the end of the line (KEEP=14  # two weeks) is
        # cut off, and a # inside quotes belongs to the value. The jump to :v only
        # clears the flag that t looks at.
        _v="$(grep -E "^[[:space:]]*(export[[:space:]]+)?$1[[:space:]]*=" "$APP/.env" | tail -n 1 | sed \
            -e 's/^[^=]*=[[:space:]]*//;tv' -e ':v' \
            -e "s/^'\([^']*\)'.*/\1/;t" -e 's/^"\([^"]*\)".*/\1/;t' \
            -e 's/[[:space:]]#.*$//' -e 's/[[:space:]]*$//')"
    fi
    printf '%s' "${_v:-$2}"
}

heartbeat_field() {
    printf '%s\n' "$1" | sed -n "/^$2=/{s/^[^=]*=//;p;q;}"
}

curl_option() {
    value=$(printf '%s' "$2" | tr '\r\n' '  ' | sed 's/\\/\\\\/g; s/"/\\"/g')
    printf '%s = "%s"\n' "$1" "$value"
}

# Succeeds only for an address on the public internet, as getent prints it.
public_address() {
    case "$1" in
        *:*)
            # Of IPv6 only 2000::/3 is public. Teredo, documentation and 6to4
            # ranges inside it are not a destination for an alert.
            case "$1" in
                2001::*|2001:0:*|2001:db8:*|2002:*) return 1 ;;
                [23][0-9a-f][0-9a-f][0-9a-f]:*) return 0 ;;
                *) return 1 ;;
            esac ;;
        0.*|10.*|127.*|169.254.*|192.168.*|192.0.0.*|192.0.2.*|198.1[89].*|198.51.100.*|203.0.113.*) return 1 ;;
        172.1[6-9].*|172.2[0-9].*|172.3[01].*) return 1 ;;
        100.6[4-9].*|100.[7-9][0-9].*|100.1[01][0-9].*|100.12[0-7].*) return 1 ;;
        22[4-9].*|2[3-5][0-9].*) return 1 ;;
        [0-9]*.[0-9]*.[0-9]*.[0-9]*) return 0 ;;
        *) return 1 ;;
    esac
}

# The heartbeat is written by the panel container, while this request leaves
# from the host as root: an address in it would reach services that listen only
# on this server or in its network. So an address the owner did not put in .env
# must be HTTPS on a public IP, the rule the panel applies to webhooks set in
# its interface. The checked addresses are handed to curl, so the name cannot
# resolve to another one in between.
public_alert_url() {
    printf '%s\n' "$1" | grep -Eqi '^https://[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?(/.*)?$' || return 1
    _host=$(printf '%s\n' "$1" | sed -e 's|^[^:]*://||' -e 's|/.*$||')
    _port=443
    case "$_host" in *:*) _port="${_host##*:}"; _host="${_host%%:*}" ;; esac
    _pinned=""
    for _ip in $(timeout 10 getent ahosts "$_host" 2>/dev/null | awk '!seen[$1]++ { print $1 }'); do
        public_address "$_ip" || return 1
        case "$_ip" in *:*) _ip="[$_ip]" ;; esac
        _pinned="${_pinned:+$_pinned,}$_ip"
    done
    [ -n "$_pinned" ] || return 1
    curl_option resolve "$_host:$_port:$_pinned" && curl_option url "$1"
}

# alert_url URL OWN: OWN is the address from .env (or the built-in one).
alert_url() {
    if [ "$1" = "$2" ]; then
        case "$1" in
            [Hh][Tt][Tt][Pp]://*|[Hh][Tt][Tt][Pp][Ss]://*) curl_option url "$1"; return ;;
        esac
    elif public_alert_url "$1"; then
        return 0
    fi
    msg "оповещение не отправлено: адрес канала ведет не на публичный HTTPS, а в .env панели такого нет" \
        "the alert was not sent: the channel address is not public HTTPS, and the panel .env does not have it" >&2
    return 1
}

alert_post() {
    # Keep the URL and any credentials out of argv, and ignore the host curlrc.
    status=$(curl -q --silent --globoff --proto '=http,https' --max-time 15 \
        --output /dev/null --write-out '%{http_code}' --config -) || return 1
    case "$status" in 2[0-9][0-9]) return 0 ;; *) return 1 ;; esac
}

send_host_alert() (
    heartbeat="$1" message="$2"
    token=$(heartbeat_field "$heartbeat" tg_token)
    chat=$(heartbeat_field "$heartbeat" tg_chat)
    api=$(heartbeat_field "$heartbeat" tg_api)
    hook=$(heartbeat_field "$heartbeat" webhook)
    own_api=$(setting SEKVYR_ALERT_TELEGRAM_API https://api.telegram.org)
    own_hook=$(setting SEKVYR_ALERT_WEBHOOK "")
    api="${api:-https://api.telegram.org}" own_api="${own_api%/}"
    [ "$api" != https://api.telegram.org ] || own_api="$api"
    delivered=1
    if [ -n "$token" ] && [ -n "$chat" ]; then
        {
            alert_url "${api%/}/bot$token/sendMessage" "$own_api/bot$token/sendMessage" &&
            curl_option data-urlencode "chat_id=$chat" &&
            curl_option data-urlencode "text=$message" &&
            curl_option data-urlencode 'disable_web_page_preview=true'
        } | alert_post && delivered=0
    fi
    if [ -n "$hook" ]; then
        json=$(printf '%s' "$message" | tr '\r\n\t' '   ' | sed 's/\\/\\\\/g; s/"/\\"/g')
        {
            alert_url "$hook" "$own_hook" &&
            curl_option header 'Content-Type: application/json' &&
            curl_option data "{\"text\": \"$json\"}"
        } | alert_post && delivered=0
    fi
    exit "$delivered"
)
