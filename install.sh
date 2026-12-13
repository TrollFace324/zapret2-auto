#!/usr/bin/env bash
# Run as root. The final call only executes after Bash has read the complete installer.
set -Eeuo pipefail
umask 022
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C

readonly version=v1.0.9
readonly digest=00144e38f19ad1a82e5671310fcf854f0a27a7af3a17e2038b027336eb8caac6
readonly url="https://github.com/bol-van/zapret2/releases/download/$version/zapret2-$version.tar.gz"
readonly root=/opt/zapret2
readonly unit=/etc/systemd/system/zapret2.service
readonly ctl=/usr/local/sbin/zapret2

stage=
placed=0
committed=0

die() { printf 'Ошибка — %s\n' "$*" >&2; exit 1; }
has() { command -v "$1" >/dev/null 2>&1; }

cleanup() {
    local rc=$?
    trap - EXIT INT TERM
    set +e
    if (( placed && ! committed )); then
        echo 'Установка прервана. Отменяю изменения службы.' >&2
        if [[ -f $unit ]]; then
            systemctl disable --now zapret2.service >/dev/null 2>&1
            if systemctl is-active --quiet zapret2.service; then
                echo 'Служба ещё работает. Файлы оставлены для диагностики.' >&2
                exit 1
            fi
            nft delete table inet zapret2 2>/dev/null || true
        fi
        rm -f -- "$unit" "$ctl"
        if [[ -f $root/.zapret2-auto ]]; then
            mv -T -- "$root" "$stage/failed" || echo "Проверь $root вручную." >&2
        fi
        systemctl daemon-reload
    fi
    if [[ $stage == /opt/.zapret2-install.* ]]; then rm -rf -- "$stage"; fi
    exit "$rc"
}

dependencies() {
    local -a packages=()
    local ip_package=iproute2
    if has dnf; then ip_package=iproute; fi
    has nft || packages+=(nftables)
    has ip || packages+=("$ip_package")
    has tar || packages+=(tar)
    has gzip || packages+=(gzip)
    has curl || packages+=(curl)
    if (( ${#packages[@]} )); then
        if has apt-get; then
            export DEBIAN_FRONTEND=noninteractive
            apt-get update
            apt-get install -y --no-install-recommends "${packages[@]}" ca-certificates
        elif has dnf; then
            dnf install -y "${packages[@]}" ca-certificates
        else
            die "Установи пакеты и повтори запуск — ${packages[*]}"
        fi
    fi
    for cmd in nft ip tar gzip curl sha256sum awk sed grep readlink; do
        has "$cmd" || die "Отсутствует команда $cmd"
    done
}

check_network() {
    local tables
    tables=$(nft list tables) || die 'Нет доступа к nftables. Проверь права хоста и ядро.'
    if grep -qx 'table inet zapret2' <<< "$tables"; then
        die 'Таблица inet zapret2 уже существует. Проверь предыдущую установку.'
    fi
    if [[ -r /proc/net/netfilter/nfnetlink_queue ]] &&
        awk '$1 == 300 {busy=1} END {exit !busy}' /proc/net/netfilter/nfnetlink_queue; then
        die 'Очередь NFQUEUE 300 уже используется.'
    fi
    # --check validates a transaction without installing any rules.
    nft --check -f - <<NFT || die 'Ядро не поддерживает необходимые правила nftables/NFQUEUE.'
add table inet zapret2
add chain inet zapret2 probe
add rule inet zapret2 probe tcp dport 443 ct original packets 1-20 queue num 300 bypass
NFT
}

# Each circular instance keeps its own counters per full hostname. Give the
# detector both directions, then limit packet changes to outbound handshakes.
youtube_rules() {
    local family frag standard
    for family in 4 6; do
        echo "--filter-tcp=443 --filter-l3=ipv$family --filter-l7=tls --hostlist-domains=googlevideo.com"
        echo "--out-range=-s17844 --in-range=-s5556 --lua-desync=circular:key=yt_tcp$family:reqhost:fails=2:time=60:retrans=2:maxseq=16384"
        echo '--in-range=x --payload=tls_client_hello'
        echo '--lua-desync=multidisorder:pos=1,midsld:strategy=1'
        echo '--lua-desync=fake:blob=fake_default_tls:tcp_md5:tcp_seq=-10000:strategy=2 --lua-desync=multidisorder:pos=1,midsld:strategy=2 --new'

        echo "--filter-udp=443 --filter-l3=ipv$family --filter-l7=quic --hostlist-domains=googlevideo.com"
        echo "--out-range=-n5 --in-range=-n3 --lua-desync=circular:key=yt_udp$family:reqhost:fails=2:time=60:udp_out=4:udp_in=1"
        echo '--in-range=x --payload=quic_initial'
        # Fragmentation was more reliable on IPv6. Keep the upstream default
        # first on IPv4. Pair send and drop within the same strategy.
        if [[ $family == 6 ]]; then frag=1; standard=2; else frag=2; standard=1; fi
        echo "--lua-desync=send:ipfrag:ipfrag_pos_udp=16:strategy=$frag --lua-desync=drop:strategy=$frag"
        echo "--lua-desync=fake:blob=fake_default_quic:repeats=6:strategy=$standard --new"
    done
}

# Keep the original NFQWS2_OPT intact, including local customizations.
# Reject broken markers rather than deleting an unbounded part of the config.
render_client() {
    local input=$1 output=$2 setting=$3
    cp -p "$input" "$output"
    awk '
        $0 == "# BEGIN zapret2-auto youtube" { if (seen++) exit 2; inside=1; next }
        $0 == "# END zapret2-auto youtube" { if (!inside) exit 2; inside=0; next }
        !inside { print }
        END { if (inside) exit 2 }
    ' "$input" > "$output" || die 'Повреждён блок YouTube в конфигурации zapret2.'
    if [[ $setting == on ]]; then
        grep -qx 'MODE_FILTER=none' "$output" ||
            die 'Профиль YouTube рассчитан на стандартный клиент с MODE_FILTER=none. Настройки фильтрации оставлены без изменений.'
        {
            echo '# BEGIN zapret2-auto youtube'
            echo 'NFQWS2_OPT="'
            youtube_rules
            # Expand the original options at service startup.
            echo "\$NFQWS2_OPT\""
            echo '# END zapret2-auto youtube'
        } >> "$output"
    fi
    sh -n "$output"
}

write_checks() {
    cat > "$1/healthcheck" <<'CHECK'
#!/usr/bin/env bash
set -eu
export LC_ALL=C
if [[ ${1:-} == cleanup ]]; then
    # A failed ExecStartPost skips the regular ExecStop.
    if [[ ${SERVICE_RESULT:-} != success ]]; then
        exec /opt/zapret2/init.d/sysv/zapret2 stop-fw
    fi
    exit 0
fi
queue=/proc/net/netfilter/nfnetlink_queue
ready() {
    local pid key
    [[ -r /run/nfqws2_1.pid ]] && read -r pid < /run/nfqws2_1.pid || return 1
    [[ $pid =~ ^[0-9]+$ && -r /proc/$pid/comm ]] || return 1
    [[ $(<"/proc/$pid/comm") == nfqws2 ]] || return 1
    if [[ -r $queue ]]; then
        awk '$1 == 300 && $2 == pid {ok=1} END {exit !ok}' pid="$pid" "$queue" || return 1
    fi
    nft -n list table inet zapret2 2>/dev/null |
        grep -Eq 'dport .*queue .*[^0-9]300([^0-9]|$)' || return 1
    if grep -qx '# BEGIN zapret2-auto youtube' /opt/zapret2/config; then
        for key in tcp4 tcp6 udp4 udp6; do
            grep -azq "^--lua-desync=circular:key=yt_$key:" "/proc/$pid/cmdline" || return 1
        done
    elif grep -azq '^--lua-desync=circular:key=yt_' "/proc/$pid/cmdline"; then
        return 1
    fi
    return 0
}
for ((i=0; i<30; i++)); do
    if ready; then exit 0; fi
    sleep 0.1
done
echo 'Ошибка проверки nfqws2, очереди 300 или правил nftables.' >&2
exit 1
CHECK
    chmod 0755 "$1/healthcheck"
}

# Bundle the same renderer in the installed command so toggles work offline.
write_control() {
    {
        cat <<'HEADER'
#!/usr/bin/env bash
set -euo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C
readonly root=/opt/zapret2
readonly unit=zapret2.service
HEADER
        declare -f die youtube_rules render_client
        cat <<'CONTROL'

set_youtube() (
    local setting=$1 dir state
    [[ -f $root/config && ! -L $root/config ]] || die 'Не найден обычный файл config.'
    dir=$(mktemp -d "$root/.youtube.XXXXXXXX")
    trap 'rm -rf -- "$dir"' EXIT
    render_client "$root/config" "$dir/new" "$setting"
    if cmp -s "$root/config" "$dir/new"; then exit 0; fi
    state=$(systemctl is-active "$unit" || :)
    case $state in
        active|inactive|failed) ;;
        *) die "Служба в состоянии $state. Повтори команду после перехода." ;;
    esac
    cp -p "$root/config" "$dir/original"
    # shellcheck disable=SC2317
    restore() {
        local rc=$?
        trap - EXIT INT TERM
        echo 'Возвращаю предыдущие настройки YouTube.' >&2
        if mv -T -- "$dir/original" "$root/config"; then
            rm -rf -- "$dir"
            if [[ $state == active ]]; then
                systemctl reset-failed "$unit" 2>/dev/null || :
                systemctl restart "$unit" || echo 'Проверь службу командой zapret2 logs.' >&2
            fi
        else
            echo "Резервная копия — $dir/original" >&2
        fi
        exit "$rc"
    }
    trap restore EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    mv -T -- "$dir/new" "$root/config"
    if [[ $state == active ]]; then
        systemctl restart "$unit"
        "$root/healthcheck"
    fi
    trap - EXIT INT TERM
    rm -rf -- "$dir"
)

usage() {
    echo 'zapret2 {on|off|start|stop|restart|status|logs}' >&2
    echo 'zapret2 youtube {on|off|status}' >&2
    exit 2
}

lock() {
    exec 9>/run/zapret2-auto.lock
    flock -n 9 || die 'Уже выполняется установка или изменение настроек.'
}

if (( EUID != 0 )); then die 'Запусти команду от root или через sudo.'; fi
command=${1-status}
case $command in
    youtube)
        (( $# <= 2 )) || usage
        case ${2-status} in on|off|status) ;; *) usage ;; esac ;;
    on|off|start|stop|restart|status|logs) (( $# <= 1 )) || usage ;;
    *) usage ;;
esac
case $command in
    logs) exec journalctl -u "$unit" -n 80 --no-pager ;;
    status) ;;
    youtube)
        if [[ ${2-status} != status ]]; then
            lock
            set_youtube "$2"
        fi ;;
    *)
        lock
        case $command in
            on) systemctl start "$unit"; systemctl enable "$unit" ;;
            off) systemctl disable --now "$unit" ;;
            start|stop|restart) systemctl "$command" "$unit" ;;
        esac ;;
esac
state=$(systemctl is-active "$unit" || :)
boot=$(systemctl is-enabled "$unit" || :)
printf 'Состояние — %s\nАвтозапуск — %s\n' "$state" "$boot"
if grep -qx '# BEGIN zapret2-auto youtube' "$root/config"; then
    echo 'YouTube — включён (адаптивный профиль для googlevideo.com)'
else
    echo 'YouTube — выключен (обычный профиль)'
fi
case $state in
    active) "$root/healthcheck" ;;
    inactive) ;;
    *) die 'Проверь журнал командой zapret2 logs.' ;;
esac
CONTROL
    } > "$1"
    bash -n "$1"
    chmod 0755 "$1"
}

# Update the local commands even if the existing client needs no config change.
# Publish each executable by rename. Do not truncate a running script.
upgrade_client() (
    local dir cli
    [[ $(<"$root/.zapret2-auto") == "$version" ]] || die 'Другая версия zapret2. Существующая установка сохранена.'
    [[ -f $root/config && ! -L $root/config && -f $root/healthcheck && ! -L $root/healthcheck && ! -L $ctl ]] ||
        die 'Неподдерживаемая структура установки.'
    if grep -qx 'ZAPRET2_NODE=1' "$root/config"; then
        echo 'Обнаружена прежняя настройка входного порта. Оставляю её без изменений.'
        "$ctl" status
        exit 0
    fi
    dir=$(mktemp -d "$root/.upgrade.XXXXXXXX")
    trap 'rm -rf -- "$dir"' EXIT
    cli=$(mktemp "$ctl.XXXXXXXX")
    trap 'rm -rf -- "$dir"; rm -f -- "$cli"' EXIT
    write_control "$cli"
    write_checks "$dir"
    "$cli" status
    if ! cmp -s "$dir/healthcheck" "$root/healthcheck"; then
        mv -T -- "$dir/healthcheck" "$root/healthcheck"
    fi
    if ! cmp -s "$cli" "$ctl"; then mv -T -- "$cli" "$ctl"; fi
    echo 'Команды управления обновлены. Настройки и состояние службы сохранены.'
)

main() {
    (( $# == 0 )) || die 'Запусти установщик без аргументов. Для управления профилем используй zapret2 youtube on или zapret2 youtube off.'
    (( EUID == 0 )) || die 'Выполни sudo -i и запусти команду установки повторно.'
    if [[ $(uname -s) != Linux || ! -d /run/systemd/system ]] || ! has systemctl; then
        die 'Нужен Linux с запущенным systemd.'
    fi
    has flock || die 'Для блокировки установки нужен flock из util-linux.'
    exec 9>/run/zapret2-auto.lock
    flock -n 9 || die 'Установка уже выполняется.'
    if [[ -f $root/.zapret2-auto && -x $ctl && -f $unit ]]; then
        upgrade_client
        return
    fi
    local path load tree
    for path in "$root" "$unit" "$ctl" /run/nfqws2_1.pid /etc/init.d/zapret2; do
        [[ ! -e $path && ! -L $path ]] || die "Уже существует $path. Установка остановлена."
    done
    load=$(systemctl show -p LoadState --value zapret2.service)
    [[ $load == not-found ]] || die "Обнаружена служба zapret2 ($load)."
    if systemctl is-active --quiet zapret.service; then die 'Уже работает zapret первой версии.'; fi

    trap cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    dependencies
    check_network
    mkdir -p /opt /usr/local/sbin
    stage=$(mktemp -d /opt/.zapret2-install.XXXXXXXX)
    tree=$stage/zapret2-$version
    echo "Скачиваю bol-van/zapret2 $version и проверяю SHA-256…"
    curl -q --proto '=https' --proto-redir '=https' -fsSL --retry 3 \
        --connect-timeout 15 --max-time 180 "$url" -o "$stage/release.tar.gz"
    printf '%s  %s\n' "$digest" "$stage/release.tar.gz" | sha256sum -c -
    tar --no-same-owner --no-same-permissions -xzf "$stage/release.tar.gz" -C "$stage"
    (cd "$tree" && sh ./install_bin.sh)
    "$tree/nfq2/nfqws2" --version
    sed -e 's/^#FWTYPE=iptables$/FWTYPE=nftables/' \
        -e 's/^NFQWS2_ENABLE=0$/NFQWS2_ENABLE=1/' \
        -e 's/^DISABLE_IPV6=1$/DISABLE_IPV6=0/' \
        "$tree/config.default" > "$tree/config"
    grep -qx 'NFQWS2_ENABLE=1' "$tree/config"
    grep -qx 'FWTYPE=nftables' "$tree/config"
    render_client "$tree/config" "$tree/.youtube" on
    mv -T -- "$tree/.youtube" "$tree/config"
    chmod 0755 "$tree"
    write_checks "$tree"
    write_control "$stage/cli"
    # Keep upstream start/stop and let systemd track the real worker.
    sed -e '/^\[Unit\]$/a Description=zapret2 (nfqws2)' \
        -e '/^Type=forking$/a PIDFile=/run/nfqws2_1.pid' \
        -e '/^ExecStart=/a ExecStartPost=/opt/zapret2/healthcheck' \
        -e '/^ExecStop=/a ExecStopPost=/opt/zapret2/healthcheck cleanup' \
        "$tree/init.d/systemd/zapret2.service" > "$stage/service"
    printf '%s\n' "$version" > "$tree/.zapret2-auto"
    mv -T -- "$tree" "$root"
    placed=1
    install -m 0755 "$stage/cli" "$ctl"
    install -m 0644 "$stage/service" "$unit"
    systemctl daemon-reload
    if ! systemctl start zapret2.service; then
        journalctl -u zapret2.service -n 30 --no-pager >&2 || true
        die 'Не удалось запустить zapret2.'
    fi
    systemctl is-active --quiet zapret2.service
    "$root/healthcheck"
    systemctl enable zapret2.service
    systemctl is-enabled --quiet zapret2.service
    committed=1
    echo 'Готово. Служба запущена, автозапуск включён.'
    "$ctl" status
    echo 'Служба — zapret2 status | on | off | start | stop | restart | logs'
    echo 'YouTube — zapret2 youtube on | off | status'
}

main "$@"
