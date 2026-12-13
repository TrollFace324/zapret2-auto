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
readonly plugin=init.d/sysv/custom.d/40-zapret2-auto
readonly default_port=443
node_port=$default_port
mode=
youtube=
stage=
placed=0
committed=0

die() { printf 'Ошибка — %s\n' "$*" >&2; exit 1; }
has() { command -v "$1" >/dev/null 2>&1; }

choose_node_port() {
    local answer retry=0
    while true; do
        printf 'Введите TCP-порт ноды [%s] → ' "$default_port" >&2
        if ! read -r answer && [[ -z $answer ]]; then
            if (( retry )) || [[ -t 0 ]]; then die 'Ввод порта прерван.'; fi
        fi
        answer=${answer:-$default_port}
        if [[ $answer =~ ^[0-9]{1,5}$ ]] && (( 10#$answer >= 1 && 10#$answer <= 65535 )); then
            node_port=$((10#$answer))
            printf 'Выбран TCP-порт %s.\n' "$node_port"
            return
        fi
        echo 'Укажи целое число от 1 до 65535 или нажми Enter для выбора 443.' >&2
        retry=1
    done
}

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
add rule inet zapret2 probe tcp dport $node_port ct original packets 1-20 queue num 300 bypass
NFT
}

write_node() {
    local dir=$1 previous=${2:-client}
    [[ -r $dir/init.d/custom.d.examples.linux/40-webserver ]] ||
        die 'Не найден официальный серверный профиль.'
    if [[ $previous != node ]]; then
        [[ ! -e $dir/$plugin && ! -L $dir/$plugin && ! -e $dir/.client-config ]] ||
            die 'Обнаружены файлы предыдущего переключения. Проверь каталог zapret2.'
        cp -p "$dir/config" "$dir/.client-config"
        cat > "$dir/config" <<'NODE'
# zapret2-auto node
. "$ZAPRET_BASE/config.default"
FWTYPE=nftables
NFQWS2_ENABLE=0
DISABLE_IPV6=0
FILTER_TTL_EXPIRED_ICMP=0
ZAPRET2_NODE=1
NODE
    fi
    # Also migrate profiles that hardcoded 443 in the plugin.
    sed -i -e '/^ZAPRET2_NODE_PORT=/d' \
        -e "/^ZAPRET2_NODE=1$/a ZAPRET2_NODE_PORT=$node_port" "$dir/config"
    cat > "$dir/$plugin" <<'PLUGIN'
# Load the server strategy from the verified release. Reserve the existing
# unit's PID file and queue instead of launching a second client daemon.
[ "${ZAPRET2_NODE:-}" = 1 ] || return 0
DNUM_WEBSERVER=1
QNUM_WEBSERVER=300
WEBSERVER_PORTS=$ZAPRET2_NODE_PORT
. "$ZAPRET_BASE/init.d/custom.d.examples.linux/40-webserver"

# Only connections initiated by remote clients to the local listener.
# Do not queue locally initiated connections to a peer on the same port.
zapret_custom_firewall_nft()
{
    nft -f - <<RULES
add chain inet zapret2 node_in { type filter hook input priority 10; policy accept; }
flush chain inet zapret2 node_in
add rule inet zapret2 node_in iifname != "lo" tcp dport $ZAPRET2_NODE_PORT ct direction original counter queue num 300 bypass
add chain inet zapret2 node_out { type filter hook output priority 10; policy accept; }
flush chain inet zapret2 node_out
add rule inet zapret2 node_out oifname != "lo" tcp sport $ZAPRET2_NODE_PORT ct direction reply meta mark and $DESYNC_MARK == 0 counter queue num 300 bypass
RULES
}

zapret_custom_firewall_nft_flush()
{
    nft delete chain inet zapret2 node_in 2>/dev/null || :
    nft delete chain inet zapret2 node_out 2>/dev/null || :
}
PLUGIN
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
    local pid port
    [[ -r /run/nfqws2_1.pid ]] && read -r pid < /run/nfqws2_1.pid || return 1
    [[ $pid =~ ^[0-9]+$ && -r /proc/$pid/comm ]] || return 1
    [[ $(<"/proc/$pid/comm") == nfqws2 ]] || return 1
    if [[ -r $queue ]]; then
        awk '$1 == 300 && $2 == pid {ok=1} END {exit !ok}' pid="$pid" "$queue" || return 1
    fi
    if grep -qx 'ZAPRET2_NODE=1' /opt/zapret2/config; then
        port=$(sed -n 's/^ZAPRET2_NODE_PORT=//p' /opt/zapret2/config)
        [[ $port =~ ^[1-9][0-9]{0,4}$ && $port -le 65535 ]] || return 1
        grep -azqx -- '--server' "/proc/$pid/cmdline" || return 1
        nft -n list chain inet zapret2 node_in 2>/dev/null |
            grep -Eq "tcp dport $port .*queue .*[^0-9]300([^0-9]|$)" || return 1
        nft -n list chain inet zapret2 node_out 2>/dev/null |
            grep -Eq "tcp sport $port .*queue .*[^0-9]300([^0-9]|$)" || return 1
    else
        nft -n list table inet zapret2 2>/dev/null |
            grep -Eq 'dport .*queue .*[^0-9]300([^0-9]|$)' || return 1
        if grep -qx '# BEGIN zapret2-auto youtube' /opt/zapret2/config; then
            local key
            for key in tcp4 tcp6 udp4 udp6; do
                grep -azq "^--lua-desync=circular:key=yt_$key:" "/proc/$pid/cmdline" || return 1
            done
        fi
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

write_control() {
    cat > "$1" <<'CONTROL'
#!/usr/bin/env bash
set -euo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
unit=zapret2.service
case ${1:-status} in
    on|off|start|stop|restart|status|logs) ;;
    *) echo 'zapret2 {on|off|start|stop|restart|status|logs}' >&2; exit 2 ;;
esac
if (( EUID != 0 )); then echo 'Запусти команду от root или через sudo.' >&2; exit 1; fi
case ${1:-status} in
    on) systemctl start "$unit"; systemctl enable "$unit" ;;
    off) systemctl disable --now "$unit" ;;
    start|stop|restart) systemctl "$1" "$unit" ;;
    logs) exec journalctl -u "$unit" -n 80 --no-pager ;;
esac
state=$(systemctl is-active "$unit" || :)
boot=$(systemctl is-enabled "$unit" || :)
printf 'Состояние — %s\nАвтозапуск — %s\n' "$state" "$boot"
if grep -qx 'ZAPRET2_NODE=1' /opt/zapret2/config; then
    port=$(sed -n 's/^ZAPRET2_NODE_PORT=//p' /opt/zapret2/config)
    printf 'Режим — node (вход TCP %s)\n' "$port"
    if [[ $state == active ]]; then
        for chain in node_in node_out; do
            nft -n list chain inet zapret2 "$chain" |
                awk -v name="$chain" '/counter packets/ {for(i=1;i<=NF;i++) if($i=="packets") print name, $(i+1), "packets,", $(i+3), "bytes"}'
        done
    fi
else
    echo 'Режим — client (исходящие запросы)'
    if grep -qx '# BEGIN zapret2-auto youtube' /opt/zapret2/config; then
        echo 'YouTube — адаптивный профиль для googlevideo.com (TCP и QUIC, IPv4 и IPv6)'
    fi
fi
case $state in
    active) /opt/zapret2/healthcheck ;;
    inactive) ;;
    *) echo 'Проверь журнал командой zapret2 logs.' >&2; exit 1 ;;
esac
CONTROL
    chmod 0755 "$1"
}

switch_profile() (
    local previous=client running=0 enabled=0 backup candidate='' source_config
    [[ $(<"$root/.zapret2-auto") == "$version" ]] || die 'Другая версия zapret2. Автоматическая смена режима отменена.'
    if grep -qx 'ZAPRET2_NODE=1' "$root/config"; then previous=node; fi
    if [[ $previous == "$mode" && -z $youtube ]] &&
        { [[ $mode == client ]] || grep -qx "ZAPRET2_NODE_PORT=$node_port" "$root/config"; }; then
        "$ctl" on
        exit 0
    fi
    [[ -f $root/config && ! -L $root/config && -f $root/healthcheck ]] ||
        die 'Неподдерживаемая структура установки.'
    if [[ $previous == client ]]; then
        [[ ! -e $root/.client-config && ! -L $root/.client-config ]] || die 'Уже есть сохранённый профиль.'
        if [[ -n $(find "$root/init.d/sysv/custom.d" -maxdepth 1 -type f ! -name '.*' -print -quit) ]]; then
            die 'Обнаружены дополнительные скрипты custom.d. Проверь их перед переключением.'
        fi
    else
        [[ -f $root/.client-config && ! -L $root/.client-config && -f $root/$plugin && ! -L $root/$plugin ]] ||
            die 'Не найден сохранённый профиль клиента или скрипт ноды.'
    fi
    if [[ -n $youtube ]]; then
        source_config=$root/config
        if [[ $previous == node ]]; then source_config=$root/.client-config; fi
        candidate=$(mktemp "$root/.youtube.XXXXXXXX")
        trap 'rm -f -- "$candidate"' EXIT
        render_client "$source_config" "$candidate" "$youtube"
        if [[ $previous == client ]] && cmp -s "$root/config" "$candidate"; then
            "$ctl" on
            exit 0
        fi
    fi
    systemctl is-active --quiet zapret2.service && running=1
    systemctl is-enabled --quiet zapret2.service && enabled=1
    backup=$(mktemp -d /opt/.zapret2-switch.XXXXXXXX)
    cp -p "$root/config" "$root/healthcheck" "$ctl" "$backup/"
    if [[ $previous == node ]]; then cp -p "$root/.client-config" "$root/$plugin" "$backup/"; fi
    # Called by the EXIT trap in this subshell on a failed profile switch.
    # shellcheck disable=SC2317
    undo_switch() {
        local rc=$?
        trap - EXIT INT TERM
        set +e
        if [[ -n $candidate ]]; then rm -f -- "$candidate"; fi
        echo 'Возвращаю предыдущий профиль zapret2.' >&2
        systemctl stop zapret2.service
        cp -p "$backup/config" "$backup/healthcheck" "$root/"
        cp -p "$backup/zapret2" "$ctl"
        if [[ $previous == node ]]; then
            cp -p "$backup/.client-config" "$root/"
            cp -p "$backup/40-zapret2-auto" "$root/$plugin"
        else
            rm -f -- "$root/$plugin" "$root/.client-config"
        fi
        if (( ! enabled )); then systemctl disable zapret2.service; fi
        systemctl reset-failed zapret2.service 2>/dev/null
        if (( running )); then systemctl start zapret2.service; fi
        echo "Резервная копия — $backup" >&2
        exit "$rc"
    }
    systemctl stop zapret2.service
    trap undo_switch EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    if [[ $mode == node ]]; then
        write_node "$root" "$previous"
    elif [[ $previous == node ]]; then
        mv -T -- "$root/.client-config" "$root/config"
        rm -f -- "$root/$plugin"
    fi
    if [[ -n $candidate ]]; then mv -T -- "$candidate" "$root/config"; fi
    write_checks "$root"
    write_control "$ctl"
    "$ctl" on
    trap - EXIT INT TERM
    rm -rf -- "$backup"
)

main() {
    local usage='Укажи --node, --client, --youtube или --no-youtube.'
    (( $# <= 1 )) || die "$usage"
    case ${1:-} in
        --node) mode=node ;;
        --client) mode=client ;;
        --youtube) mode=client; youtube=on ;;
        --no-youtube) mode=client; youtube=off ;;
        '') ;;
        *) die "$usage" ;;
    esac
    (( EUID == 0 )) || die 'Выполни sudo -i и запусти команду установки повторно.'
    if [[ $(uname -s) != Linux || ! -d /run/systemd/system ]] || ! has systemctl; then
        die 'Нужен Linux с запущенным systemd.'
    fi
    if [[ $mode == node ]]; then choose_node_port; fi
    has flock || die 'Для блокировки установки нужен flock из util-linux.'
    exec 9>/run/zapret2-auto.lock
    flock -n 9 || die 'Установка уже выполняется.'
    if [[ -f $root/.zapret2-auto && -x $ctl && -f $unit ]]; then
        if [[ -n $mode ]]; then switch_profile; return; fi
        echo "zapret2 $(<"$root/.zapret2-auto") уже установлен. Настройки сохранены."
        "$ctl" status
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
    if [[ $mode == node ]]; then
        write_node "$tree"
    elif [[ $youtube != off ]]; then
        render_client "$tree/config" "$tree/.youtube" on
        mv -T -- "$tree/.youtube" "$tree/config"
    fi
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
    echo 'Управление — zapret2 status | on | off | start | stop | restart | logs'
}

main "$@"
