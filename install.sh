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

readonly relay=zapret2-race.service
readonly relay_unit=/etc/systemd/system/$relay
readonly capture=zapret2-transparent.service
readonly capture_unit=/etc/systemd/system/$capture
readonly race_digest=51d14b4c90fc72ebd818d809fae520c5c599768714fabda892c373acc41c3b33
readonly transparent_digest=e596221f978508d170c41a97a08ff8f9f169d9e6277bb89bd0ab39f28b65b447
readonly race_url=https://raw.githubusercontent.com/TrollFace324/zapret2-auto/8330f9ae0ba8159c27d92d142b433a71970b99d1/race.py

stage=
backup=
pending=
mode=fresh
youtube=on
main_active=1 main_enabled=1 relay_active=1 relay_enabled=1
had_relay=0 main_touched=0 relay_touched=0
had_capture=0 capture_active=0 capture_touched=0
swapped=0 placed=0 committed=0
declare -a written=()

die() { printf 'Ошибка — %s\n' "$*" >&2; exit 1; }
has() { command -v "$1" >/dev/null 2>&1; }

managed_relay() {
    [[ -f $relay_unit && ! -L $relay_unit ]] && grep -qx '# Managed by zapret2-auto' "$relay_unit"
}

managed_capture() {
    [[ -f $capture_unit && ! -L $capture_unit ]] && grep -qx '# Managed by zapret2-auto (transparent)' "$capture_unit"
}

start_relay() {
    local action=$1
    if systemctl "$action" "$relay" && systemctl is-active --quiet "$relay"; then
        return 0
    fi
    # Capture the actual reason before rollback removes the unit and its status.
    echo "Не удалось запустить $relay. Ниже последние сообщения службы." >&2
    journalctl -b -u "$relay" -n 25 --no-pager -o cat >&2 || :
    systemctl show "$relay" -p Result -p ExecMainStatus -p ExecMainCode >&2 || :
    return 1
}

# Use a sibling temporary file even when /usr/local, /etc and /opt are separate mounts.
replace_file() {
    local src=$1 dest=$2
    pending=$(mktemp "$dest.XXXXXXXX") || return 1
    cp -p -- "$src" "$pending" && mv -T -- "$pending" "$dest" || return 1
    pending=
}

publish() {
    local src=$1 dest=$2
    if cmp -s "$src" "$dest"; then return 0; fi
    if [[ -f $dest ]]; then cp -p -- "$dest" "$backup/${dest##*/}"; fi
    written+=("$dest")
    replace_file "$src" "$dest"
}

rollback() {
    local dest old failed=0
    echo 'Установка прервана. Восстанавливаю прежние файлы и службы.' >&2
    if (( capture_touched )); then systemctl stop "$capture" || failed=1; fi
    if (( relay_touched )); then
        systemctl stop "$relay" || failed=1
        if (( ! had_relay )); then systemctl disable "$relay" || failed=1; fi
    fi
    if (( main_touched )); then
        systemctl stop zapret2.service || failed=1
        if systemctl is-active --quiet zapret2.service; then
            echo "Служба всё ещё запущена. Файлы оставлены для диагностики, резервная копия $backup." >&2
            return 1
        fi
        if [[ $mode == fresh ]]; then
            systemctl disable zapret2.service || failed=1
            nft delete table inet zapret2 2>/dev/null || :
        fi
    fi
    for dest in "${written[@]}"; do
        old=$backup/${dest##*/}
        if [[ -f $old ]]; then
            replace_file "$old" "$dest" || failed=1
        else
            rm -f -- "$dest" || failed=1
        fi
    done
    if (( placed )); then mv -T -- "$root" "$stage/failed" || failed=1; fi
    if (( swapped )); then mv -T -- "$backup/previous" "$root" || failed=1; fi
    systemctl daemon-reload || failed=1
    if (( main_touched && main_active )) && [[ $mode != fresh ]]; then
        systemctl reset-failed zapret2.service 2>/dev/null || :
        systemctl start zapret2.service || failed=1
    fi
    if (( relay_touched && had_relay && relay_active )); then
        systemctl reset-failed "$relay" 2>/dev/null || :
        systemctl start "$relay" || failed=1
    fi
    if (( capture_touched && had_capture && capture_active )); then
        systemctl reset-failed "$capture" 2>/dev/null || :
        systemctl start "$capture" || failed=1
    fi
    if (( failed )); then
        echo "Не всё удалось восстановить. Проверь службы и резервную копию $backup." >&2
        return 1
    fi
    if [[ $mode != fresh ]] && (( main_active )) && systemctl is-active --quiet zapret2.service; then
        echo 'Прежняя установка восстановлена. Основная служба zapret2 активна.' >&2
    fi
}

cleanup() {
    local rc=$?
    trap - EXIT INT TERM
    set +e
    if [[ -n $pending ]]; then rm -f -- "$pending"; fi
    if (( ! committed && (placed || swapped || main_touched || relay_touched || capture_touched || ${#written[@]}) )); then
        rollback || exit 1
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
    has cmp || packages+=(diffutils)
    [[ -x /usr/bin/python3 ]] || packages+=(python3)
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
    for cmd in nft ip tar gzip curl sha256sum awk sed grep readlink cmp systemd-run /usr/bin/python3; do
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
    if [[ ${1:-off} == on ]]; then
        # SO_MARK identifies independent sockets. Ignore zapret's two reserved bits.
        echo '--filter-tcp=443 --filter-mark=0x005a3201/0x9fffffff --lua-desync=pass --new'
        echo '--filter-tcp=443 --filter-mark=0x005a3202/0x9fffffff --payload=tls_client_hello --lua-desync=multidisorder:pos=1,midsld --new'
        echo '--filter-tcp=443 --filter-mark=0x005a3203/0x9fffffff --payload=tls_client_hello --lua-desync=fake:blob=fake_default_tls:tcp_md5:tcp_seq=-10000 --lua-desync=multidisorder:pos=1,midsld --new'
    fi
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
        awk '/^MODE_FILTER=/ { ok=($0=="MODE_FILTER=none") } END { exit !ok }' "$output" ||
            die 'Профиль YouTube рассчитан на стандартный клиент с MODE_FILTER=none. Настройки фильтрации оставлены без изменений.'
        {
            echo '# BEGIN zapret2-auto youtube'
            echo 'NFQWS2_OPT="'
            youtube_rules "${4:-off}"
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
flag=/run/zapret2-race.ready
if [[ ${1:-} == cleanup ]]; then
    rm -f -- "$flag"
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
    if grep -q '^--filter-tcp=443 --filter-mark=0x005a3201/0x9fffffff ' /opt/zapret2/config; then
        for key in 1 2 3; do
            # nfqws2 may split the mask in argv in place while parsing.
            grep -azEq "^--filter-mark=0x005a320$key(/0x9fffffff)?$" "/proc/$pid/cmdline" || return 1
        done
        touch "$flag"
    else
        rm -f -- "$flag"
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

probe_mark() {
    # Test the kernel's actual SO_MARK check on an unconnected socket. Mirror the
    # service's dynamic user and grant exactly one capability to the short-lived probe.
    systemd-run --quiet --collect --wait --pipe -p DynamicUser=yes -p NoNewPrivileges=yes \
        -p "AmbientCapabilities=$1" -p "CapabilityBoundingSet=$1" -p RuntimeMaxSec=10 \
        /usr/bin/python3 -I -B -c 'import socket, sys
with socket.socket() as sock:
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, 0x005a3201)
    except PermissionError:
        sys.exit(77)' </dev/null >/dev/null
}

relay_capability() {
    local rc kernel
    if probe_mark CAP_NET_RAW; then
        echo CAP_NET_RAW
        return
    else
        rc=$?
    fi
    # Only a denied SO_MARK on pre-5.17 kernels warrants testing NET_ADMIN.
    # Some older vendor kernels already support NET_RAW via a backport.
    kernel=$(uname -r)
    if (( rc == 77 )) && [[ $kernel =~ ^([0-9]+)\.([0-9]+) ]] &&
        (( BASH_REMATCH[1] < 5 || (BASH_REMATCH[1] == 5 && BASH_REMATCH[2] < 17) )); then
        if probe_mark CAP_NET_ADMIN; then
            echo "Ядро $kernel требует CAP_NET_ADMIN для SO_MARK. Применяю это право только к реле." >&2
            echo CAP_NET_ADMIN
            return
        fi
    fi
    die "Не удалось проверить SO_MARK через systemd на ядре $kernel. Проверь доступные сетевые права. Службы не изменены."
}

write_relay_unit() {
    local capability=${2:-CAP_NET_RAW}
    cat > "$1" <<UNIT
# Managed by zapret2-auto
[Unit]
Description=Local googlevideo TLS relay
After=network.target zapret2.service
Wants=zapret2-transparent.service

[Service]
Type=notify
TimeoutStartSec=10
ExecStart=/usr/bin/python3 -I -B /opt/zapret2/race.py
RuntimeDirectory=zapret2-race
Restart=on-failure
RestartSec=3
DynamicUser=yes
AmbientCapabilities=$capability
CapabilityBoundingSet=$capability
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateDevices=yes
PrivateTmp=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
RestrictNamespaces=yes
LimitNOFILE=16384

[Install]
WantedBy=multi-user.target
UNIT
}

write_capture_unit() {
    cat > "$1" <<'UNIT'
# Managed by zapret2-auto (transparent)
[Unit]
Description=Local Remnawave TCP redirect for zapret2-auto
BindsTo=zapret2-race.service
PartOf=zapret2-race.service
After=zapret2-race.service

[Service]
Type=notify
TimeoutStartSec=15
TimeoutStopSec=10
RuntimeDirectory=zapret2-transparent
ExecStart=/usr/bin/python3 -I -B /opt/zapret2/transparent.py
ExecStopPost=/usr/bin/python3 -I -B /opt/zapret2/transparent.py --cleanup
Restart=on-failure
RestartSec=3
CapabilityBoundingSet=CAP_NET_ADMIN
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
PrivateDevices=yes
PrivateTmp=yes
RestrictAddressFamilies=AF_UNIX AF_NETLINK
RestrictNamespaces=yes
UNIT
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
readonly relay=zapret2-race.service
readonly relay_unit=/etc/systemd/system/$relay
readonly capture=zapret2-transparent.service
readonly capture_unit=/etc/systemd/system/$capture
HEADER
        declare -f die youtube_rules render_client managed_relay managed_capture start_relay
        cat <<'CONTROL'

set_youtube() (
    local setting=$1 dir state race=off
    [[ -f $root/config && ! -L $root/config ]] || die 'Не найден обычный файл config.'
    dir=$(mktemp -d "$root/.youtube.XXXXXXXX")
    trap 'rm -rf -- "$dir"' EXIT
    if [[ -f $root/race.py ]]; then race=on; fi
    render_client "$root/config" "$dir/new" "$setting" "$race"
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

enable_race() (
    if ! managed_relay || [[ ! -f $root/race.py ]]; then die 'Повтори команду установки для обновления реле.'; fi
    systemctl is-active --quiet "$unit" || die 'Сначала запусти zapret2 start.'
    if ! systemctl is-active --quiet "$relay"; then
        trap 'systemctl stop "$relay" || :' EXIT
        start_relay start
    fi
    set_youtube on
    "$root/healthcheck"
    [[ -f /run/zapret2-race.ready ]] || die 'Профили параллельного подключения не загружены.'
    systemctl enable "$relay"
    rm -f -- "$root/.race-paused"
    trap - EXIT
)

refresh_capture() {
    if managed_capture && systemctl is-active --quiet "$relay"; then
        systemctl restart "$capture" || die 'Проверь zapret2 transparent logs.'
    fi
}

transparent_status() {
    local file=/run/zapret2-transparent/status message lease
    if [[ -e $root/.transparent-off ]]; then
        echo 'Прозрачный режим выключен.'
    elif [[ -e $root/.race-paused || ! -f /run/zapret2-race.ready ]]; then
        echo 'Прозрачный режим приостановлен вместе с параллельными подключениями.'
    elif ! systemctl is-active --quiet "$capture" || [[ ! -s $file ]]; then
        echo 'Прозрачный режим не запущен. Проверь zapret2 transparent logs.'
    else
        message=$(<"$file")
        if [[ $message == 'Прозрачный режим активен'* ]]; then
            # Read the complete set. grep -q in a pipe can give nft SIGPIPE under pipefail.
            if ! lease=$(nft -n list set inet zapret2_auto_yt active 2>/dev/null) ||
                    ! grep -qw 443 <<< "$lease"; then
                echo 'Прозрачное перенаправление временно неактивно. Проверь zapret2 transparent logs.'
                return
            fi
            echo "$message"
            nft -n list chain inet zapret2_auto_yt output 2>/dev/null |
                awk '/redirect to/ { for(i=1;i<=NF;i++) if($i=="packets") total+=$(i+1) }
                    END {print "TCP-соединений на проверке с момента установки правил — " total+0}' || :
        else
            echo "$message"
        fi
    fi
}

transparent_control() {
    case ${1-status} in
        logs) exec journalctl -u "$capture" -u "$relay" -n 80 --no-pager -o cat ;;
        on|off)
            lock
            managed_capture || die 'Повтори команду установки для обновления прозрачного режима.'
            if [[ $1 == off ]]; then
                touch "$root/.transparent-off"
            else
                rm -f -- "$root/.transparent-off"
            fi
            refresh_capture ;;
        status) ;;
        *) usage ;;
    esac
    transparent_status
}

race_control() {
    local state
    case ${1-status} in
        logs) exec journalctl -u "$relay" -n 80 --no-pager ;;
        on) lock; enable_race; refresh_capture ;;
        first-reply)
            case ${2-status} in
                on|extended|preconnect|startup|off)
                    lock
                    managed_relay || die 'Локальное реле zapret2-auto не установлено.'
                    if [[ $2 == startup ]]; then
                        touch "$root/.race-startup"
                    else
                        rm -f -- "$root/.race-startup"
                    fi
                    if [[ $2 == preconnect || $2 == startup ]]; then
                        touch "$root/.race-preconnect"
                    else
                        rm -f -- "$root/.race-preconnect"
                    fi
                    if [[ $2 == extended || $2 == preconnect || $2 == startup ]]; then
                        touch "$root/.race-reuse"
                    else
                        rm -f -- "$root/.race-reuse"
                    fi
                    if [[ $2 != off ]]; then
                        touch "$root/.race-first-reply"
                    else
                        rm -f -- "$root/.race-first-reply"
                    fi ;;
                status) ;;
                *) usage ;;
            esac ;;
        off|stop)
            lock
            managed_relay || die 'Локальное реле zapret2-auto не установлено.'
            if [[ $1 == off ]]; then
                touch "$root/.race-paused"
                refresh_capture
            else
                systemctl disable --now "$relay"
            fi ;;
        status) ;;
        *) usage ;;
    esac
    state=$(systemctl is-active "$relay" || :)
    if [[ $state == inactive ]]; then
        echo 'Локальное реле остановлено.'
    elif [[ $state != active ]]; then
        die "Состояние реле — $state. Проверь zapret2 race logs."
    elif [[ -e $root/.race-paused || ! -f /run/zapret2-race.ready ]]; then
        echo 'SOCKS5 127.0.0.1:19083 — одно соединение с текущим профилем.'
    else
        echo 'SOCKS5 127.0.0.1:19083 — для googlevideo.com:443 до двух IP одновременно, три параллельные попытки на адрес.'
    fi
    if [[ -f $root/.race-first-reply ]]; then
        echo 'Ограничение ожидания первого ответа — включено (900 мс, только в режиме race on).'
        if [[ -f $root/.race-reuse ]]; then
            echo 'Повторное использование соединения — проверка после простоя включена.'
            if [[ -f $root/.race-preconnect ]]; then
                echo 'Заранее открытые соединения — проверка после первой крупной отправки включена (2 с).'
                if [[ -f $root/.race-startup ]]; then
                    echo 'Повторная отправка до первых 32 КиБ — проверка включена (1,5 с).'
                fi
            fi
        fi
    elif [[ ${1-} == first-reply ]]; then
        echo 'Ограничение ожидания первого ответа — выключено.'
    fi
    transparent_status
}

usage() {
    echo 'zapret2 {on|off|start|stop|restart|status|logs}' >&2
    echo 'zapret2 youtube {on|off|status}' >&2
    echo 'zapret2 race {on|off|stop|status|logs}' >&2
    echo 'zapret2 race first-reply {on|extended|preconnect|startup|off|status}' >&2
    echo 'zapret2 transparent {on|off|status|logs}' >&2
    exit 2
}

lock() {
    exec 9>/run/zapret2-auto.lock
    flock -n 9 || die 'Уже выполняется установка или изменение настроек.'
}

if (( EUID != 0 )); then die 'Запусти команду от root или через sudo.'; fi
command=${1-status}
case $command in
    transparent)
        (( $# <= 2 )) || usage
        shift
        transparent_control "$@"
        exit 0 ;;
    race)
        (( $# <= 2 )) || { [[ $2 == first-reply && $# == 3 ]] || usage; }
        shift
        race_control "$@"
        exit 0 ;;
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

service_state() {
    local state boot
    state=$(systemctl is-active "$1" || :)
    boot=$(systemctl is-enabled "$1" || :)
    case $state in
        active|failed) printf -v "$2" 1 ;;
        inactive) printf -v "$2" 0 ;;
        *) die "Служба $1 в состоянии $state. Повтори команду после перехода." ;;
    esac
    case $boot in
        enabled|enabled-runtime) printf -v "$3" 1 ;;
        disabled) printf -v "$3" 0 ;;
        *) die "Неизвестный режим автозапуска $1 ($boot)." ;;
    esac
}

inspect_install() {
    local path old
    if [[ -f $root/.zapret2-auto ]]; then
        [[ -d $root && ! -L $root && -x $ctl ]] || die 'Неподдерживаемая структура установки.'
        for path in "$root/.zapret2-auto" "$root/config" "$root/healthcheck" "$ctl" "$unit"; do
            [[ -f $path && ! -L $path ]] || die "Проверь файл $path."
        done
        if grep -qx 'ZAPRET2_NODE=1' "$root/config"; then
            echo 'Сохранён прежний режим входного порта VPN. Для него исходящее реле не устанавливается.'
            exit 0
        fi
        old=$(<"$root/.zapret2-auto")
        if [[ $old == "$version" ]]; then
            mode=update
        elif [[ $old =~ ^v1\.0\.[0-8]$ ]]; then
            mode=upgrade
        else
            die "Неизвестная или более новая версия $old. Существующая установка сохранена."
        fi
        echo "Обновляю zapret2-auto ($old)."
        service_state zapret2.service main_active main_enabled
        # The first releases had no YouTube toggle. Only a later client can have opted out.
        if ! grep -qx '# BEGIN zapret2-auto youtube' "$root/config"; then
            if grep -Eq 'YouTube|zapret2-auto youtube' "$ctl" "$root/healthcheck" ||
                ! grep -qx 'MODE_FILTER=none' "$root/config"; then
                youtube=off
            fi
        fi
    else
        for path in "$root" "$unit" "$ctl" /run/nfqws2_1.pid /etc/init.d/zapret2; do
            [[ ! -e $path && ! -L $path ]] || die "Уже существует $path. Установка остановлена."
        done
        [[ $(systemctl show -p LoadState --value zapret2.service) == not-found ]] ||
            die 'Обнаружена другая служба zapret2.'
        if systemctl is-active --quiet zapret.service; then die 'Уже работает zapret первой версии.'; fi
    fi

    if [[ -e $relay_unit || -L $relay_unit ]]; then
        if [[ $mode == fresh ]] || ! managed_relay; then die "Занят $relay_unit."; fi
        had_relay=1
        service_state "$relay" relay_active relay_enabled
    else
        [[ $(systemctl show -p LoadState --value "$relay") == not-found ]] ||
            die "Обнаружена другая служба $relay."
        relay_active=$main_active
        relay_enabled=$main_enabled
    fi
    if [[ -e $root/race.py || -L $root/race.py ]]; then
        [[ $had_relay == 1 && -f $root/race.py && ! -L $root/race.py ]] ||
            die "Проверь существующий $root/race.py."
    fi
    if [[ -e $capture_unit || -L $capture_unit ]]; then
        if [[ $mode == fresh ]] || ! managed_capture; then die "Занят $capture_unit."; fi
        had_capture=1
        if systemctl is-active --quiet "$capture"; then capture_active=1; fi
    else
        [[ $(systemctl show -p LoadState --value "$capture") == not-found ]] ||
            die "Обнаружена другая служба $capture."
    fi
    if [[ -e $root/transparent.py || -L $root/transparent.py ]]; then
        [[ $had_capture == 1 && -f $root/transparent.py && ! -L $root/transparent.py ]] ||
            die "Проверь существующий $root/transparent.py."
    fi
}

prepare_python() {
    local file=$1 expected=$2 source=$3
    if [[ -f $root/$file ]] && printf '%s  %s\n' "$expected" "$root/$file" | sha256sum -c --status -; then
        cp -- "$root/$file" "$stage/$file"
    else
        echo "Скачиваю $file…"
        curl -q --proto '=https' --proto-redir '=https' -fsSL --retry 3 \
            --connect-timeout 15 --max-time 90 "$source" -o "$stage/$file"
    fi
    printf '%s  %s\n' "$expected" "$stage/$file" | sha256sum -c --status - ||
        die "Не совпала контрольная сумма $file. Повтори команду установки."
    chmod 0644 "$stage/$file"
    /usr/bin/python3 -I -B -c 'import socket, sys
if sys.version_info < (3, 9) or not hasattr(socket, "SO_MARK"):
    sys.exit("Нужен Python 3.9+ с SO_MARK.")
with open(sys.argv[1], "rb") as f:
    compile(f.read(), sys.argv[1], "exec")' "$stage/$file"
}

prepare_relay() {
    local capability
    prepare_python race.py "$race_digest" "$race_url"
    prepare_python transparent.py "$transparent_digest" "${race_url%/*}/transparent.py"
    capability=$(relay_capability)
    write_relay_unit "$stage/relay" "$capability"
    write_capture_unit "$stage/capture"
}

prepare_release() {
    local tree=$stage/zapret2-$version
    echo "Скачиваю bol-van/zapret2 $version и проверяю SHA-256…"
    curl -q --proto '=https' --proto-redir '=https' -fsSL --retry 3 \
        --connect-timeout 15 --max-time 180 "$url" -o "$stage/release.tar.gz"
    printf '%s  %s\n' "$digest" "$stage/release.tar.gz" | sha256sum -c -
    tar --no-same-owner --no-same-permissions -xzf "$stage/release.tar.gz" -C "$stage"
    (cd "$tree" && sh ./install_bin.sh)
    "$tree/nfq2/nfqws2" --version
    if [[ $mode == fresh ]]; then
        sed -e 's/^#FWTYPE=iptables$/FWTYPE=nftables/' \
            -e 's/^NFQWS2_ENABLE=0$/NFQWS2_ENABLE=1/' \
            -e 's/^DISABLE_IPV6=1$/DISABLE_IPV6=0/' \
            "$tree/config.default" > "$stage/base"
        grep -qx 'NFQWS2_ENABLE=1' "$stage/base"
        grep -qx 'FWTYPE=nftables' "$stage/base"
        sed -e '/^\[Unit\]$/a Description=zapret2 (nfqws2)' \
            -e '/^Type=forking$/a PIDFile=/run/nfqws2_1.pid' \
            -e '/^ExecStart=/a ExecStartPost=/opt/zapret2/healthcheck' \
            -e '/^ExecStop=/a ExecStopPost=/opt/zapret2/healthcheck cleanup' \
            "$tree/init.d/systemd/zapret2.service" > "$stage/service"
    else
        # Keep user lists, hooks and local state. The old tree is also retained in full.
        local path
        for path in .race-paused .race-first-reply .race-reuse .race-preconnect .race-startup .transparent-off .client-config; do
            if [[ -f $root/$path && ! -L $root/$path ]]; then cp -p -- "$root/$path" "$tree/"; fi
        done
        if [[ -d $root/ipset ]]; then
            mkdir -p "$tree/ipset"
            for path in "$root"/ipset/*.{txt,txt.gz,ipset,ipset.gz}; do
                if [[ -f $path && ! -L $path ]]; then cp -p -- "$path" "$tree/ipset/"; fi
            done
        fi
        if [[ -d $root/init.d/sysv/custom.d ]]; then
            mkdir -p "$tree/init.d/sysv"
            cp -a -- "$root/init.d/sysv/custom.d" "$tree/init.d/sysv/"
        fi
    fi
    printf '%s\n' "$version" > "$tree/.zapret2-auto"
    chmod 0755 "$tree"
}

install_client() {
    local config=$root/config tree=$stage/zapret2-$version
    local restart_main=0 restart_relay=0 restart_capture=0 reload=0
    prepare_relay
    if [[ $mode != update ]]; then prepare_release; fi
    if [[ $mode == fresh ]]; then config=$stage/base; fi
    render_client "$config" "$stage/config" "$youtube" on
    write_checks "$stage"
    write_control "$stage/cli"

    # Stage and validate everything before stopping or replacing an existing service.
    if [[ $mode != update ]] || ! cmp -s "$root/config" "$stage/config"; then restart_main=1; fi
    if ! cmp -s "$stage/relay" "$relay_unit"; then restart_relay=1; reload=1; fi
    if ! cmp -s "$stage/race.py" "$root/race.py"; then restart_relay=1; fi
    if ! cmp -s "$stage/capture" "$capture_unit"; then restart_capture=1; reload=1; fi
    if ! cmp -s "$stage/transparent.py" "$root/transparent.py"; then restart_capture=1; fi
    if [[ $mode == upgrade ]]; then
        backup=$(mktemp -d /opt/.zapret2-backup.XXXXXXXX)
        if (( main_active )); then
            main_touched=1
            systemctl stop zapret2.service
        fi
        mv -T -- "$root" "$backup/previous"
        swapped=1
    else
        backup=$stage/backup
        mkdir "$backup"
    fi
    if [[ $mode != update ]]; then
        mv -T -- "$stage/config" "$tree/config"
        mv -T -- "$stage/healthcheck" "$tree/healthcheck"
        mv -T -- "$stage/race.py" "$tree/race.py"
        mv -T -- "$stage/transparent.py" "$tree/transparent.py"
        mv -T -- "$tree" "$root"
        placed=1
    else
        publish "$stage/config" "$root/config"
        publish "$stage/healthcheck" "$root/healthcheck"
        publish "$stage/race.py" "$root/race.py"
        publish "$stage/transparent.py" "$root/transparent.py"
    fi
    publish "$stage/cli" "$ctl"
    if [[ $mode == fresh ]]; then publish "$stage/service" "$unit"; reload=1; fi
    publish "$stage/relay" "$relay_unit"
    publish "$stage/capture" "$capture_unit"
    if (( reload )); then systemctl daemon-reload; fi

    if (( main_active )); then
        if [[ $mode != update ]] || ! systemctl is-active --quiet zapret2.service; then
            main_touched=1
            systemctl start zapret2.service
        elif (( restart_main )); then
            main_touched=1
            systemctl restart zapret2.service
        fi
        "$root/healthcheck"
    fi
    if [[ $mode == fresh ]]; then systemctl enable zapret2.service; fi
    if (( relay_active )); then
        if (( ! had_relay )) || ! systemctl is-active --quiet "$relay"; then
            relay_touched=1
            capture_touched=1
            start_relay start
        elif (( restart_relay )); then
            relay_touched=1
            capture_touched=1
            start_relay restart
        fi
        if (( restart_capture && ! relay_touched )); then
            capture_touched=1
            systemctl restart "$capture"
        elif ! systemctl is-active --quiet "$capture"; then
            capture_touched=1
            systemctl start "$capture"
        fi
    fi
    if (( ! had_relay && relay_enabled )); then
        relay_touched=1
        systemctl enable "$relay"
    fi
    if (( main_enabled )); then systemctl is-enabled --quiet zapret2.service; fi
    if (( relay_enabled )); then systemctl is-enabled --quiet "$relay"; fi
    "$ctl" status
    "$ctl" race status
    committed=1
    if [[ $mode == upgrade ]]; then echo "Прежняя версия сохранена в $backup/previous."; fi
    echo "Готово. Установлен zapret2 $version."
    echo 'Управление — zapret2 status | youtube status | race status | transparent status'
    echo 'Для прозрачного режима на Remnawave нужен исходящий DIRECT к YouTube. Настройки Xray не изменены.'
}

main() {
    (( $# == 0 )) || die 'Запусти установщик без аргументов.'
    (( EUID == 0 )) || die 'Выполни sudo -i и запусти команду установки повторно.'
    if [[ $(uname -s) != Linux || ! -d /run/systemd/system ]] || ! has systemctl; then
        die 'Нужен Linux с запущенным systemd.'
    fi
    has flock || die 'Для блокировки установки нужен flock из util-linux.'
    exec 9>/run/zapret2-auto.lock
    flock -n 9 || die 'Установка уже выполняется.'
    inspect_install
    dependencies
    if [[ $mode == fresh ]]; then check_network; fi
    mkdir -p /opt /usr/local/sbin
    trap cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    stage=$(mktemp -d /opt/.zapret2-install.XXXXXXXX)
    install_client
}

main "$@"
