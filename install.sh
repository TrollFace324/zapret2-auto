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
    nft --check -f - <<'NFT' || die 'Ядро не поддерживает необходимые правила nftables/NFQUEUE.'
add table inet zapret2
add chain inet zapret2 probe
add rule inet zapret2 probe tcp dport 443 ct original packets 1-20 queue num 300 bypass
NFT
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
    local pid
    [[ -r /run/nfqws2_1.pid ]] && read -r pid < /run/nfqws2_1.pid || return 1
    [[ $pid =~ ^[0-9]+$ && -r /proc/$pid/comm ]] || return 1
    [[ $(<"/proc/$pid/comm") == nfqws2 ]] || return 1
    if [[ -r $queue ]]; then
        awk '$1 == 300 && $2 == pid {ok=1} END {exit !ok}' pid="$pid" "$queue" || return 1
    fi
    nft -n list table inet zapret2 2>/dev/null |
        grep -Eq 'dport .*queue .*[^0-9]300([^0-9]|$)'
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
case $state in
    active) /opt/zapret2/healthcheck ;;
    inactive) ;;
    *) echo 'Проверь журнал командой zapret2 logs.' >&2; exit 1 ;;
esac
CONTROL
    chmod 0755 "$1"
}

main() {
    (( $# == 0 )) || die 'Установщик запускается без аргументов.'
    (( EUID == 0 )) || die 'Выполни sudo -i и запусти команду установки повторно.'
    if [[ $(uname -s) != Linux || ! -d /run/systemd/system ]] || ! has systemctl; then
        die 'Нужен Linux с запущенным systemd.'
    fi
    has flock || die 'Для блокировки установки нужен flock из util-linux.'
    exec 9>/run/zapret2-auto.lock
    flock -n 9 || die 'Установка уже выполняется.'
    if [[ -f $root/.zapret2-auto && -x $ctl && -f $unit ]]; then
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
    echo 'Управление — zapret2 status | on | off | start | stop | restart | logs'
}

main "$@"
