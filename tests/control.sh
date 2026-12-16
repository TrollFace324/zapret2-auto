#!/usr/bin/env bash
# Exercise the installed CLI in a scratch directory with a fake service manager.
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck disable=SC1090
source <(sed '/^main "\$@"/,$d' install.sh)
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
export TEST_ROOT=$tmp
write_control "$tmp/cli"
write_checks "$tmp"
bash -n "$tmp/healthcheck"
sed -i -e "s|/opt/zapret2|$tmp|g" -e "s|/run/zapret2-|$tmp/zapret2-|g" \
    -e "s|/etc/systemd/system/|$tmp/|g" -e 's/(( EUID != 0 ))/false/' \
    -e "s|^export PATH=|export PATH=$tmp:|" "$tmp/cli"
cat > "$tmp/systemctl" <<'STUB'
#!/usr/bin/env bash
set -eu
cd "$TEST_ROOT"
echo "$*" >> calls
case "$1" in
    show) echo not-found ;;
    is-active)
        if [[ ${!#} == zapret2.service || -f active ]]; then echo active; else echo inactive; exit 3; fi ;;
    is-enabled) [[ -f enabled ]] ;;
    start|restart)
        if [[ $2 == zapret2-race.service ]]; then
            [[ ! -f fail-bind ]] || exit 8
            touch active
        elif [[ $2 == zapret2-transparent.service ]]; then
            [[ -f active ]] || exit 9
        elif [[ -f fail-config ]]; then
            rm fail-config
            exit 9
        fi ;;
    enable) touch enabled ;;
    disable) rm -f enabled active ;;
    stop) rm -f active ;;
    daemon-reload|reset-failed) ;;
    *) exit 30 ;;
esac
STUB
cat > "$tmp/healthcheck" <<'STUB'
#!/usr/bin/env bash
set -eu
cd "$TEST_ROOT"
if grep -q '^--filter-tcp=443 --filter-mark=' config; then
    touch zapret2-race.ready
else
    rm -f zapret2-race.ready
fi
STUB
chmod +x "$tmp/systemctl" "$tmp/healthcheck"
printf 'MODE_FILTER=none\nNFQWS2_OPT="base"\n' > "$tmp/config"
cp "$tmp/config" "$tmp/original"
test_unit=$tmp/zapret2-race.service
cli=$tmp/cli

# The CLI controls an already installed relay and must leave an unrelated unit alone.
echo 'unrelated service' > "$test_unit"
if "$cli" race stop 2>/dev/null; then exit 1; fi
if "$cli" race on 2>/dev/null; then exit 1; fi
if "$cli" race first-reply on 2>/dev/null; then exit 1; fi
if "$cli" transparent on 2>/dev/null; then exit 1; fi
write_relay_unit "$test_unit"
write_capture_unit "$tmp/zapret2-transparent.service"
cp race.py "$tmp/race.py"
for failure in fail-bind fail-config; do
    touch "$tmp/$failure"
    if "$cli" race on 2>/dev/null; then exit 1; fi
    cmp "$tmp/original" "$tmp/config"
    [[ ! -e $tmp/enabled && ! -e $tmp/active ]]
    rm -f "$tmp/$failure"
done

"$cli" race on | grep 'три параллельные'
cmp race.py "$tmp/race.py"
[[ -f $tmp/enabled && -f $tmp/active ]]
[[ $(grep -c -- '--filter-mark=' "$tmp/config") == 3 ]]
if command -v systemd-analyze >/dev/null; then systemd-analyze verify "$test_unit" "$tmp/zapret2-transparent.service"; fi
"$cli" transparent off | grep 'выключен'
[[ -f $tmp/.transparent-off ]]
"$cli" transparent on >/dev/null
[[ ! -e $tmp/.transparent-off ]]
mkdir "$tmp/zapret2-transparent"
echo 'Прозрачный режим активен — Remnawave, TCP 443, IPv4/IPv6.' > "$tmp/zapret2-transparent/status"
cat > "$tmp/nft" <<'STUB'
#!/usr/bin/env bash
set -eu
case "$*" in
    '-n list set inet zapret2_auto_yt active')
        [[ ! -f $TEST_ROOT/expired ]] || exit 0
        echo 'elements = { 443 expires 10s }'
        # A reader exiting before the last write would incorrectly fail with SIGPIPE.
        printf '%262144s\n' '}' ;;
    '-n list chain inet zapret2_auto_yt output')
        echo 'counter packets 3 bytes 180 redirect to :19084'
        echo 'counter packets 5 bytes 300 redirect to :19084' ;;
    *) exit 20 ;;
esac
STUB
chmod +x "$tmp/nft"
"$cli" transparent status | grep 'установки правил — 8'
touch "$tmp/expired"
"$cli" transparent status | grep 'временно неактивно'
rm -f -- "$tmp/expired" "$tmp/nft" "$tmp/zapret2-transparent/status"
if "$cli" transparent unknown 2>/dev/null; then exit 1; fi
if "$cli" transparent on extra 2>/dev/null; then exit 1; fi
"$cli" race first-reply status | grep 'выключено'
if "$cli" race first-reply invalid 2>/dev/null; then exit 1; fi
if "$cli" race first-reply on extra 2>/dev/null; then exit 1; fi
if "$cli" race on extra 2>/dev/null; then exit 1; fi
[[ ! -e $tmp/.race-first-reply ]]
"$cli" race first-reply on | grep '900 мс'
[[ -f $tmp/.race-first-reply ]]
[[ ! -e $tmp/.race-reuse ]]
"$cli" race first-reply extended | grep 'после простоя включена'
[[ -f $tmp/.race-first-reply && -f $tmp/.race-reuse ]]
[[ ! -e $tmp/.race-preconnect ]]
"$cli" race first-reply preconnect | grep 'Заранее открытые'
[[ -f $tmp/.race-preconnect && -f $tmp/.race-reuse && -f $tmp/.race-first-reply ]]
[[ ! -e $tmp/.race-startup ]]
"$cli" race first-reply startup | grep -F '1,5 с'
[[ -f $tmp/.race-startup && -f $tmp/.race-preconnect && -f $tmp/.race-reuse && -f $tmp/.race-first-reply ]]
"$cli" race first-reply status | grep -F 'до первых 32 КиБ'
"$cli" race first-reply preconnect >/dev/null
[[ ! -e $tmp/.race-startup && -f $tmp/.race-preconnect ]]
"$cli" race first-reply startup >/dev/null
"$cli" race first-reply extended | grep 'после простоя включена'
[[ ! -e $tmp/.race-preconnect && ! -e $tmp/.race-startup && -f $tmp/.race-reuse ]]
"$cli" race first-reply on >/dev/null
[[ -f $tmp/.race-first-reply && ! -e $tmp/.race-reuse ]]
"$cli" race first-reply preconnect >/dev/null
"$cli" race status | grep '900 мс'
"$cli" race off | grep 'одно соединение'
"$cli" race on | grep 'три параллельные'
"$cli" race first-reply | grep '900 мс'
"$cli" race first-reply status | grep 'Заранее открытые'
"$cli" race first-reply startup >/dev/null
"$cli" race first-reply off | grep 'выключено'
[[ ! -e $tmp/.race-startup ]]
[[ ! -e $tmp/.race-first-reply && ! -e $tmp/.race-reuse && ! -e $tmp/.race-preconnect ]]
if grep -qx 'restart zapret2-race.service' "$tmp/calls"; then exit 1; fi
"$cli" youtube off
"$cli" race status | grep 'одно соединение'
cmp "$tmp/original" "$tmp/config"
"$cli" youtube on
"$cli" race status | grep 'три параллельные'
"$cli" race stop
[[ ! -e $tmp/enabled && ! -e $tmp/active ]]
echo PASS
