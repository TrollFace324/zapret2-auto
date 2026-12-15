#!/usr/bin/env bash
# Integration test for a new, disposable Linux VM. Leaves the service disabled.
set -euo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
cd "$(dirname "$0")/.."
if [[ $# != 1 || ${1:-} != --disposable-vm || $EUID != 0 || -e /opt/zapret2 ]]; then
    echo 'Нужна чистая тестовая ВМ. Запуск от root с флагом --disposable-vm.' >&2
    exit 2
fi

config=/opt/zapret2/config
check() {
    local state boot expected count pid key
    state=$(systemctl is-active zapret2 || :)
    boot=$(systemctl is-enabled zapret2 || :)
    [[ $state == "$1" && $boot == "$2" ]]
    if [[ $3 == on ]]; then
        expected='YouTube — включён'
        count=1
    else
        expected='YouTube — выключен'
        count=0
    fi
    zapret2 status | grep -F "$expected"
    zapret2 youtube status | grep -F "$expected"
    [[ $(grep -cx '# BEGIN zapret2-auto youtube' "$config" || :) == "$count" ]]
    [[ $(grep -cx '# END zapret2-auto youtube' "$config" || :) == "$count" ]]
    if [[ $state == inactive ]]; then
        local rules
        rules=$(nft list table inet zapret2 2>/dev/null || :)
        [[ $rules != *'queue '* && ! -e /run/nfqws2_1.pid ]]
    else
        pid=$(cat /run/nfqws2_1.pid)
        [[ -r /proc/$pid/cmdline ]]
        for key in tcp4 tcp6 udp4 udp6; do
            [[ $(grep -azc "^--lua-desync=circular:key=yt_$key:" "/proc/$pid/cmdline" || :) == "$count" ]]
        done
    fi
}

bash <(cat ./install.sh)
check active enabled on
systemctl is-active --quiet zapret2-race
systemctl is-enabled --quiet zapret2-race
systemctl is-active --quiet zapret2-transparent
[[ -f /run/zapret2-race.ready ]]
zapret2 race status | grep -F 'три параллельные'
hash=$(sha256sum "$config")
pid=$(cat /run/nfqws2_1.pid)
relay_pid=$(systemctl show -p MainPID --value zapret2-race)
zapret2 transparent off | grep -F 'Прозрачный режим выключен'
[[ -f /opt/zapret2/.transparent-off ]]
watch_pid=$(systemctl show -p MainPID --value zapret2-transparent)
bash <(cat ./install.sh)
[[ $(systemctl show -p MainPID --value zapret2-transparent) == "$watch_pid" ]]
zapret2 transparent status | grep -F 'Прозрачный режим выключен'
zapret2 transparent on
[[ ! -e /opt/zapret2/.transparent-off ]]
[[ $(systemctl show -p MainPID --value zapret2-race) == "$relay_pid" ]]
for flag in --node --client --youtube --no-youtube --unknown; do
    if bash ./install.sh "$flag" </dev/null; then
        echo "Установщик принял недопустимый флаг $flag" >&2
        exit 1
    fi
done
zapret2 youtube on
[[ $(sha256sum "$config") == "$hash" && $(cat /run/nfqws2_1.pid) == "$pid" ]]

echo '# user settings' >> "$config"
zapret2 youtube off
check active enabled off
grep -qx '# user settings' "$config"
zapret2 youtube on
check active enabled on
zapret2 restart
check active enabled on
zapret2 stop
zapret2 youtube off
check inactive enabled off
# The preceding restart tests have already used four starts. Clear systemd's
# counter only after checking a clean stop, before the next independent case.
systemctl reset-failed zapret2.service
zapret2 start
check active enabled off
zapret2 off
zapret2 youtube on
check inactive disabled on
zapret2 youtube off
check inactive disabled off

hash=$(sha256sum "$config")
bash ./install.sh
check inactive disabled off
[[ $(sha256sum "$config") == "$hash" ]]
grep -qx '# user settings' "$config"
systemctl reset-failed zapret2.service zapret2-transparent.service
zapret2 start
check active disabled off
zapret2 youtube on
check active disabled on
zapret2 on
check active enabled on
zapret2 race off | grep -F 'одно соединение'
bash ./install.sh
zapret2 race status | grep -F 'одно соединение'
zapret2 race on | grep -F 'три параллельные'
zapret2 youtube off
[[ ! -e /run/zapret2-race.ready ]]
zapret2 race status | grep -F 'одно соединение'
zapret2 youtube on
zapret2 race status | grep -F 'три параллельные'
zapret2 race stop
[[ $(systemctl is-active zapret2-race || :) == inactive ]]
[[ $(systemctl is-enabled zapret2-race || :) == disabled ]]
[[ $(systemctl is-active zapret2-transparent || :) == inactive ]]
if nft list table inet zapret2_auto_yt 2>/dev/null; then exit 1; fi
zapret2 off
check inactive disabled on
[[ ! -e /run/zapret2-race.ready ]]
echo PASS
