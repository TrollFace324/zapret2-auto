#!/usr/bin/env bash
# Integration test for a new, disposable Linux VM. Leaves the service disabled.
set -euo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
cd "$(dirname "$0")/.."
if [[ ${1:-} != --disposable-vm || $EUID != 0 || -e /opt/zapret2 ]]; then
    echo 'Нужна чистая тестовая ВМ. Запуск от root с флагом --disposable-vm.' >&2
    exit 2
fi

check() {
    local state boot
    state=$(systemctl is-active zapret2 || :)
    boot=$(systemctl is-enabled zapret2 || :)
    [[ $state == "$1" && $boot == "$2" ]]
    zapret2 status
    if [[ $state == inactive ]]; then
        local rules
        rules=$(nft list table inet zapret2 2>/dev/null || :)
        [[ $rules != *'queue '* && ! -e /run/nfqws2_1.pid ]]
    fi
}

check_port() {
    local port=$1
    check active enabled
    grep -qx "ZAPRET2_NODE_PORT=$port" /opt/zapret2/config
    zapret2 status | grep -F "(вход TCP $port)"
    [[ $(nft -n list chain inet zapret2 node_in | sed -n 's/.*tcp dport \([0-9]*\) .*queue .*/\1/p') == "$port" ]]
    [[ $(nft -n list chain inet zapret2 node_out | sed -n 's/.*tcp sport \([0-9]*\) .*queue .*/\1/p') == "$port" ]]
}

if [[ ${2:-} == --node ]]; then
    bash ./install.sh --node <<< ''
    check_port 443
    zapret2 off
    check inactive disabled
    bash ./install.sh --client
    check active enabled
    echo '# client settings' >> /opt/zapret2/config
    hash=$(sha256sum /opt/zapret2/config)
    bash ./install.sh --node <<< $'0\n65536\nabc\n8443'
    check_port 8443
    echo '# node settings' >> /opt/zapret2/config
    bash ./install.sh --node <<< ''
    check_port 443
    grep -qx '# node settings' /opt/zapret2/config
    bash ./install.sh --client
    check active enabled
    [[ $(sha256sum /opt/zapret2/config) == "$hash" ]]
    zapret2 off
    check inactive disabled
    echo PASS
    exit 0
fi

bash ./install.sh
check active enabled
zapret2 status | grep -F 'googlevideo.com'
echo '# user settings' >> /opt/zapret2/config
bash ./install.sh --no-youtube
check active enabled
if grep -q '^# BEGIN zapret2-auto youtube' /opt/zapret2/config; then exit 1; fi
grep -qx '# user settings' /opt/zapret2/config
bash ./install.sh --youtube
check active enabled
hash=$(sha256sum /opt/zapret2/config)
pid=$(cat /run/nfqws2_1.pid)
bash ./install.sh --youtube
[[ $(sha256sum /opt/zapret2/config) == "$hash" && $(cat /run/nfqws2_1.pid) == "$pid" ]]
bash ./install.sh --node <<< ''
check_port 443
bash ./install.sh --client
check active enabled
[[ $(sha256sum /opt/zapret2/config) == "$hash" ]]
zapret2 restart
check active enabled
zapret2 stop
check inactive enabled
zapret2 start
check active enabled
zapret2 off
check inactive disabled
echo '# smoke test' >> /opt/zapret2/config
bash ./install.sh
grep -qx '# smoke test' /opt/zapret2/config
check inactive disabled
zapret2 on
check active enabled
zapret2 off
check inactive disabled
echo PASS
