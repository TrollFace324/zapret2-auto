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

if [[ ${2:-} == --node ]]; then
    bash ./install.sh --node
    check active enabled
    nft -n list chain inet zapret2 node_in | grep 'tcp dport 443 .*queue '
    nft -n list chain inet zapret2 node_out | grep 'tcp sport 443 .*queue '
    zapret2 off
    check inactive disabled
    bash ./install.sh --client
    check active enabled
    echo '# client settings' >> /opt/zapret2/config
    hash=$(sha256sum /opt/zapret2/config)
    bash ./install.sh --node
    check active enabled
    grep -qx 'ZAPRET2_NODE=1' /opt/zapret2/config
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
