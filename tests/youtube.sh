#!/usr/bin/env bash
# Offline test of the same generator used for installation and upgrades.
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck disable=SC1090
source <(sed '/^main "\$@"/,$d' install.sh)
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT

cat > "$tmp/original" <<'CONFIG'
MODE_FILTER=none
NFQWS2_OPT="
--filter-tcp=443 --filter-l7=tls --payload=tls_client_hello
"
# User setting
QNUM=300
CONFIG
chmod 600 "$tmp/original"
render_client "$tmp/original" "$tmp/on" on
render_client "$tmp/on" "$tmp/twice" on
cmp "$tmp/on" "$tmp/twice"
[[ $(stat -c %a "$tmp/on") == 600 ]]
render_client "$tmp/on" "$tmp/off" off
cmp "$tmp/original" "$tmp/off"

# Check runtime expansion and first-match precedence in a POSIX shell.
sh -c '. "$1"; printf "%s\n" "$NFQWS2_OPT"' sh "$tmp/on" > "$tmp/options"
[[ $(grep -c -- '--hostlist-domains=googlevideo.com$' "$tmp/options") == 4 ]]
for key in tcp4 tcp6 udp4 udp6; do
    [[ $(grep -c -- "--lua-desync=circular:key=yt_$key:reqhost:" "$tmp/options") == 1 ]]
done
[[ $(grep -c -- '--new$' "$tmp/options") == 4 ]]
[[ $(grep -v '^$' "$tmp/options" | tail -1) == '--filter-tcp=443 --filter-l7=tls --payload=tls_client_hello' ]]

# A malformed user file must never be replaced with a truncated profile.
sed '/^# END zapret2-auto youtube$/d' "$tmp/on" > "$tmp/bad"
if (render_client "$tmp/bad" "$tmp/rejected" off) 2>/dev/null; then exit 1; fi
sed 's/^MODE_FILTER=none/MODE_FILTER=hostlist/' "$tmp/original" > "$tmp/filtered"
if (render_client "$tmp/filtered" "$tmp/rejected" on) 2>/dev/null; then exit 1; fi
echo PASS
