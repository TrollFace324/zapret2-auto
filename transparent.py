#!/usr/bin/env python3
"""Maintain a short-lived nftables redirect for a local Remnawave node.

Runs separately from the unprivileged relay. No Docker API, firewall flush,
client configuration, or packet payloads are needed here.
"""

import logging
import os
from pathlib import Path
import re
import signal
import socket
import stat
import subprocess
import threading
import time


ROOT = Path("/opt/zapret2")
RUN = Path("/run")
TABLE = "inet zapret2_auto_yt"
OWNER = "zapret2-auto transparent v1"
PORT = 19084
INTERVAL = 3
LEASE = 12
SCOPE = re.compile(
    r"(?:system\.slice/docker-[0-9a-f]{64}\.scope|docker/[0-9a-f]{64}|system\.slice/remnanode\.service)"
)
EXCLUDE4 = ("0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, "
            "172.16.0.0/12, 192.0.0.0/24, 192.0.2.0/24, 192.88.99.0/24, 192.168.0.0/16, "
            "198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/4, 240.0.0.0/4")
EXCLUDE6 = "2001::/23, 2001:db8::/32, 2002::/16, 3fff::/20"


def discover(proc=Path("/proc"), tree=Path("/sys/fs/cgroup")):
    """Only match a dedicated host-network cgroup, never a UID or a parent slice."""
    peers = {}
    for pid in proc.iterdir():
        if not pid.name.isdigit():
            continue
        try:
            name = (pid / "comm").read_bytes().strip()
            if name not in (b"rw-core", b"xray", b"rw-node"):
                continue
            # /proc/PID/net/tcp is per network namespace, even when ns/net
            # cannot be read with the service's limited capabilities.
            if not (pid / "net/tcp").samefile(proc / "self/net/tcp"):
                continue
            for line in (pid / "cgroup").read_text().splitlines():
                if not line.startswith("0::/"):
                    continue
                path = line[4:]
                if SCOPE.fullmatch(path):
                    peers.setdefault(path, set()).add(name)
        except (OSError, UnicodeError):
            continue
    result = []
    for path, names in sorted(peers.items()):
        if b"rw-node" not in names or not names.intersection((b"rw-core", b"xray")):
            continue
        try:
            result.append((path, (tree / path).stat().st_ino))
        except OSError:
            continue
    return tuple(result)


def listeners():
    versions = []
    for version in (4, 6):
        try:
            marker = (RUN / "zapret2-race" / f"ipv{version}").lstat()
            if stat.S_ISREG(marker.st_mode) and 0 <= time.time() - marker.st_mtime < 6:
                versions.append(version)
        except OSError:
            pass
    return tuple(versions)


def nft(*args, batch=None):
    result = subprocess.run(["nft", "-n", *args], input=batch, text=True, capture_output=True,
                            timeout=3, env={"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"})
    if result.returncode:
        if batch is None and "No such file or directory" in result.stderr:
            return ""
        raise RuntimeError(result.stderr.splitlines()[0][:180] if result.stderr else "nft failed")
    return result.stdout


class UnmanagedTable(RuntimeError):
    pass


def owned():
    existing = nft("list", "table", *TABLE.split())
    # A rule/chain comment is not an ownership marker for the table.
    if existing and [line.strip() for line in existing.splitlines()[:2]] != [
            f"table {TABLE} {{", f'comment "{OWNER}"']:
        raise UnmanagedTable(f"unmanaged table {TABLE}, left untouched")
    return bool(existing)


def cleanup():
    if owned():
        nft("-f", "-", batch=f"delete table {TABLE}\n")


def rules(groups, versions, replace=False):
    """A single transaction. Earlier output filters still see the real destination."""
    lines = [f"delete table {TABLE}"] if replace else []
    lines.extend([
        f'create table {TABLE} {{ comment "{OWNER}"; }}',
        f"add set {TABLE} active {{ type inet_service; flags timeout; timeout {LEASE}s; }}",
        f"add element {TABLE} active {{ 443 }}",
        f"add chain {TABLE} output {{ type nat hook output priority 10; policy accept; }}",
    ])
    for path, _ in groups:
        if not SCOPE.fullmatch(path):
            raise ValueError("invalid scope")
        level = path.count("/") + 1
        base = (f'add rule {TABLE} output oifname != "lo" meta mark 0 tcp dport 443 '
                f'tcp dport @active socket cgroupv2 level {level} "{path}"')
        # Ignore existing DNAT rules and all non-public destinations.
        lines.append(f"{base} ct status dnat return")
        if 4 in versions:
            lines.append(f"{base} ip daddr != {{ {EXCLUDE4} }} counter redirect to :{PORT}")
        if 6 in versions:
            lines.append(f"{base} ip6 daddr 2000::/3 ip6 daddr != {{ {EXCLUDE6} }} counter redirect to :{PORT}")
    return "\n".join(lines) + "\n"


def renew():
    nft("-f", "-", batch=f"flush set {TABLE} active\nadd element {TABLE} active {{ 443 }}\n")


def sync(previous):
    if ((ROOT / ".transparent-off").exists() or (ROOT / ".race-paused").exists()
            or not (RUN / "zapret2-race.ready").is_file()):
        groups, versions = (), ()
        status = "Прозрачный режим приостановлен."
    else:
        versions = listeners()
        groups = discover() if versions else ()
        status = ("Прозрачный режим ждёт Remnawave с host network и cgroup v2."
                  if versions else "Прозрачный режим ждёт локальное реле.")
    if not groups:
        if previous != ():
            cleanup()
        return (), status
    current = (groups, versions)
    present = owned()
    if current != previous or not present:
        nft("-f", "-", batch=rules(groups, versions, replace=present))
    else:
        renew()
    families = "/".join(f"IPv{v}" for v in versions)
    return current, f"Прозрачный режим активен — Remnawave, TCP 443, {families}."


def main():
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    previous = last = None
    status = RUN / "zapret2-transparent/status"
    while not stop.is_set():
        try:
            previous, message = sync(previous)
        except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
            if previous is not None or last is None:
                logging.warning("nftables: %s", exc)
            previous = None
            message = "Прозрачный режим недоступен. Проверь журнал zapret2-transparent."
        if message != last:
            logging.info("%s", message)
            tmp = status.with_suffix(".tmp")
            tmp.write_text(message + "\n", encoding="utf-8")
            tmp.replace(status)
        if last is None and "NOTIFY_SOCKET" in os.environ:
            addr = os.environ["NOTIFY_SOCKET"]
            with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notify:
                notify.sendto(b"READY=1", "\0" + addr[1:] if addr.startswith("@") else addr)
        last = message
        stop.wait(INTERVAL)


if __name__ == "__main__":
    import sys
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    if sys.argv[1:] == ["--cleanup"]:
        try:
            cleanup()
        except UnmanagedTable as error:
            logging.warning("%s", error)
    elif not sys.argv[1:]:
        main()
    else:
        sys.exit(2)
