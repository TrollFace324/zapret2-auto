"""Root-only integration test inside a fresh systemd PrivateNetwork unit.

The client has its own delegated child cgroup. The test video servers live
in a second, disconnected network namespace on the far end of a veth pair.
"""

import asyncio
import contextlib
import ipaddress
import json
import logging
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve()
sys.path.insert(0, str(HERE.parents[1]))
import race
import transparent as fw


IP4 = "93.184.216.34"
IP6 = "2606:2800:220:1:248:1893:25c8:1946"
ECHO = "93.184.216.35"
SILENT = "93.184.216.36"
PRIVATE = "10.230.0.2"
HOST = "r1.googlevideo.com"
RETRY = "retry.googlevideo.com"
LATE = "late.googlevideo.com"
LARGE = b"HTTP/1.1 200 OK\r\nContent-Length: 40960\r\n\r\n" + b"x" * 40960


def command(*args):
    subprocess.run(args, check=True, timeout=5)


async def origin():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain("cert.pem", "key.pem")

    async def serve(reader, writer):
        try:
            data = await reader.read()
            writer.write(data)
            await writer.drain()
        finally:
            writer.close()

    async def tls(reader, writer):
        try:
            data = await reader.readuntil(b"\r\n\r\n")
            assert data.startswith(b"GET /clip ")
            with open("requests", "ab") as log:
                log.write(b"1")
            if LATE.encode() in data and writer.get_extra_info("sockname")[0] == IP4:
                # TCP and TLS complete, but the first actual request stalls.
                with contextlib.suppress(ConnectionError):
                    await reader.read()
                return
            if RETRY.encode() in data and writer.get_extra_info("sockname")[0] == IP4:
                # This endpoint serves a clip but goes silent on the next one.
                writer.write(LARGE)
                await writer.drain()
                another = await reader.readuntil(b"\r\n\r\n")
                assert another.startswith(b"GET /next ")
                with open("requests", "ab") as log:
                    log.write(b"2")
                with contextlib.suppress(ConnectionError):
                    await reader.read()
                return
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
            await writer.drain()
        finally:
            writer.close()

    async def silent(reader, writer):
        try:
            await reader.read()
        finally:
            writer.close()

    class UDP(asyncio.DatagramProtocol):
        def connection_made(self, transport):
            self.transport = transport

        def datagram_received(self, data, addr):
            self.transport.sendto(data, addr)

    udp, _ = await asyncio.get_running_loop().create_datagram_endpoint(UDP, local_addr=(IP4, 443))
    async with (
        await asyncio.start_server(tls, IP4, 443, ssl=ctx),
        await asyncio.start_server(tls, IP6, 443, ssl=ctx),
        await asyncio.start_server(serve, ECHO, 443),
        await asyncio.start_server(serve, PRIVATE, 443),
        await asyncio.start_server(silent, SILENT, 443),
    ):
        Path("ready").touch()
        await asyncio.Future()
    udp.close()


def client(addr, name):
    family = socket.AF_INET6 if ":" in addr else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM if name == "udp" else socket.SOCK_STREAM) as s:
        s.settimeout(4)
        if name == "marked":
            s.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, race.MARKS["direct"])
        s.connect((addr, 443))
        if name == "udp":
            s.sendall(b"udp")
            assert s.recv(64) == b"udp"
        elif name == "plaintext":
            payload = b"raw\x00stream"
            s.sendall(payload)
            s.shutdown(socket.SHUT_WR)
            assert s.makefile("rb").read() == payload
        else:
            ctx = ssl.create_default_context(cafile="cert.pem")
            host = {"marked": HOST, "idle": RETRY, "preconnected": LATE}.get(name, name)
            with ctx.wrap_socket(s, server_hostname=host) as stream:
                if name == "preconnected":
                    time.sleep(race.PRECONNECT_IDLE + .4)
                    start = time.monotonic()
                    stream.sendall(b"GET /clip HTTP/1.1\r\nHost: " + host.encode()
                                   + b"\r\nX-Pad: " + b"a" * 2048 + b"\r\n\r\n")
                    with contextlib.suppress(ConnectionResetError, ssl.SSLEOFError):
                        assert not stream.recv(1)
                    assert 1.8 < time.monotonic() - start < 3.8
                    return
                stream.sendall(b"GET /clip HTTP/1.1\r\nHost: " + host.encode() + b"\r\n\r\n")
                with stream.makefile("rb") as incoming:
                    if name == "idle":
                        assert incoming.read(len(LARGE)) == LARGE
                        time.sleep(race.QUIET_INTERVAL + .15)
                        stream.sendall(b"GET /next HTTP/1.1\r\nHost: " + host.encode()
                                       + b"\r\nX-Pad: " + b"a" * 2048 + b"\r\n\r\n")
                        start = time.monotonic()
                        with contextlib.suppress(ConnectionResetError, ssl.SSLEOFError):
                            assert not incoming.read(1)
                        assert .65 < time.monotonic() - start < 3
                    else:
                        assert incoming.read().endswith(b"\r\n\r\nOK")


def counter():
    items = json.loads(fw.nft("-j", "list", "table", *fw.TABLE.split()))["nftables"]
    return sum(e["counter"]["packets"] for i in items for e in i.get("rule", {}).get("expr", [])
               if "counter" in e)


async def exercise(scope):
    # Substitute only the test cgroup, DNS replies and filesystem locations.
    # All data connections, firewall rules and SO_ORIGINAL_DST calls are real.
    fw.SCOPE = re.compile(re.escape(scope))
    groups = ((scope, 1),)
    fw.discover = lambda: groups
    fw.ROOT = fw.RUN = Path.cwd()
    race.RUNTIME = fw.RUN / "zapret2-race"
    race.TRANSPARENT_OFF = fw.ROOT / ".transparent-off"
    race.FIRST_REPLY_FLAG = fw.ROOT / ".race-first-reply"
    race.REUSE_FLAG = fw.ROOT / ".race-reuse"
    race.PRECONNECT_FLAG = fw.ROOT / ".race-preconnect"
    race.RUNTIME.mkdir()
    (fw.RUN / "zapret2-race.ready").touch()
    race.race_enabled = lambda: True
    attempts = []
    delay_ipv6 = False
    real_dial = race.dial

    async def dial(addresses, mark):
        attempts.append(mark)
        if delay_ipv6 and addresses[0][0] == socket.AF_INET6:
            await asyncio.sleep(.2)
        return await real_dial(addresses, mark)

    async def resolve(name):
        assert name in (HOST, RETRY, LATE, "stall.googlevideo.com", "other.googlevideo.com")
        return [(socket.AF_INET, (IP4 if name in (HOST, RETRY, LATE) else SILENT, 443)),
                (socket.AF_INET6, (IP6, 443, 0, 0))]

    race.resolve, race.dial = resolve, dial
    servers = await race.transparent_listeners()
    assert set(servers) == {4, 6}
    race.heartbeat(servers)
    current, _ = fw.sync(None)
    assert current == (groups, (4, 6))
    assert counter() == 0

    async def check(addr, name, redirects, count, scoped=True):
        before = counter()
        old = len(attempts)
        requests = Path("requests").stat().st_size if Path("requests").exists() else 0
        p = await asyncio.create_subprocess_exec(sys.executable, "-IB", str(HERE), "--client",
                                                 addr, name, scope if scoped else "-")
        assert await asyncio.wait_for(p.wait(), 9 if name == "preconnected" else 6) == 0, (addr, name)
        assert counter() - before == redirects, (addr, name, before, counter())
        assert sorted(attempts[old:]) == sorted(list(race.MARKS.values()) * count), (name, attempts)
        if name == "idle":
            assert Path("requests").read_bytes()[requests:] == b"12"
        elif name not in ("plaintext", "udp"):
            assert Path("requests").stat().st_size == requests + 1
        print(f"PASS {name} IPv{ipaddress.ip_address(addr).version}: redirect={redirects} paths={3*count}",
              flush=True)

    await check(IP4, HOST, 1, 2)
    await check(IP6, HOST, 1, 2)
    await check(SILENT, "stall.googlevideo.com", 1, 2)
    race.HISTORY.timeout("stall.googlevideo.com", SILENT, race.time.monotonic())
    await check(SILENT, "stall.googlevideo.com", 1, 2)
    race.FIRST_REPLY_FLAG.touch()
    race.REUSE_FLAG.touch()
    delay_ipv6 = True
    await check(IP4, "idle", 1, 2)
    assert (RETRY, IP4) in race.HISTORY.failures
    delay_ipv6 = False
    await check(IP4, RETRY, 1, 2)
    print("PASS silent reuse on IPv4 followed by client retry over IPv6", flush=True)
    race.PRECONNECT_FLAG.touch()
    delay_ipv6 = True
    await check(IP4, "preconnected", 1, 2)
    assert (LATE, IP4) in race.HISTORY.failures
    delay_ipv6 = False
    await check(IP4, LATE, 1, 2)
    print("PASS idle TLS preconnection, silent first upload, client retry over IPv6", flush=True)
    race.PRECONNECT_FLAG.unlink()
    race.FIRST_REPLY_FLAG.unlink()
    race.REUSE_FLAG.unlink()
    await check(IP4, "ordinary.example", 1, 0)
    await check(IP4, "other.googlevideo.com", 1, 0)
    await check(ECHO, "plaintext", 1, 0)
    await check(PRIVATE, "plaintext", 0, 0)
    await check(IP4, "marked", 0, 0)
    await check(IP4, "udp", 0, 0)
    await check(IP4, HOST, 0, 0, scoped=False)
    race.TRANSPARENT_OFF.touch()
    await check(IP4, HOST, 1, 0)
    race.TRANSPARENT_OFF.unlink()
    assert fw.sync(current)[0] == current
    await check(IP4, HOST, 1, 2)
    (fw.ROOT / ".race-paused").touch()
    assert fw.sync(current)[0] == ()
    assert not fw.owned()
    fw.LEASE = 3
    fw.nft("-f", "-", batch=fw.rules(groups, (4, 6)))
    await asyncio.sleep(1.75)
    fw.renew()
    await asyncio.sleep(1.75)
    await check(IP4, HOST, 1, 2)
    await asyncio.sleep(1.75)
    await check(IP4, HOST, 0, 0)
    fw.cleanup()
    assert not fw.owned()
    for listener in servers.values():
        listener.close()
        await listener.wait_closed()
    print("PASS pause, lease renewal, expiry and cleanup", flush=True)


def isolated():
    scope = Path("/proc/self/cgroup").read_text().strip().removeprefix("0::/")
    if (not re.fullmatch(r"system\.slice/zapret2-test-[0-9]+\.service", scope)
            or os.path.samefile("/proc/self/ns/net", "/proc/1/ns/net")
            or set(os.listdir("/sys/class/net")) != {"lo"} or fw.nft("list", "tables").strip()):
        raise SystemExit("test requires a separate, empty, delegated network namespace")
    group = Path("/sys/fs/cgroup") / scope / "client"
    group.mkdir()
    with tempfile.TemporaryDirectory() as work, contextlib.ExitStack() as stack:
        os.chdir(work)
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec",
                        "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1",
                        "-subj", "/CN=localhost", "-addext",
                        "subjectAltName=DNS:*.googlevideo.com,DNS:ordinary.example",
                        "-keyout", "key.pem", "-out", "cert.pem"], check=True, capture_output=True)
        peer = subprocess.Popen(["unshare", "-n", "sleep", "60"])
        stack.callback(peer.wait, 4)
        stack.callback(peer.terminate)
        dest = str(peer.pid)
        for _ in range(100):
            if not os.path.samefile("/proc/self/ns/net", f"/proc/{dest}/ns/net"):
                break
            time.sleep(.01)
        else:
            raise RuntimeError("no second namespace")
        ns = ("nsenter", "-t", dest, "-n", "--")
        command("ip", "link", "add", "lab", "type", "veth", "peer", "name", "peer", "netns", dest)
        command("ip", "link", "set", "lab", "up")
        command("ip", "addr", "add", "10.230.0.1/30", "dev", "lab")
        command("ip", "-6", "addr", "add", "fd99::1/64", "dev", "lab", "nodad")
        command(*ns, "ip", "link", "set", "peer", "up")
        command(*ns, "ip", "addr", "add", PRIVATE + "/30", "dev", "peer")
        command(*ns, "ip", "-6", "addr", "add", "fd99::2/64", "dev", "peer", "nodad")
        for addr in [IP4, ECHO, SILENT]:
            command(*ns, "ip", "addr", "add", addr + "/32", "dev", "peer")
            command("ip", "route", "add", addr, "via", PRIVATE)
        command(*ns, "ip", "-6", "addr", "add", IP6 + "/128", "dev", "peer", "nodad")
        command("ip", "-6", "route", "add", IP6, "via", "fd99::2")
        remote = subprocess.Popen([*ns, sys.executable, "-IB", str(HERE), "--origin"])
        stack.callback(remote.wait, 4)
        stack.callback(remote.terminate)
        for _ in range(150):
            if Path("ready").exists():
                break
            time.sleep(.02)
        else:
            raise RuntimeError("no test origin")
        asyncio.run(exercise(scope + "/client"))
    group.rmdir()


def run_private():
    if os.geteuid():
        raise SystemExit("Run --private-network as root.")
    # PrivateTmp hides checkouts under both /tmp and /var/tmp. Give the
    # transient unit a self-contained snapshot without exposing either tree.
    with tempfile.TemporaryDirectory(prefix="zapret2-test-", dir="/run") as tmp:
        snapshot = Path(tmp)
        (snapshot / "tests").mkdir()
        for name in ("race.py", "transparent.py", "tests/netns.py"):
            shutil.copyfile(HERE.parents[1] / name, snapshot / name)
        command_args = ["systemd-run", "--quiet", "--collect", "--wait", "--pipe",
                        "--unit=zapret2-test-" + str(os.getpid()), "-p", "PrivateNetwork=yes",
                        "-p", "Delegate=yes", "-p", "RuntimeMaxSec=55", "-p", "PrivateTmp=yes",
                        sys.executable, "-IBu", str(snapshot / "tests/netns.py"), "--inside"]
        return subprocess.run(command_args, timeout=65).returncode


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    if sys.argv[1:] == ["--private-network"]:
        sys.exit(run_private())
    elif sys.argv[1:] == ["--inside"]:
        isolated()
    elif sys.argv[1:] == ["--origin"] and not os.path.samefile("/proc/self/ns/net", "/proc/1/ns/net"):
        asyncio.run(origin())
    elif len(sys.argv) == 5 and sys.argv[1] == "--client" and not os.path.samefile(
            "/proc/self/ns/net", "/proc/1/ns/net"):
        scope = sys.argv[4]
        if scope != "-":
            assert re.fullmatch(r"system\.slice/zapret2-test-[0-9]+\.service/client", scope)
            (Path("/sys/fs/cgroup") / scope / "cgroup.procs").write_text(str(os.getpid()))
        client(sys.argv[2], sys.argv[3])
    else:
        sys.exit("Run as root with --private-network on a Linux system with systemd and cgroup v2.")
