"""Original destinations, fragmented SNI, fallback and scoped nftables management."""

import asyncio
import os
from pathlib import Path
import socket
import struct
import tempfile
import time
import unittest
from unittest.mock import AsyncMock, Mock, patch

from test_race import EXTRA, bounded, hello, race
import transparent as fw


HOST = b"r1.googlevideo.com"
ORIGINAL = (socket.AF_INET, ("93.184.216.34", 443))
GROUP = "system.slice/docker-" + "a" * 64 + ".scope"


def field(data):
    return struct.pack("!H", len(data)) + data


def sni(host):
    return b"\x00\x00" + field(field(b"\x00" + field(host)))


def client(extensions):
    return hello(1, b"\x00\x02\x00\x9c\x01\x00" + field(extensions))


def writer(address=ORIGINAL[1][0], port=443):
    result = Mock()
    sock = result.get_extra_info.return_value
    version = socket.AF_INET6 if ":" in address else socket.AF_INET
    sock.family = version
    data = struct.pack("H", version) + struct.pack("!H", port)
    if version == socket.AF_INET6:
        data += bytes(4) + socket.inet_pton(version, address) + bytes(4)
    else:
        data += socket.inet_pton(version, address) + bytes(8)
    sock.getsockopt.return_value = data
    return result


class OriginalTests(unittest.TestCase):
    def test_require_kernel_destination_support(self):
        for addr in ("127.0.0.1", "::1"):
            sock = writer(addr).get_extra_info.return_value
            sock.getsockopt.side_effect = FileNotFoundError()
            self.assertTrue(race.supports_original_dst(sock))
            for exc in (OSError(), PermissionError()):
                sock.getsockopt.side_effect = exc
                self.assertFalse(race.supports_original_dst(sock))

    def test_ipv4_and_ipv6(self):
        self.assertEqual(race.original_destination(writer()), ORIGINAL)
        ip = "2606:2800:220:1:248:1893:25c8:1946"
        self.assertEqual(race.original_destination(writer(ip)), (socket.AF_INET6, (ip, 443, 0, 0)))

    def test_no_direct_proxy_access_or_nonpublic_targets(self):
        for addr, port in [("127.0.0.1", 19084), ("::1", 443), ("192.168.0.10", 443),
                           ("169.254.169.254", 443), ("224.0.0.1", 443), ("93.184.216.34", 80)]:
            with self.assertRaises(ValueError):
                race.original_destination(writer(addr, port))
        bad = writer()
        bad.get_extra_info.return_value.getsockopt.return_value = b""
        with self.assertRaises(ValueError):
            race.original_destination(bad)


class TransparentTests(unittest.IsolatedAsyncioTestCase):
    async def test_complete_fragmented_hello_only(self):
        packet = client(b"\x00\x2b" + field(b"\x02\x03\x04") + sni(HOST.upper() + b"."))
        reader = asyncio.StreamReader()
        progress = {}
        addresses = [(socket.AF_INET6, ("2606:2800::1", 443, 0, 0)), ORIGINAL]
        with (patch.object(race, "resolve", AsyncMock(return_value=addresses)) as resolve,
              patch.object(race, "choose", AsyncMock(return_value="winner")) as choose,
              patch.object(race.os.path, "exists", return_value=False)):
            task = asyncio.create_task(race.transparent_open(reader, writer(), True, progress))
            for block in (packet[:1], packet[1:9], packet[9:] + EXTRA):
                reader.feed_data(block)
                await asyncio.sleep(0)
            self.assertEqual(await bounded(task), "winner")
        resolve.assert_awaited_once_with(HOST.decode())
        self.assertEqual(choose.await_args.args[-1], packet)
        self.assertEqual(choose.await_args.args[-2][0], ORIGINAL)
        self.assertEqual(await reader.readexactly(len(EXTRA)), EXTRA)

    async def check_passthrough(self, packet, racing=True, eof=True, lookup=False, error=None):
        source = asyncio.StreamReader()
        source.feed_data(packet)
        if eof:
            source.feed_eof()
        dest = Mock()
        result = Mock(), dest
        progress = {}
        with (patch.object(race, "SNI_TIMEOUT", .04),
              patch.object(race.os.path, "exists", return_value=False),
              patch.object(race, "resolve", AsyncMock(return_value=[], side_effect=error)) as dns,
              patch.object(race, "choose", AsyncMock()) as choose,
              patch.object(asyncio, "open_connection", AsyncMock(return_value=result)) as send):
            streams = await bounded(race.transparent_open(source, writer(), racing, progress))
            self.assertEqual(streams, result)
            self.assertEqual(progress["phase"], "passthrough")
            choose.assert_not_awaited()
            self.assertEqual(dns.await_count, int(lookup))
            send.assert_awaited_once_with(*ORIGINAL[1], family=socket.AF_INET)
        if not eof:
            source.feed_eof()
        self.assertEqual(bytes(dest.write.call_args.args[0]) + await source.read(), packet)

    async def test_non_target_and_malformed_hello_are_byte_exact(self):
        for data in (b"other", b"GET / HTTP/1.1\r\n", b"\x16\x03", b"\x16\x03\x03\xff\xff",
                     client(b""), client(sni(b"another.example")), client(sni(HOST + b".invalid")),
                     client(sni(b"evilgooglevideo.com")), client(sni(HOST) * 2),
                     client(sni(b"\xff.googlevideo.com")), client(sni(b"a\x00.googlevideo.com")),
                     client(b"\0\0" + field(b"\x00\x03\x00\x00\x10")),
                     client(b"\x00\x01\x00\x08")):
            with self.subTest(data=data[:15]):
                await self.check_passthrough(data + EXTRA)

    async def test_partial_read_timeout_and_server_first(self):
        await self.check_passthrough(b"", eof=False)
        await self.check_passthrough(client(sni(HOST))[:-2], eof=False)

    async def test_paused(self):
        await self.check_passthrough(client(sni(HOST)) + EXTRA, racing=False)

    async def test_direct_loopback_is_not_a_forward_proxy(self):
        local = writer("127.0.0.1", race.TRANSPARENT_PORT)
        with patch.object(asyncio, "open_connection", AsyncMock()) as send:
            await race.handle(asyncio.StreamReader(), local, transparent=True)
            send.assert_not_awaited()
            local.close.assert_called_once()

    async def test_address_mismatch_or_dns_error(self):
        for error in (None, OSError(), asyncio.TimeoutError()):
            await self.check_passthrough(client(sni(HOST)) + EXTRA, lookup=True, error=error)


class ControllerTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = root = Path(tmp.name)
        self.proc = root / "proc"
        self.tree = root / "cgroups"
        (self.proc / "self/net").mkdir(parents=True)
        (self.proc / "self/net/tcp").touch()
        (self.tree / GROUP).mkdir(parents=True)
        for key in ("ROOT", "RUN"):
            p = patch.object(fw, key, root)
            p.start()
            self.addCleanup(p.stop)

    def process(self, pid, name, group=GROUP, shared=True):
        base = self.proc / str(pid)
        (base / "net").mkdir(parents=True)
        (base / "comm").write_text(name + "\n")
        (base / "cgroup").write_text("0::/" + group + "\n")
        if shared:
            os.link(self.proc / "self/net/tcp", base / "net/tcp")
        else:
            (base / "net/tcp").touch()

    def test_only_dedicated_host_network_cgroups(self):
        self.process(1, "rw-core")
        self.process(2, "rw-node", shared=False)
        for i, group in enumerate(("", "system.slice", "init.scope", "user.slice", "system.slice/ssh.service")):
            self.process(10+i, "rw-core", group)
            self.process(20+i, "rw-node", group)
        self.assertEqual(fw.discover(self.proc, self.tree), ())
        self.process(3, "rw-node")
        self.assertEqual(fw.discover(self.proc, self.tree), ((GROUP, (self.tree / GROUP).stat().st_ino),))

    def test_scoped_rules_no_generic_interception(self):
        script = fw.rules(((GROUP, 1),), (4,))
        self.assertNotIn("ip6 daddr", script)
        self.assertNotIn("udp", script)
        self.assertNotIn("flush ruleset", script)
        redirect, = (line for line in script.splitlines() if "redirect to" in line)
        for condition in ("meta mark 0", "tcp dport 443", 'oifname != "lo"', "dport @active",
                          'socket cgroupv2 level 2 "' + GROUP + '"', "127.0.0.0/8",
                          "redirect to :" + str(race.TRANSPARENT_PORT)):
            self.assertIn(condition, redirect)
        with self.assertRaises(ValueError):
            fw.rules((('bad"; delete table', 1),), (4, 6))

    def test_stale_heartbeat(self):
        path = self.root / "zapret2-race"
        path.mkdir()
        (path / "ipv4").touch()
        (path / "ipv6").touch()
        old = time.time() - 10
        os.utime(path / "ipv6", (old, old))
        self.assertEqual(fw.listeners(), (4,))

    def test_watch_container_recreation_and_pause(self):
        (self.root / "zapret2-race.ready").touch()
        with (patch.object(fw, "listeners", return_value=(4, 6)),
              patch.object(fw, "discover", return_value=((GROUP, 1),)) as discover,
              patch.object(fw, "owned", return_value=True),
              patch.object(fw, "nft") as nft):
            last, status = fw.sync(None)
            self.assertIn("активен", status)
            self.assertIn("create table", nft.call_args.kwargs["batch"])
            last, _ = fw.sync(last)
            self.assertIn("flush set", nft.call_args.kwargs["batch"])
            discover.return_value = ((GROUP, 2),)
            last, _ = fw.sync(last)
            self.assertIn("create table", nft.call_args.kwargs["batch"])
            (self.root / ".transparent-off").touch()
            last, _ = fw.sync(last)
            self.assertEqual(last, ())
            self.assertEqual(nft.call_args.kwargs["batch"], f"delete table {fw.TABLE}\n")

    def test_no_cleanup_of_unowned_table(self):
        for existing in ("table inet zapret2_auto_yt { }",
                         f'table {fw.TABLE} {{\n chain mine {{\n comment "{fw.OWNER}"\n }}\n}}'):
            with patch.object(fw, "nft", return_value=existing) as nft:
                with self.assertRaises(fw.UnmanagedTable):
                    fw.cleanup()
                nft.assert_called_once_with("list", "table", *fw.TABLE.split())


if __name__ == "__main__":
    unittest.main()
