"""Reproduce successful TCP connects with a silent TLS endpoint, without a network."""

import asyncio
import socket
import unittest
from unittest.mock import AsyncMock, Mock, patch

from test_race import CLIENT, EXTRA, SERVER, bounded, race


IP4 = (socket.AF_INET, ("192.0.2.1", 443))
IP6 = (socket.AF_INET6, ("2001:db8::1", 443, 0, 0))
HOST = b"example.googlevideo.com"
SOCKS = b"\x05\x01\x00\x05\x01\x00\x03" + bytes([len(HOST)]) + HOST + b"\x01\xbb"


class DualStackTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.calls = []
        self.opened = []
        self.cancelled = []
        self.reader = asyncio.StreamReader()
        self.writer = Mock()
        self.reader.feed_data(SOCKS)
        self.ready = asyncio.Event()
        self.writer.write.side_effect = lambda data: self.ready.set() if len(data) > 2 else None
        self.behaviour = {IP4: "silent", IP6: "ok"}

    def configure(self, records=(IP4, IP6), delay=0.035, racing=True):
        for attr, value in [
            ("resolve", AsyncMock(return_value=list(records))),
            ("dial", self.dial),
            ("race_enabled", lambda: racing),
            ("FAMILY_DELAY", delay),
        ]:
            p = patch.object(race, attr, value)
            p.start()
            self.addCleanup(p.stop)

    async def dial(self, addresses, mark):
        address = addresses[0]
        self.calls.append((addresses, mark))
        mode = self.behaviour[address]
        if mode == "refused":
            raise ConnectionRefusedError()
        if mode == "unreachable":
            try:
                await asyncio.Future()
            finally:
                self.cancelled.append(mark)
        reader = asyncio.StreamReader()
        writer = Mock(drain=AsyncMock(), is_closing=Mock(return_value=False))
        writer.get_extra_info.return_value = address[1]
        self.opened.append((address, writer))
        if mode == "ok":
            reader.feed_data(SERVER + EXTRA)
        elif mode == "invalid":
            reader.feed_data(b"HTTP/")
        return reader, writer

    async def exchange(self, family, fallback):
        self.reader.feed_data(CLIENT + EXTRA)
        progress = {"phase": "socks", "fallback": "off"}
        with self.assertLogs(level="INFO") as logged:
            upstream, selected = await bounded(race.negotiate(
                self.reader, self.writer, race.race_enabled(), progress))
        self.assertIn(f"ip={family} fallback={fallback}", logged.output[-1])
        self.assertNotIn(HOST.decode(), logged.output[-1])
        self.assertEqual(await self.reader.readexactly(len(EXTRA)), EXTRA)
        self.assertEqual(await upstream.readexactly(len(EXTRA)), EXTRA)
        self.writer.write.assert_called_with(SERVER)
        self.assertEqual(self.writer.write.call_count, 3)  # Method, CONNECT, one ServerHello.
        for _, writer in self.opened:
            writer.write.assert_called_once_with(CLIENT)
            self.assertEqual(writer.close.called, writer is not selected)

    async def test_stalled_ipv4_tls(self):
        self.configure()
        await self.exchange(6, "won")
        self.assertCountEqual([mark for _, mark in self.calls], list(race.MARKS.values()) * 2)
        self.assertEqual(len(self.opened), 6)

    async def test_stalled_ipv6_tls(self):
        self.configure((IP6, IP4))
        self.behaviour = {IP6: "silent", IP4: "ok"}
        await self.exchange(4, "won")

    async def test_slow_initial_tcp(self):
        self.configure()
        self.behaviour[IP4] = "unreachable"
        await self.exchange(6, "won")
        self.assertCountEqual(self.cancelled, race.MARKS.values())

    async def test_no_wait_on_three_connection_errors(self):
        self.configure(delay=30)
        self.behaviour[IP4] = "refused"
        await self.exchange(6, "won")

    async def test_no_wait_on_three_invalid_replies(self):
        self.configure(delay=30)
        self.behaviour[IP4] = "invalid"
        await self.exchange(6, "won")

    async def test_fast_primary_never_opens_second_family(self):
        self.configure(delay=1)
        self.behaviour[IP4] = "ok"
        await self.exchange(4, "off")
        self.assertEqual(len(self.calls), 3)

    async def test_single_address_family(self):
        self.configure((IP6,))
        await self.exchange(6, "off")
        self.assertEqual(len(self.calls), 3)

    async def test_single_mode(self):
        self.configure(racing=False)
        self.behaviour[IP4] = "ok"
        await self.exchange(4, "off")
        self.assertEqual(self.calls, [([IP4, IP6], 0)])

    async def test_slow_client_and_cancellation(self):
        self.configure()
        task = asyncio.create_task(race.handle(self.reader, self.writer))
        try:
            await bounded(self.ready.wait())
            await asyncio.sleep(2 * race.FAMILY_DELAY)
            self.assertEqual(len(self.calls), 3)
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        self.assertTrue(all(w.close.called for _, w in self.opened))
        self.assertTrue(self.writer.close.called)

    async def test_stalled_both_families_hit_one_deadline(self):
        self.configure()
        self.reader.feed_data(CLIENT)
        self.behaviour[IP6] = "silent"
        with patch.object(race, "HANDSHAKE_TIMEOUT", 0.3), self.assertLogs(level="WARNING") as logged:
            await bounded(race.handle(self.reader, self.writer))
        self.assertEqual(len(self.opened), 6)
        self.assertTrue(all(w.close.called for _, w in self.opened))
        self.assertIn("TimeoutError phase=server_hello", logged.output[-1])
        self.assertIn("fallback=started", logged.output[-1])
        self.assertNotIn(HOST.decode(), logged.output[-1])


if __name__ == "__main__":
    unittest.main()
