"""Control the opt-in silence detector and the additional idle-reuse check."""

import asyncio
import socket
import struct
import unittest
from contextlib import AsyncExitStack, suppress
from unittest.mock import Mock, patch

from test_race import bounded, close, race

HOST = "rr1.test.googlevideo.com"
IP = "192.0.2.1"


class FirstReplyTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        state = patch.object(race, "HISTORY", race.VideoHistory())
        state.start()
        self.addCleanup(state.stop)
        self.abort = Mock()
        self.local = Mock()
        self.guard = race.FirstReply(self.local, self.abort, HOST, IP)
        self.addCleanup(self.guard.stop)

    async def test_no_timer_until_first_substantial_client_data(self):
        g = self.guard
        g.observe(True, 4790)
        g.observe(False, 64)
        g.observe(False, 800)
        self.assertIsNone(g.timer)
        g.observe(False, 700)
        self.assertIsNotNone(g.timer)
        timer = g.timer
        g.observe(True, 1)
        self.assertTrue(timer.cancelled())
        g.observe(False, 3600)
        self.assertIsNone(g.timer)

    async def test_do_not_start_on_another_request(self):
        self.guard.observe(False, 32)
        self.guard.observe(True, 24000)
        self.guard.observe(False, 4500)
        self.assertIsNone(self.guard.timer)

    async def test_short_first_reply_followed_by_media_clears_previous_failure(self):
        g = self.guard
        race.HISTORY.timeout(HOST, IP, g.start - 1)
        g.observe(False, 3400)
        g.observe(True, 100)
        self.assertIsNone(g.timer)
        self.assertIn((HOST, IP), race.HISTORY.failures)
        g.observe(False, 2048)
        self.assertIsNone(g.timer)
        g.observe(True, race.MEDIA_BYTES)
        self.assertFalse(race.HISTORY.failures)
        self.assertTrue(g.done)

    async def test_do_not_start_after_an_idle_period(self):
        self.guard.start -= 10
        self.guard.observe(False, 3400)
        self.assertIsNone(self.guard.timer)

    async def test_eof_disarms(self):
        self.guard.observe(False, 3400)
        timer = self.guard.timer
        self.guard.observe(False, 0)
        self.assertTrue(timer.cancelled())

    async def test_backoff_for_immediate_retry(self):
        self.guard.observe(False, 3200)
        with self.assertLogs(level="WARNING"):
            self.guard.expire()
        self.local.get_extra_info.return_value.setsockopt.assert_called_once_with(
            socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        retry = race.FirstReply(self.local, self.abort, HOST, IP)
        retry.observe(False, 3200)
        retry.expire()
        self.abort.assert_called_once_with()

    async def test_unrelated_domain_has_its_own_cooldown(self):
        other = race.FirstReply(self.local, self.abort, "rr2.googlevideo.com", IP)
        with self.assertLogs(level="WARNING") as logs:
            for guard in (self.guard, other):
                guard.observe(False, 4096)
                guard.expire()
        self.assertEqual(self.abort.call_count, 2)
        for line in logs.output:
            self.assertNotIn(HOST, line)
            self.assertNotIn(IP, line)

    def extended(self):
        g = race.FirstReply(self.local, self.abort, HOST, IP, reuse=True)
        self.addCleanup(g.stop)
        g.observe(False, 4096)
        g.observe(True, race.MEDIA_BYTES)
        self.assertIsNone(g.timer)
        return g

    async def test_idle_without_new_request_and_continuous_traffic(self):
        g = self.extended()
        g.last_io -= 5
        self.assertIsNone(g.timer)
        g.observe(True, 64000)
        g.observe(False, 2048)
        self.assertIsNone(g.timer)
        g.last_io -= 5
        g.observe(False, 45)
        g.burst -= 1
        g.observe(False, 1000)
        self.assertIsNone(g.timer)

    async def test_no_reuse_until_real_download(self):
        g = race.FirstReply(self.local, self.abort, HOST, IP, reuse=True)
        self.addCleanup(g.stop)
        g.observe(False, 64)
        g.observe(True, 120)
        g.last_io -= 5
        g.observe(False, 4500)
        self.assertIsNone(g.timer)

    async def test_idle_reuse_arms_once_and_recovers(self):
        g = self.extended()
        g.last_io -= 5
        g.observe(False, 600)
        g.observe(False, 600)
        timer = g.timer
        self.assertIsNotNone(timer)
        g.observe(True, 1)
        self.assertTrue(timer.cancelled())
        self.assertFalse(g.done)
        g.last_io -= 2
        g.observe(False, 4500)
        with self.assertLogs(level="WARNING") as logged:
            g.expire()
        self.assertIn("reuse_timeout", logged.output[-1])
        self.assertIn((HOST, IP), race.HISTORY.failures)
        self.abort.assert_called_once_with()

    async def test_disabling_at_runtime_does_not_reset_an_old_socket(self):
        g = self.extended()
        g.enabled = lambda initial: initial
        g.last_io -= 2
        g.observe(False, 4500)
        g.expire()
        self.abort.assert_not_called()
        self.assertFalse(race.HISTORY.failures)

    async def test_close_when_socket_option_is_unavailable(self):
        self.local.get_extra_info.return_value.setsockopt.side_effect = OSError()
        with self.assertLogs(level="WARNING"):
            self.guard.expire()
        self.abort.assert_called_once_with()

    async def relay(self, enabled, racing, reply, reuse=False):
        peer = asyncio.get_running_loop().create_future()

        def accept(reader, writer):
            peer.set_result((reader, writer))

        async def close_local(writer):
            with suppress(ConnectionResetError):
                await close(writer)

        async with (
            await asyncio.start_server(accept, "127.0.0.1", 0) as origin,
            await asyncio.start_server(race.handle, "127.0.0.1", 0) as proxy,
            AsyncExitStack() as peers,
        ):
            upstream = await asyncio.open_connection(*origin.sockets[0].getsockname())
            reader, writer = await bounded(peer)
            peers.push_async_callback(close, upstream[1])
            peers.push_async_callback(close, writer)

            async def negotiate(src, dst, active, progress):
                progress.update(host=HOST, ip=IP)
                return upstream

            with (
                patch.object(race, "race_enabled", return_value=racing),
                patch.object(race, "negotiate", negotiate),
                patch.object(race.os.path, "isfile", side_effect=lambda path:
                             reuse if path == race.REUSE_FLAG else enabled),
                patch.object(race, "FIRST_REPLY_TIMEOUT", 0.08),
                patch.object(race, "QUIET_INTERVAL", 0.03),
            ):
                client, sender = await asyncio.open_connection(*proxy.sockets[0].getsockname())
                peers.push_async_callback(close_local, sender)
                payload = b"x"*2048
                sender.write(payload)
                self.assertEqual(await bounded(reader.readexactly(len(payload))), payload)
                if reuse:
                    data = b"v" * race.MEDIA_BYTES
                    writer.write(data)
                    self.assertEqual(await bounded(client.readexactly(len(data))), data)
                    await asyncio.sleep(.06)
                    sender.write(payload)
                    self.assertEqual(await bounded(reader.readexactly(len(payload))), payload)
                if reply:
                    writer.write(b"y")
                    self.assertEqual(await bounded(client.readexactly(1)), b"y")
                if enabled and racing and not reply:
                    with self.assertRaises(ConnectionResetError):
                        await bounded(client.read())
                    self.assertEqual(await bounded(reader.read()), b"")
                else:
                    await asyncio.sleep(0.14)
                    writer.write(b"z")
                    self.assertEqual(await bounded(client.readexactly(1)), b"z")
                    sender.close()
                    writer.close()
                    self.assertEqual(await bounded(client.read()), b"")

    async def test_silent_server_closes_both_ends(self):
        with self.assertLogs(level="WARNING") as logged:
            await self.relay(enabled=True, racing=True, reply=False)
        self.assertIn("first_reply_timeout wait_ms=80", logged.output[-1])

    async def test_normal_response_keeps_tunnel_open(self):
        await self.relay(enabled=True, racing=True, reply=True)

    async def test_idle_reuse_silence_closes_both_ends(self):
        with self.assertLogs(level="WARNING") as logged:
            await self.relay(enabled=True, racing=True, reply=False, reuse=True)
        self.assertIn("reuse_timeout wait_ms=80", logged.output[-1])

    async def test_idle_reuse_normal_response_keeps_tunnel_open(self):
        await self.relay(enabled=True, racing=True, reply=True, reuse=True)

    async def test_passive_mode_learns_without_closing_connection(self):
        await self.relay(enabled=False, racing=True, reply=False)
        self.assertIn((HOST, IP), race.HISTORY.failures)
        self.assertFalse(race.HISTORY.retries)

    async def test_single_mode_has_no_timeout(self):
        await self.relay(enabled=True, racing=False, reply=False)
        self.assertFalse(race.HISTORY.failures)


if __name__ == "__main__":
    unittest.main()
