"""First-reply timeout is opt-in and only applies at connection startup."""

import asyncio
import socket
import struct
import unittest
from contextlib import AsyncExitStack, suppress
from unittest.mock import AsyncMock, Mock, patch

from test_race import bounded, close, race


class FirstReplyTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        state = patch.object(race.FirstReply, "retry_after", 0.0)
        state.start()
        self.addCleanup(state.stop)
        self.abort = Mock()
        self.local = Mock()
        self.guard = race.FirstReply(self.local, self.abort)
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
        retry = race.FirstReply(self.local, self.abort)
        retry.observe(False, 3200)
        retry.expire()
        self.abort.assert_called_once_with()

    async def test_close_when_socket_option_is_unavailable(self):
        self.local.get_extra_info.return_value.setsockopt.side_effect = OSError()
        with self.assertLogs(level="WARNING"):
            self.guard.expire()
        self.abort.assert_called_once_with()

    async def relay(self, enabled, racing, reply):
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
            with (
                patch.object(race, "race_enabled", return_value=racing),
                patch.object(race, "negotiate", AsyncMock(return_value=upstream)),
                patch.object(race.os.path, "isfile", return_value=enabled),
                patch.object(race, "FIRST_REPLY_TIMEOUT", 0.08),
            ):
                client, sender = await asyncio.open_connection(*proxy.sockets[0].getsockname())
                peers.push_async_callback(close_local, sender)
                payload = b"x"*2048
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

    async def test_disabled_has_no_timeout(self):
        await self.relay(enabled=False, racing=True, reply=False)

    async def test_single_mode_has_no_timeout(self):
        await self.relay(enabled=True, racing=False, reply=False)


if __name__ == "__main__":
    unittest.main()
