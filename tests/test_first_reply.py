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
        g.enabled = lambda initial, late, startup: initial
        g.last_io -= 2
        g.observe(False, 4500)
        g.expire()
        self.abort.assert_not_called()
        self.assertFalse(race.HISTORY.failures)

    def preconnected(self, pause=5.457, response=948):
        guard = race.FirstReply(self.local, self.abort, HOST, IP, reuse=True, preconnect=True)
        self.addCleanup(guard.stop)
        guard.observe(False, 64)
        if response:
            guard.observe(True, response)
        guard.start -= pause
        guard.last_io -= pause
        return guard

    async def test_preconnect_timer_starts_on_upload_and_never_just_for_idle(self):
        g = self.preconnected()
        self.assertIsNone(g.timer)
        g.observe(False, 600)
        self.assertIsNone(g.timer)
        g.observe(False, 490)
        self.assertAlmostEqual(g.timer.when() - g.late_start, race.PRECONNECT_TIMEOUT, places=2)
        with self.assertLogs(level="WARNING") as logs:
            g.expire()
        self.abort.assert_called_once_with()
        self.assertIn("preconnect_timeout wait_ms=2000", logs.output[-1])
        self.assertNotIn(HOST, logs.output[-1])
        self.assertIn((HOST, IP), race.HISTORY.failures)

    async def test_preconnect_no_extra_bytes_after_hello(self):
        g = self.preconnected(response=0)
        g.observe(False, 2048)
        self.assertIsNotNone(g.late_start)
        self.assertIsNotNone(g.timer)

    async def test_preconnect_small_reply_cancels_and_does_not_arm_twice(self):
        g = self.preconnected(pause=17.986, response=6395)
        g.observe(False, 1400)
        timer = g.timer
        with self.assertLogs(level="INFO") as logs:
            g.observe(True, 1)
        self.assertTrue(timer.cancelled())
        self.assertIn("preconnect_reply", logs.output[-1])
        self.assertNotIn(HOST, logs.output[-1])
        g.last_io -= 8
        g.observe(False, 3800)
        self.assertIsNone(g.timer)
        g.observe(True, race.MEDIA_BYTES)
        g.last_io -= 6
        g.observe(False, 1400)
        self.assertIsNotNone(g.timer)
        self.assertIsNone(g.late_start)
        self.abort.assert_not_called()

    async def test_preconnect_ignores_control_frames_and_no_quiet_interval(self):
        g = self.preconnected(pause=1)
        g.observe(False, 400)
        g.last_io -= 6
        g.observe(False, 512)
        g.burst -= 1
        g.observe(False, 800)
        self.assertIsNone(g.timer)
        g.last_io -= 6
        g.observe(False, 2000)
        self.assertIsNone(g.timer)

    async def test_preconnect_excludes_prior_complete_request_with_small_reply(self):
        g = race.FirstReply(self.local, self.abort, HOST, IP, reuse=True, preconnect=True)
        self.addCleanup(g.stop)
        g.observe(False, 2048)
        g.observe(True, 5000)
        g.last_io -= 5
        g.observe(False, 2048)
        self.assertIsNone(g.timer)

    async def test_preconnect_can_be_deactivated_before_deadline(self):
        g = self.preconnected()
        g.enabled = race.reply_limit_enabled
        g.observe(False, 5000)
        self.assertIsNotNone(g.timer)
        with (patch.object(race, "race_enabled", return_value=True),
              patch.object(race.os.path, "isfile", side_effect=lambda f: f != race.PRECONNECT_FLAG)):
            self.assertTrue(race.reply_limit_enabled(False))
            g.expire()
        self.abort.assert_not_called()
        self.assertFalse(race.HISTORY.failures)

    async def test_close_when_socket_option_is_unavailable(self):
        self.local.get_extra_info.return_value.setsockopt.side_effect = OSError()
        with self.assertLogs(level="WARNING"):
            self.guard.expire()
        self.abort.assert_called_once_with()

    def starting(self):
        g = race.FirstReply(self.local, self.abort, HOST, IP, reuse=True, preconnect=True, startup=True)
        self.addCleanup(g.stop)
        g.observe(False, 1950)
        g.observe(True, 1400)
        g.last_io -= 2.1
        self.assertIsNone(g.timer)
        return g

    async def test_startup_second_burst_only_after_quiet(self):
        g = self.starting()
        g.observe(False, 1500)
        self.assertIsNone(g.timer)
        g.observe(False, 2068)
        self.assertAlmostEqual(g.timer.when() - g.startup_start, race.STARTUP_TIMEOUT, places=2)
        with self.assertLogs(level="WARNING") as logs:
            g.expire()
        self.assertIn("startup_timeout wait_ms=1500", logs.output[-1])
        self.assertNotIn(HOST, logs.output[-1])
        self.abort.assert_called_once_with()
        self.assertIn((HOST, IP), race.HISTORY.failures)

    async def test_startup_rejects_small_or_scattered_control_frames(self):
        g = self.starting()
        g.observe(False, 2047)
        self.assertIsNone(g.timer)
        g.burst -= 1
        g.observe(False, 1000)
        self.assertIsNone(g.timer)
        g.observe(True, 300)
        g.observe(False, 3568)
        self.assertIsNone(g.timer)
        self.abort.assert_not_called()

    async def test_startup_first_byte_cancels_then_real_media_returns_to_reuse(self):
        g = self.starting()
        g.observe(False, 3568)
        timer = g.timer
        with self.assertLogs(level="INFO") as logs:
            g.observe(True, 1)
        self.assertIn("startup_reply", logs.output[-1])
        self.assertTrue(timer.cancelled())
        self.assertIsNone(g.startup_start)
        g.last_io -= 2
        g.observe(False, 3568)
        self.assertIsNotNone(g.startup_start)
        g.observe(True, race.MEDIA_BYTES)
        g.last_io -= 2
        g.observe(False, 1200)
        self.assertIsNone(g.startup_start)
        self.assertAlmostEqual(g.timer.when() - g.loop.time(), race.FIRST_REPLY_TIMEOUT, places=2)
        self.abort.assert_not_called()

    async def test_startup_timer_can_be_disarmed_live(self):
        g = self.starting()
        g.enabled = race.reply_limit_enabled
        g.observe(False, 3568)
        with (patch.object(race, "race_enabled", return_value=True),
              patch.object(race.os.path, "isfile", side_effect=lambda f: f != race.STARTUP_FLAG)):
            self.assertTrue(race.reply_limit_enabled(False, True))
            self.assertFalse(race.reply_limit_enabled(False, False, True))
            g.expire()
        self.abort.assert_not_called()
        self.assertFalse(race.HISTORY.failures)

    async def test_followup_checks_size_and_edge_against_socket_age(self):
        history = race.VideoHistory()
        history.remember(history.followups, HOST, (10, IP, 3566))
        for host, ip, size, opened in [(HOST, IP, 3565, 6), (HOST, IP, 3566, 11),
                                        (HOST, "192.0.2.2", 3566, 6), ("other", IP, 3566, 6)]:
            self.assertIsNone(history.followup_delay(host, ip, size, opened, 11))
        delay = history.followup_delay(HOST, IP, 3566, 6, 11)
        self.assertAlmostEqual(delay, 2.02)
        self.assertIsNone(history.followup_delay(HOST, IP, 3566, 6, 11))
        history.remember(history.followups, HOST, (10, IP, 3566))
        self.assertIsNone(history.followup_delay(HOST, IP, 3566, 6, 13))
        self.assertFalse(history.followups)

    async def test_followup_preserves_grace_and_cannot_chain(self):
        first = self.starting()
        retry = self.starting()
        first.observe(True, race.MEDIA_BYTES)
        first.last_io -= 5
        first.observe(False, 3555)
        with self.assertLogs(level="WARNING"):
            first.expire()
        when = race.HISTORY.retries[HOST]
        retry.observe(False, 3555)
        self.assertGreaterEqual(retry.timer.when(), when + race.RETRY_GRACE)
        self.assertFalse(race.HISTORY.followups)
        race.HISTORY.retries[HOST] -= 4
        with self.assertLogs(level="WARNING") as logs:
            retry.expire()
        self.assertIn("followup_timeout", logs.output[-1])
        self.assertEqual(self.abort.call_count, 2)
        self.assertFalse(race.HISTORY.followups)

    async def test_followup_after_address_change_and_tls_ticket(self):
        then = self.guard.loop.time() - 1.4
        race.HISTORY.timeout(HOST, "2001:db8::1", then, watch_size=3540)
        g = race.FirstReply(self.local, self.abort, HOST, IP, reuse=True, preconnect=True, startup=True)
        self.addCleanup(g.stop)
        g.observe(False, 64)
        g.observe(True, 4877)
        g.observe(False, 3540)
        self.assertIsNotNone(g.followup)
        self.assertGreaterEqual(g.timer.when(), then + race.RETRY_GRACE)
        with self.assertLogs(level="INFO") as logs:
            g.observe(True, 203)
        self.assertIn("followup_reply", logs.output[-1])
        self.assertIsNone(g.timer)
        self.abort.assert_not_called()

    async def test_followup_new_edge_coalesced_with_end_of_handshake(self):
        then = self.guard.loop.time() - 1.4
        race.HISTORY.timeout(HOST, "2001:db8::1", then, watch_size=3560)
        for size in (3559, 3560 + race.FRESH_OVERHEAD + 1):
            self.assertIsNone(race.HISTORY.followup_delay(HOST, IP, size, then + 1, then + 1.3))
        g = race.FirstReply(self.local, self.abort, HOST, IP, reuse=True, preconnect=True, startup=True)
        self.addCleanup(g.stop)
        g.observe(False, 3560 + 64)
        self.assertIsNotNone(g.followup)
        self.assertGreaterEqual(g.timer.when(), then + race.RETRY_GRACE)
        g.observe(True, 12)
        self.assertIsNone(g.timer)
        self.abort.assert_not_called()

    async def test_followup_split_across_reads_replaces_shorter_reuse_timer(self):
        first = self.starting()
        retry = self.starting()
        for g in (first, retry):
            g.observe(True, race.MEDIA_BYTES)
            g.last_io -= 2
        first.observe(False, 1321)
        first.observe(False, 2283)
        self.assertEqual(first.sent, 3604)
        with self.assertLogs(level="WARNING"):
            first.expire()
        when = race.HISTORY.retries[HOST]
        retry.observe(False, 1321)
        short = retry.timer
        self.assertIsNotNone(short)
        retry.candidate = (retry.candidate[0] - 0.18, 1321)
        retry.observe(False, 2283)
        self.assertTrue(short.cancelled())
        self.assertGreaterEqual(retry.timer.when(), when + race.RETRY_GRACE)
        self.assertEqual(retry.sent, 3604)
        retry.observe(True, 1)
        self.assertIsNone(retry.timer)
        self.abort.assert_called_once_with()

    async def test_followup_no_accumulation_across_gaps_or_incoming_data(self):
        for response in (True, False):
            retry = self.starting()
            race.HISTORY.remember(race.HISTORY.followups, HOST, (retry.loop.time(), IP, 3604))
            retry.observe(False, 1321)
            if response:
                retry.observe(True, 1)
            else:
                retry.candidate = (retry.candidate[0] - 0.35, 1321)
            retry.observe(False, 2283)
            self.assertIsNone(retry.followup)
            self.assertIn(HOST, race.HISTORY.followups)
        self.abort.assert_not_called()

    async def test_followup_ignored_when_startup_was_disabled_after_arming(self):
        g = self.starting()
        race.HISTORY.remember(race.HISTORY.followups, HOST, (g.loop.time(), IP, 3555))
        g.observe(False, 3555)
        self.assertIsNotNone(g.followup)
        g.enabled = race.reply_limit_enabled
        with (patch.object(race, "race_enabled", return_value=True),
              patch.object(race.os.path, "isfile", side_effect=lambda f: f != race.STARTUP_FLAG)):
            g.expire()
        self.abort.assert_not_called()
        self.assertFalse(race.HISTORY.failures)

    async def test_followup_is_not_part_of_preconnect_mode(self):
        then = self.guard.loop.time() - 1
        race.HISTORY.timeout(HOST, "2001:db8::1", then, watch_size=3540)
        g = self.preconnected(pause=0.1)
        g.observe(False, 3540)
        self.assertIsNone(g.timer)
        self.assertIn(HOST, race.HISTORY.followups)
        race.HISTORY.groups(HOST, [], then + race.RETRY_GRACE)
        self.assertFalse(race.HISTORY.followups)

    async def test_followup_on_established_download_is_cancelled_by_one_byte(self):
        retry = self.starting()
        retry.observe(True, race.MEDIA_BYTES)
        retry.last_io -= 2
        now = retry.loop.time()
        retry.start -= 9
        race.HISTORY.remember(race.HISTORY.followups, HOST, (now - 2, IP, 3566))
        retry.observe(False, 3566)
        self.assertAlmostEqual(retry.followup, race.STARTUP_TIMEOUT)
        timer = retry.timer
        with self.assertLogs(level="INFO") as logs:
            retry.observe(True, 1)
        self.assertIn("followup_reply", logs.output[-1])
        self.assertTrue(timer.cancelled())
        self.assertIsNone(retry.followup)
        self.abort.assert_not_called()

    async def relay(self, enabled, racing, reply, reuse=False, preconnect=False, late=False, startup=False):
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
                             {race.REUSE_FLAG: reuse, race.PRECONNECT_FLAG: preconnect,
                              race.STARTUP_FLAG: startup}.get(path, enabled)),
                patch.object(race, "STARTUP_TIMEOUT", 0.1),
                patch.object(race, "FIRST_REPLY_TIMEOUT", 0.08),
                patch.object(race, "PRECONNECT_IDLE", 0.03),
                patch.object(race, "PRECONNECT_TIMEOUT", 0.09),
                patch.object(race, "QUIET_INTERVAL", 0.03),
            ):
                client, sender = await asyncio.open_connection(*proxy.sockets[0].getsockname())
                peers.push_async_callback(close_local, sender)
                payload = b"x"*2048
                first = b"a"*64 if late else payload
                sender.write(first)
                self.assertEqual(await bounded(reader.readexactly(len(first))), first)
                if reuse:
                    data = b"v" * (948 if late or startup else race.MEDIA_BYTES)
                    writer.write(data)
                    self.assertEqual(await bounded(client.readexactly(len(data))), data)
                    await asyncio.sleep(.06)
                    sender.write(payload)
                    self.assertEqual(await bounded(reader.readexactly(len(payload))), payload)
                if reply:
                    writer.write(b"y")
                    self.assertEqual(await bounded(client.readexactly(1)), b"y")
                if enabled and racing and not reply and (not late or preconnect):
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

    async def test_preconnect_silent_late_first_upload_closes(self):
        with self.assertLogs(level="WARNING") as logs:
            await self.relay(True, True, False, reuse=True, preconnect=True, late=True)
        self.assertIn("preconnect_timeout wait_ms=90", logs.output[-1])

    async def test_preconnect_first_byte_preserves_the_tunnel(self):
        await self.relay(True, True, True, reuse=True, preconnect=True, late=True)

    async def test_startup_silent_reuse_closes_both_ends(self):
        with self.assertLogs(level="WARNING") as logs:
            await self.relay(True, True, False, reuse=True, preconnect=True, startup=True)
        self.assertIn("startup_timeout wait_ms=100", logs.output[-1])

    async def test_startup_response_keeps_both_ends(self):
        await self.relay(True, True, True, reuse=True, preconnect=True, startup=True)

    async def test_extended_without_preconnect_still_leaves_late_first_upload_alone(self):
        await self.relay(True, True, False, reuse=True, late=True)

    async def test_passive_mode_learns_without_closing_connection(self):
        await self.relay(enabled=False, racing=True, reply=False)
        self.assertIn((HOST, IP), race.HISTORY.failures)
        self.assertFalse(race.HISTORY.retries)

    async def test_single_mode_has_no_timeout(self):
        await self.relay(enabled=True, racing=False, reply=False)
        self.assertFalse(race.HISTORY.failures)


if __name__ == "__main__":
    unittest.main()
