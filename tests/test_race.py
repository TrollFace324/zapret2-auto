"""Offline tests for TLS framing and the three-way race on loopback."""

import asyncio
import json
import socket
import sys
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import race


def record(body):
    return b"\x16\x03\x03" + len(body).to_bytes(2, "big") + body


def hello(kind, options):
    # TLS 1.2, distinct randoms, empty session ID, AES128-GCM-SHA256.
    body = b"\x03\x03" + bytes([kind]) * 32 + b"\x00" + options
    msg = bytes([kind]) + len(body).to_bytes(3, "big") + body
    return record(msg[:2]) + record(msg[2:17]) + record(msg[17:])


CLIENT = hello(1, b"\x00\x02\x00\x9c\x01\x00\x00\x00")
SERVER = hello(2, b"\x00\x9c\x00\x00\x00")
EXTRA = b"\x17\x03\x03\x00\x04data"
PATHS = ("direct", "split", "fake")


def bounded(awaitable):
    return asyncio.wait_for(awaitable, 5)


class HelloTests(unittest.IsolatedAsyncioTestCase):
    async def test_no_trailing_data_in_client_handshake_record(self):
        body = b"\x03\x03" + b"a" * 32 + b"\x00\x00\x02\x00\x9c\x01\x00"
        reader = asyncio.StreamReader()
        reader.feed_data(record(b"\x01" + len(body).to_bytes(3, "big") + body + EXTRA))
        with self.assertRaises(ValueError):
            await race.read_hello(reader, 1)

    async def test_fragmented_header_and_body(self):
        for kind, data in [(1, CLIENT), (2, SERVER)]:
            reader = asyncio.StreamReader()
            reader.feed_data(data + EXTRA)
            reader.feed_eof()
            self.assertEqual(await race.read_hello(reader, kind), data)
            self.assertEqual(await reader.read(), EXTRA)

    async def test_invalid_or_incomplete_hello(self):
        for data in (b"HTTP/1.1 403", CLIENT, SERVER[:-1], record(b"\x02\x00\x00\x00")):
            with self.subTest(data=data):
                reader = asyncio.StreamReader()
                reader.feed_data(data)
                reader.feed_eof()
                with self.assertRaises((ValueError, asyncio.IncompleteReadError)):
                    await race.read_hello(reader, 2)


class DestinationTests(unittest.IsolatedAsyncioTestCase):
    def test_remnawave_route(self):
        example = Path(__file__).resolve().parents[1] / "remnawave.json"
        config = json.loads(example.read_text(encoding="utf-8"))
        outbound, = config["outbounds"]
        rule, = config["routing"]["rules"]
        self.assertEqual(outbound["settings"], {"address": "127.0.0.1", "port": race.PORT})
        self.assertEqual(rule["outboundTag"], outbound["tag"])
        self.assertEqual((rule["domain"], rule["network"], rule["port"]),
                         (["domain:googlevideo.com"], "tcp", "443"))

    async def test_destination_policy(self):
        for host, port in [(b"googlevideo.com.other", 443), (b"othergooglevideo.com", 443),
                           (b"r1.googlevideo.com", 80), (b".googlevideo.com", 443)]:
            reader = asyncio.StreamReader()
            reader.feed_data(b"\x05\x01\x00\x05\x01\x00\x03" + bytes([len(host)]) + host
                             + port.to_bytes(2, "big"))
            with self.assertRaises(ValueError):
                await race.socks_request(reader, Mock())

    async def test_nonpublic_dns_answers(self):
        answers = [(socket.AF_INET, 1, 0, "", ("127.0.0.1", 443)),
                   (socket.AF_INET6, 1, 0, "", ("::1", 443, 0, 0))]
        with patch.object(asyncio.get_running_loop(), "getaddrinfo", return_value=answers):
            with self.assertRaises(OSError):
                await race.resolve("r1.googlevideo.com")


async def close(writer):
    writer.close()
    await writer.wait_closed()


class RaceTests(unittest.IsolatedAsyncioTestCase):
    async def begin(self, paths=PATHS, pending=None):
        # Wait for the complete ClientHello on every path before replying.
        peers = {name: asyncio.get_running_loop().create_future() for name in paths}
        ports = {}
        self.clients = {}
        self.peers = {}

        def accept(reader, writer, name):
            self.addAsyncCleanup(close, writer)
            peers[name].set_result((reader, writer))

        for name in paths:
            server = await asyncio.start_server(
                lambda r, w, n=name: accept(r, w, n), "127.0.0.1", 0
            )
            self.addAsyncCleanup(server.wait_closed)
            self.addCleanup(server.close)
            ports[name] = server.sockets[0].getsockname()[1]

        async def connect(name):
            if name not in ports:
                if pending is not None:
                    await pending
                raise ConnectionRefusedError(name)
            reader, writer = await asyncio.open_connection("127.0.0.1", ports[name])
            self.addAsyncCleanup(close, writer)
            self.clients[name] = writer
            return reader, writer

        task = asyncio.create_task(race.compete(CLIENT, connect))

        async def stop():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)

        self.addAsyncCleanup(stop)
        for name, peer in peers.items():
            reader, writer = await bounded(peer)
            self.peers[name] = reader, writer
            self.assertEqual(await bounded(reader.readexactly(len(CLIENT))), CLIENT)
        return task

    async def check_eof(self, name, expected=b""):
        reader, _ = self.peers[name]
        self.assertEqual(await bounded(reader.read()), expected)
        self.assertTrue(self.clients[name].is_closing())

    async def test_first_valid_reply_wins(self):
        task = await self.begin()
        self.peers["direct"][1].write(b"\x15\x03\x03\x00\x02\x02\x28")
        await self.check_eof("direct")
        self.peers["split"][1].write(SERVER + EXTRA)
        name, reader, writer, reply = await bounded(task)
        self.assertEqual((name, reply), ("split", SERVER))
        await self.check_eof("fake")
        self.assertEqual(await bounded(reader.readexactly(len(EXTRA))), EXTRA)
        writer.write(EXTRA)
        await writer.drain()
        await close(writer)
        await self.check_eof("split", EXTRA)

    async def test_all_failed(self):
        task = await self.begin(("direct", "fake"))
        self.peers["direct"][1].write(CLIENT)
        self.peers["fake"][1].close()
        with self.assertRaises(OSError) as exc:
            await bounded(task)
        self.assertNotIsInstance(exc.exception, asyncio.TimeoutError)
        await self.check_eof("direct")
        await self.check_eof("fake")

    async def test_simultaneous_success_keeps_one_writer(self):
        writers = {name: Mock(drain=AsyncMock()) for name in PATHS}

        async def connect(name):
            reader = asyncio.StreamReader()
            reader.feed_data(SERVER)
            return reader, writers[name]

        name, _, winner, _ = await bounded(race.compete(CLIENT, connect))
        self.assertIs(winner, writers[name])
        for path, writer in writers.items():
            writer.write.assert_called_once_with(CLIENT)
            self.assertEqual(writer.close.called, path != name)

    async def test_external_timeout(self):
        pending = asyncio.get_running_loop().create_future()
        task = await self.begin(("direct", "split"), pending)
        with self.assertRaises(asyncio.TimeoutError):
            await asyncio.wait_for(task, timeout=0)
        self.assertTrue(pending.cancelled())
        await self.check_eof("direct")
        await self.check_eof("split")


if __name__ == "__main__":
    unittest.main()
