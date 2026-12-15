"""SOCKS5 and authenticated TLS over loopback. Use real SO_MARK when allowed."""

import asyncio
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import race


HOST = "r1.googlevideo.com"
REQUEST = f"GET /video HTTP/1.1\r\nHost: {HOST}\r\n\r\n".encode()
RESPONSE = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"


@unittest.skipUnless(shutil.which("openssl"), "requires openssl")
@unittest.skipUnless(hasattr(asyncio.StreamWriter, "start_tls"), "requires Python 3.11+")
class RelayTests(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as tmp:
            cert, key = Path(tmp) / "cert.pem", Path(tmp) / "key.pem"
            subprocess.run([
                "openssl", "req", "-x509", "-newkey", "ec",
                "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1",
                "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:*.googlevideo.com",
                "-keyout", key, "-out", cert,
            ], check=True, capture_output=True)
            cls.server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            cls.server.load_cert_chain(cert, key)
            cls.client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            cls.client.load_verify_locations(cafile=cert)

    async def exchange(self, enabled):
        marks, requests = [], []
        finished = asyncio.Queue()
        connect = race.dial
        use_marks = False
        if hasattr(socket, "SO_MARK"):
            with socket.socket() as test:
                try:
                    test.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, race.MARKS["direct"])
                    use_marks = True
                except PermissionError:
                    pass

        async def serve(reader, writer):
            try:
                try:
                    await writer.start_tls(self.server)
                except ConnectionResetError:
                    return  # Losing paths close after ServerHello.
                requests.append(await reader.readuntil(b"\r\n\r\n"))
                writer.write(RESPONSE)
                await writer.drain()
            finally:
                writer.close()
                finished.put_nowait(None)

        async def dial(addresses, mark):
            marks.append(mark)
            reader, writer = await connect(addresses, mark if use_marks else 0)
            if use_marks:
                sock = writer.get_extra_info("socket")
                self.assertEqual(sock.getsockopt(socket.SOL_SOCKET, socket.SO_MARK), mark)
            return reader, writer

        async with (
            asyncio.timeout(5),
            await asyncio.start_server(serve, "127.0.0.1", 0) as origin,
            await asyncio.start_server(race.handle, "127.0.0.1", 0) as proxy,
        ):
            target = [(socket.AF_INET, origin.sockets[0].getsockname())]
            with (
                patch.object(race, "resolve", return_value=target) as resolve,
                patch.object(race, "dial", dial),
                patch.object(race, "race_enabled", return_value=enabled),
            ):
                reader, writer = await asyncio.open_connection(*proxy.sockets[0].getsockname())
                try:
                    writer.write(b"\x05\x01\x00")
                    self.assertEqual(await reader.readexactly(2), b"\x05\x00")
                    writer.write(b"\x05\x01\x00\x03" + bytes([len(HOST)]) + HOST.encode() + b"\x01\xbb")
                    self.assertEqual((await reader.readexactly(10))[:4], b"\x05\x00\x00\x01")
                    await writer.start_tls(self.client, server_hostname=HOST)
                    writer.write(REQUEST)
                    await writer.drain()
                    self.assertEqual(await reader.read(), RESPONSE)
                finally:
                    writer.close()
                    await writer.wait_closed()
                for _ in marks:
                    await finished.get()
                resolve.assert_awaited_once_with(HOST)
        self.assertCountEqual(marks, race.MARKS.values() if enabled else [0])
        self.assertEqual(requests, [REQUEST])

    async def test_racing(self):
        await self.exchange(True)

    async def test_single(self):
        await self.exchange(False)


if __name__ == "__main__":
    unittest.main()
