#!/usr/bin/env python3
"""Loopback-only TLS connection racing for googlevideo.com. No TLS termination."""

import asyncio
import ipaddress
import logging
import os
import re
import socket
import time


# The matching nfqws2 profiles precede circular in install.sh.
MARKS = {"direct": 0x005A3201, "split": 0x005A3202, "fake": 0x005A3203}
PORT = 19083
DOMAIN = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*googlevideo\.com")


def validate_hello(body, kind):
    """Check the framing and fixed fields. TLS authentication stays with the client."""
    if len(body) < 38 or body[:2] != b"\x03\x03" or body[34] > 32:
        raise ValueError("invalid TLS hello")
    pos = 35 + body[34]
    if kind == 1:
        size = int.from_bytes(body[pos:pos + 2], "big")
        pos += 2 + size
        if size < 2 or size % 2 or pos >= len(body) or not body[pos]:
            raise ValueError("invalid client parameters")
        pos += 1 + body[pos]
    else:
        if pos + 3 > len(body) or body[pos:pos + 2] == b"\x00\x00" or body[pos + 2]:
            raise ValueError("invalid server parameters")
        pos += 3
    if pos == len(body):
        return
    end = pos + 2 + int.from_bytes(body[pos:pos + 2], "big")
    if end != len(body):
        raise ValueError("invalid extensions length")
    pos += 2
    while pos < end:
        pos += 4 + int.from_bytes(body[pos + 2:pos + 4], "big")
    if pos != end:
        raise ValueError("truncated extension")


async def read_hello(reader, kind):
    """Read whole TLS records. Never consume a following 0-RTT record."""
    wire, handshake = bytearray(), bytearray()
    for _ in range(32):
        header = await reader.readexactly(5)
        length = int.from_bytes(header[3:], "big")
        if header[:2] != b"\x16\x03" or header[2] not in (1, 2, 3) or not 1 <= length <= 16384:
            raise ValueError("expected TLS handshake")
        data = await reader.readexactly(length)
        wire.extend(header + data)
        handshake.extend(data)
        if handshake[0] != kind:
            raise ValueError("unexpected handshake message")
        if len(handshake) < 4:
            continue
        end = 4 + int.from_bytes(handshake[1:4], "big")
        if end > 65536 or (kind == 1 and len(handshake) > end):
            raise ValueError("unexpected ClientHello size or trailing data")
        if len(handshake) >= end:
            validate_hello(handshake[4:end], kind)
            return bytes(wire)
    raise ValueError("too many TLS fragments")


async def compete(hello, connect):
    """Select the first complete ServerHello. Close losers even on a tie or cancellation."""
    writers = []

    async def attempt(name):
        reader, writer = await connect(name)
        writers.append(writer)
        try:
            writer.write(hello)
            await writer.drain()
            return name, reader, writer, await read_hello(reader, 2)
        except BaseException:
            writer.close()
            raise

    tasks = [asyncio.create_task(attempt(name)) for name in MARKS]
    winner = None
    try:
        for done in asyncio.as_completed(tasks):
            try:
                winner = await done
                break
            except (OSError, EOFError, ValueError):
                continue
        if winner is None:
            raise OSError("no valid ServerHello")
    finally:
        for task in tasks:
            task.cancel()
        try:
            await asyncio.gather(*tasks, return_exceptions=True)
        except asyncio.CancelledError:
            winner = None
            raise
        finally:
            for writer in writers:
                if winner is None or writer is not winner[2]:
                    writer.close()
    return winner


async def socks_request(reader, writer):
    version, count = await reader.readexactly(2)
    if version != 5 or 0 not in await reader.readexactly(count):
        writer.write(b"\x05\xff")
        raise ValueError("SOCKS5 requires no-auth method")
    writer.write(b"\x05\x00")
    if await reader.readexactly(4) != b"\x05\x01\x00\x03":
        writer.write(reply(8))
        raise ValueError("expected CONNECT with domain name")
    size = (await reader.readexactly(1))[0]
    host = (await reader.readexactly(size)).lower().removesuffix(b".")
    port = await reader.readexactly(2)
    if len(host) > 253 or not DOMAIN.fullmatch(host.decode("ascii", "replace")) or port != b"\x01\xbb":
        writer.write(reply(2))
        raise ValueError("destination refused")
    return host.decode("ascii")


def reply(status, addr=("0.0.0.0", 0)):
    ip = ipaddress.ip_address(addr[0])
    return bytes([5, status, 0, 1 if ip.version == 4 else 4]) + ip.packed + addr[1].to_bytes(2, "big")


async def resolve(host):
    loop = asyncio.get_running_loop()
    records = await loop.getaddrinfo(host + ".", 443, type=socket.SOCK_STREAM)
    addresses = []
    for family, _, _, _, dest in records:
        ip = ipaddress.ip_address(dest[0])
        if ip.is_global and not ip.is_multicast and (family, dest) not in addresses:
            addresses.append((family, dest))
    if not addresses:
        raise OSError("no public address")
    return addresses


async def dial(addresses, mark):
    loop = asyncio.get_running_loop()
    for family, dest in addresses[:3]:
        sock = socket.socket(family, socket.SOCK_STREAM)
        try:
            sock.setblocking(False)
            if mark:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, mark)
            try:
                await asyncio.wait_for(loop.sock_connect(sock, dest), 2)
            except (OSError, asyncio.TimeoutError):
                sock.close()
                continue
            return await asyncio.open_connection(sock=sock)
        except BaseException:
            sock.close()
            raise
    raise OSError("TCP connect failed")


async def negotiate(reader, writer, racing):
    host = await socks_request(reader, writer)
    started = time.monotonic()
    sockets = {}
    selected = None
    connected = False
    try:
        addresses = await resolve(host)
        resolved = time.monotonic()
        modes = MARKS if racing else {"single": 0}
        sockets = {name: asyncio.create_task(dial(addresses, mark)) for name, mark in modes.items()}
        # A SOCKS client may wait for CONNECT success before sending ClientHello.
        for done in asyncio.as_completed(sockets.values()):
            try:
                first = await done
                break
            except OSError:
                continue
        else:
            raise OSError("all connections failed")
        tcp_ready = time.monotonic()
        writer.write(reply(0, first[1].get_extra_info("sockname")))
        connected = True
        hello = await read_hello(reader, 1)
        sent = time.monotonic()

        async def connect(name):
            return await sockets[name]

        if racing:
            name, upstream, selected, response = await compete(hello, connect)
        else:
            name = "single"
            upstream, out = first
            out.write(hello)
            await out.drain()
            response = await read_hello(upstream, 2)
            selected = out
        answered = time.monotonic()
        logging.info(
            "path=%s dns_ms=%d tcp_ms=%d client_ms=%d tls_ms=%d hello_ms=%d",
            name, (resolved - started) * 1000, (tcp_ready - resolved) * 1000,
            (sent - tcp_ready) * 1000, (answered - sent) * 1000, (answered - started) * 1000,
        )
        writer.write(response)
        return upstream, selected
    except OSError:
        if not connected:
            writer.write(reply(4))
        raise
    finally:
        # CONNECT, a stalled client, or the whole race can be cancelled at any point.
        for task in sockets.values():
            task.cancel()
        try:
            await asyncio.gather(*sockets.values(), return_exceptions=True)
        except asyncio.CancelledError:
            selected = None
            raise
        finally:
            for task in sockets.values():
                if task.done() and not task.cancelled() and task.exception() is None:
                    out = task.result()[1]
                    if out is not selected:
                        out.close()


async def pump(reader, writer, last_io):
    while True:
        try:
            data = await asyncio.wait_for(reader.read(65536), 300)
        except asyncio.TimeoutError:
            # A long video may be busy in only one direction.
            if time.monotonic() - last_io[0] < 300:
                continue
            raise
        if not data:
            writer.write_eof()
            return
        last_io[0] = time.monotonic()
        writer.write(data)
        await asyncio.wait_for(writer.drain(), 300)


def race_enabled():
    return os.path.isfile("/run/zapret2-race.ready") and not os.path.exists("/opt/zapret2/.race-paused")


async def handle(reader, writer):
    output = None
    pumps = []
    try:
        upstream, output = await asyncio.wait_for(negotiate(reader, writer, race_enabled()), 10)
        last_io = [time.monotonic()]
        pumps = [asyncio.create_task(pump(reader, output, last_io)),
                 asyncio.create_task(pump(upstream, writer, last_io))]
        await asyncio.gather(*pumps)
    except (OSError, EOFError, ValueError, asyncio.TimeoutError) as error:
        if output is None:
            logging.warning("handshake failed: %s", type(error).__name__)
    finally:
        for task in pumps:
            task.cancel()
        if output is not None:
            output.close()
        writer.close()


async def main():
    # Fail startup if systemd did not supply the capability required by this kernel.
    with socket.socket() as test:
        test.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, MARKS["direct"])
    server = await asyncio.start_server(handle, "127.0.0.1", PORT)
    if "NOTIFY_SOCKET" in os.environ:
        address = os.environ["NOTIFY_SOCKET"]
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notify:
            notify.sendto(b"READY=1", "\0" + address[1:] if address.startswith("@") else address)
    logging.info("listening on 127.0.0.1:%s", PORT)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    asyncio.run(main())
