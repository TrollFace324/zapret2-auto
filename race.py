#!/usr/bin/env python3
"""Loopback-only TLS connection racing for googlevideo.com. No TLS termination."""

import asyncio
from collections import OrderedDict
import ipaddress
import logging
import os
from pathlib import Path
import re
import socket
import struct
import time


# The matching nfqws2 profiles precede circular in install.sh.
MARKS = {"direct": 0x005A3201, "split": 0x005A3202, "fake": 0x005A3203}
PORT = 19083
TRANSPARENT_PORT = 19084
RUNTIME = Path("/run/zapret2-race")
TRANSPARENT_OFF = "/opt/zapret2/.transparent-off"
SNI_TIMEOUT = 0.5
SO_ORIGINAL_DST = 80  # Linux nf_nat, both SOL_IP and SOL_IPV6.
ORIGINAL_LAYOUT = {
    socket.AF_INET: (socket.IPPROTO_IP, 4, 16),
    socket.AF_INET6: (socket.IPPROTO_IPV6, 8, 28),
}
BACKUP_DELAY = 0.250
RECOVERY_WINDOW = 0.075
HANDSHAKE_TIMEOUT = 10
FIRST_REPLY_TIMEOUT = 0.9
FIRST_REPLY_FLAG = "/opt/zapret2/.race-first-reply"
REUSE_FLAG = "/opt/zapret2/.race-reuse"
PRECONNECT_FLAG = "/opt/zapret2/.race-preconnect"
PRECONNECT_IDLE = 3.0
PRECONNECT_TIMEOUT = 2.0
STARTUP_FLAG = "/opt/zapret2/.race-startup"
STARTUP_TIMEOUT = 1.5
STARTUP_BYTES = 2048
FRESH_OVERHEAD = 128
REQUEST_BYTES = 1024
BURST_WINDOW = 0.25
FAILURE_TTL = 60.0
RETRY_GRACE = 3.0
HISTORY_LIMIT = 512
QUIET_INTERVAL = 0.5
MEDIA_BYTES = 32768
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
    extensions = pos
    while pos < end:
        pos += 4 + int.from_bytes(body[pos + 2:pos + 4], "big")
    if pos != end:
        raise ValueError("truncated extension")
    return extensions


def video_sni(body, pos):
    """Only accept one complete, unambiguous host_name from the SNI list."""
    host = None
    while pos is not None and pos < len(body):
        kind, length = struct.unpack_from("!HH", body, pos)
        pos += 4
        data = body[pos:pos + length]
        pos += length
        if kind != 0:
            continue
        if host is not None or len(data) < 6:
            return None
        total, name_type, size = struct.unpack_from("!HBH", data)
        if total != length - 2 or name_type != 0 or size != length - 5:
            return None
        host = data[5:].decode("ascii", "replace").lower().removesuffix(".")
        if len(host) > 253 or not DOMAIN.fullmatch(host):
            return None
    return host


async def read_hello(reader, kind, *, sniff=False):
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
            body = handshake[4:end]
            extensions = validate_hello(body, kind)
            if sniff:
                return bytes(wire), video_sni(body, extensions)
            return bytes(wire)
    raise ValueError("too many TLS fragments")


async def first_success(tasks, message, fallback=None):
    """Release the other family early when all three initial paths fail."""
    failures = 0
    for done in asyncio.as_completed(tasks):
        try:
            return await done
        except (OSError, EOFError, ValueError):
            failures += 1
            if fallback is not None and failures == len(MARKS):
                fallback.set()
    raise OSError(message)


async def compete(hello, connect, paths=MARKS, preferred=()):
    """Race every ClientHello now. Give healthy paths a short head start at selection only."""
    writers = []
    pending = set(preferred)
    released = asyncio.Event()

    async def attempt(name):
        writer = None
        try:
            reader, writer = await connect(name)
            writers.append(writer)
            writer.write(hello)
            await writer.drain()
            response = await read_hello(reader, 2)
            if pending and name not in pending:
                # This IP recently stalled after TLS. Keep its valid hello as
                # insurance, without delaying any TCP connects or TLS writes.
                try:
                    await asyncio.wait_for(released.wait(), RECOVERY_WINDOW)
                except asyncio.TimeoutError:
                    pass
                if reader.at_eof() or writer.is_closing():
                    raise EOFError
            return name, reader, writer, response
        except BaseException:
            if writer is not None:
                writer.close()
            if name in pending:
                pending.remove(name)
                if not pending:
                    released.set()
            raise

    tasks = [asyncio.create_task(attempt(name)) for name in paths]
    winner = None
    try:
        winner = await first_success(tasks, "no valid ServerHello")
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


class VideoHistory:
    """Short-lived hints about observed silence, never a DNS or URL cache."""
    def __init__(self):
        self.failures = OrderedDict()
        self.retries = OrderedDict()
        self.followups = OrderedDict()

    @staticmethod
    def remember(table, key, now):
        table[key] = now
        table.move_to_end(key)
        if len(table) > HISTORY_LIMIT:
            table.popitem(last=False)

    def timeout(self, host, ip, now, *, reset=True, watch_size=None):
        """Give a player's immediate retry a grace period on this hostname only."""
        self.remember(self.failures, (host, ip), now)
        if not reset or now - self.retries.get(host, -float("inf")) < RETRY_GRACE:
            return False
        self.remember(self.retries, host, now)
        self.followups.pop(host, None)
        if watch_size is not None:
            self.remember(self.followups, host, (now, ip, watch_size))
        return True

    def followup_delay(self, host, ip, sent, started, now):
        # A player can retry on an existing socket or reconnect to a new IP.
        # Byte counts are only a hint. Never shorten grace or chain retries.
        last = self.followups.get(host)
        if last is None:
            return None
        when, address, size = last
        if now - when >= RETRY_GRACE:
            del self.followups[host]
            return None
        reused = started < when and ip == address and size == sent
        # A first read on the alternate address can also include the end of
        # the TLS handshake. Keep the tolerance one-sided and tightly bounded.
        reconnected = started >= when and ip != address and 0 <= sent - size <= FRESH_OVERHEAD
        if not (reused or reconnected):
            return None
        del self.followups[host]
        return max(STARTUP_TIMEOUT, RETRY_GRACE - (now - when) + 0.02)

    def received(self, host, ip, started):
        key = (host, ip)
        if self.failures.get(key, float("inf")) <= started:
            self.failures.pop(key, None)

    def groups(self, host, addresses, now):
        # Only reorder addresses returned in *this* lookup of the same host.
        # Do not let a dead IPv6 address delay a working IPv4 one, or vice versa.
        for table, ttl in ((self.failures, FAILURE_TTL), (self.retries, RETRY_GRACE)):
            while table and now - next(iter(table.values())) >= ttl:
                table.popitem(last=False)
        while self.followups and now - next(iter(self.followups.values()))[0] >= RETRY_GRACE:
            self.followups.popitem(last=False)
        fresh, suspect = [], []
        for entry in addresses:
            (suspect if (host, entry[1][0]) in self.failures else fresh).append(entry)
        if suspect and len(fresh) == 1:
            return [fresh, suspect], True
        candidates = fresh + suspect
        if len(candidates) < 2:
            return [candidates], False
        first = candidates[0][0]
        # Prefer diversity across families, then distinct IPs of one family.
        # Keep recent failures behind all other addresses, including siblings.
        if any(a[0] != first for a in (fresh or candidates)):
            primary = [a for a in candidates if a[0] == first]
            alternate = [a for a in candidates if a[0] != first]
        else:
            primary, alternate = candidates[::2], candidates[1::2]
        return [primary, alternate], False


HISTORY = VideoHistory()


def supports_original_dst(sock):
    """An unconnected listener has no conntrack entry (ENOENT) on supported kernels."""
    level, _, length = ORIGINAL_LAYOUT[sock.family]
    try:
        return len(sock.getsockopt(level, SO_ORIGINAL_DST, length)) == length
    except FileNotFoundError:
        return True
    except OSError:
        return False


def original_destination(writer):
    """Recover the pre-REDIRECT address. Never accept a client-supplied target."""
    sock = writer.get_extra_info("socket")
    family = sock.family
    if family not in ORIGINAL_LAYOUT:
        raise ValueError("unexpected address family")
    level, offset, length = ORIGINAL_LAYOUT[family]
    raw = sock.getsockopt(level, SO_ORIGINAL_DST, length)
    if len(raw) != length or struct.unpack_from("H", raw)[0] != family:
        raise ValueError("missing original destination")
    ip = ipaddress.ip_address(raw[offset:offset + (4 if offset == 4 else 16)])
    if raw[2:4] != b"\x01\xbb" or not ip.is_global or ip.is_multicast:
        raise ValueError("not a public TCP 443 redirect")
    addr = (str(ip), 443) if family == socket.AF_INET else (str(ip), 443, 0, 0)
    return family, addr


class Prefix:
    """Preserve every consumed byte if TLS sniffing times out or declines a stream."""
    def __init__(self, reader):
        self.reader = reader
        self.data = bytearray()

    async def readexactly(self, size):
        start = len(self.data)
        end = start + size
        while len(self.data) < end:
            block = await self.reader.read(end - len(self.data))
            if not block:
                raise EOFError
            self.data.extend(block)
            if self.data[0] != 22:
                raise ValueError("not TLS")
        return bytes(self.data[start:])


async def transparent_open(reader, writer, racing, progress):
    original = original_destination(writer)
    prefix = Prefix(reader)
    started = time.monotonic()
    if racing and not os.path.exists(TRANSPARENT_OFF):
        progress["phase"] = "sniff"
        try:
            hello, host = await asyncio.wait_for(read_hello(prefix, 1, sniff=True), SNI_TIMEOUT)
        except (ValueError, EOFError, asyncio.TimeoutError):
            host = None
        if host is not None:
            progress["phase"] = "dns"
            progress["dns_start"] = time.monotonic()
            progress["sniff_time"] = progress["dns_start"] - started
            try:
                addresses = await asyncio.wait_for(resolve(host), 1.0)
            except (OSError, asyncio.TimeoutError):
                addresses = []
            # SNI alone must not cause fan-out or change an arbitrary destination.
            if original in addresses:
                progress["host"] = host
                addresses.remove(original)
                addresses.insert(0, original)
                return await choose(reader, writer, True, progress, started, addresses, hello)
            logging.info("ingress=transparent passthrough=unconfirmed_address")
    progress["phase"] = "passthrough"
    family, addr = original
    upstream, output = await asyncio.open_connection(addr[0], addr[1], family=family)
    try:
        output.write(prefix.data)
        return upstream, output
    except BaseException:
        output.close()
        raise


async def negotiate(reader, writer, racing, progress):
    host = await socks_request(reader, writer)
    progress["host"] = host
    started = time.monotonic()
    progress["phase"] = "dns"
    try:
        addresses = await resolve(host)
    except OSError:
        writer.write(reply(4))
        raise
    return await choose(reader, writer, racing, progress, started, addresses)


async def choose(reader, writer, racing, progress, started, addresses, hello=None):
    transparent = hello is not None
    sockets = {}
    selected = None
    connected = transparent
    timer = None
    try:
        resolved = time.monotonic()
        modes = MARKS if racing else {"single": 0}
        groups, recovery = (HISTORY.groups(progress["host"], addresses, resolved)
                            if racing else ([addresses], False))
        fallback = asyncio.Event() if len(groups) > 1 else None
        loop = asyncio.get_running_loop()

        async def open_path(index, mark):
            if index:
                await fallback.wait()
                progress["fallback"] = "started"
            return await dial(groups[index], mark)

        progress["phase"] = "tcp"
        for index in range(len(groups)):
            for name, mark in modes.items():
                sockets[name, index] = asyncio.create_task(open_path(index, mark))
        if fallback is not None:
            if transparent:
                fallback.set()
            else:
                # SOCKS needs a TCP result before it can request ClientHello.
                timer = loop.call_later(BACKUP_DELAY, fallback.set)
        # A SOCKS client may wait for CONNECT success before sending ClientHello.
        first = await first_success(sockets.values(), "all connections failed", fallback)
        tcp_ready = time.monotonic()
        if timer is not None:
            timer.cancel()
        if not transparent:
            writer.write(reply(0, first[1].get_extra_info("sockname")))
            connected = True
            progress["phase"] = "client_hello"
            hello = await read_hello(reader, 1)
        sent = time.monotonic()
        progress["phase"] = "server_hello"

        async def connect(key):
            return await sockets[key]

        if racing:
            if fallback is not None:
                fallback.set()
            preferred = [(name, 0) for name in modes] if recovery else ()
            (name, index), upstream, selected, response = await compete(hello, connect, sockets, preferred)
            if index:
                progress["fallback"] = "won"
        else:
            name = "single"
            upstream, out = first
            out.write(hello)
            await out.drain()
            response = await read_hello(upstream, 2)
            selected = out
        answered = time.monotonic()
        progress["phase"] = "handoff"
        family = ipaddress.ip_address(selected.get_extra_info("sockname")[0]).version
        progress["ip"] = selected.get_extra_info("peername")[0]
        logging.info(
            "path=%s dns_ms=%d tcp_ms=%d client_ms=%d tls_ms=%d hello_ms=%d ip=%d fallback=%s ingress=%s "
            "selection=%s",
            name, (resolved - progress.get("dns_start", started)) * 1000, (tcp_ready - resolved) * 1000,
            (sent - tcp_ready + progress.get("sniff_time", 0)) * 1000,
            (answered - sent) * 1000, (answered - started) * 1000,
            family, progress["fallback"], "transparent" if transparent else "socks",
            "recovery" if recovery else "parallel" if fallback is not None else "single_ip",
        )
        writer.write(response)
        return upstream, selected
    except OSError:
        if not connected:
            writer.write(reply(4))
        raise
    finally:
        # CONNECT, a stalled client, or the whole race can be cancelled at any point.
        if timer is not None:
            timer.cancel()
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


class FirstReply:
    """Observe initial silence. Only a configured abort callback may close a connection.

    TLS is opaque. Never arm just because a socket is idle. Distinguish the
    first substantial upload on a preconnected socket from a reused stream.
    """
    def __init__(self, local, abort, host, ip, reuse=False, enabled=None, *, preconnect=False, startup=False):
        self.local = local
        self.abort = abort
        self.host = host
        self.ip = ip
        self.reuse = reuse
        self.preconnect = preconnect and reuse
        self.startup = startup and self.preconnect
        self.startup_ready = False
        self.startup_start = None
        self.followup = None
        self.candidate = None
        self.early_bytes = 0
        self.late_start = None
        self.enabled = enabled
        self.loop = asyncio.get_running_loop()
        self.start = self.loop.time()
        self.last_io = self.start
        self.initial = True
        self.burst = None
        self.timer = None
        self.sent = 0
        self.received = 0
        self.done = False

    def watch_followup(self, now, gap, size):
        """A single encrypted upload may span multiple TCP reads."""
        if self.followup is not None or self.host not in HISTORY.followups:
            self.candidate = None
            return False
        since, total = self.candidate or (now, 0)
        if now - since > BURST_WINDOW:
            since, total = now, 0
        if not total and gap < QUIET_INTERVAL and now - self.start >= RETRY_GRACE:
            return False
        total += size
        self.candidate = (since, total)
        if total < STARTUP_BYTES:
            return False
        delay = HISTORY.followup_delay(self.host, self.ip, total, self.start, now)
        if delay is None:
            return False
        # A leading fragment can already have armed the shorter reuse timer.
        # Replace it only after matching the full size. Preserve the grace period.
        self.cancel_timer()
        self.initial = self.preconnect = False
        self.sent = total
        self.early_bytes = max(self.early_bytes, total)
        self.late_start = None
        self.followup = delay
        self.startup_start = now
        self.timer = self.loop.call_later(delay, self.expire)
        return True

    def observe(self, down, size):
        if self.done:
            return
        if not size:
            self.stop()
            return
        now = self.loop.time()
        gap = now - self.last_io
        self.last_io = now
        if down:
            self.candidate = None
            if self.received < MEDIA_BYTES:
                self.received += size
                # Only a reply following a previous upload qualifies. A quiet
                # socket or a small reply by itself must never start a timer.
                self.startup_ready = (self.startup and self.early_bytes >= REQUEST_BYTES
                                      and self.received < MEDIA_BYTES)
                if self.received >= MEDIA_BYTES:
                    self.preconnect = False
                    HISTORY.received(self.host, self.ip, self.start)
            if self.late_start is not None:
                logging.info("preconnect_reply wait_ms=%d ip=%s", (now - self.late_start) * 1000,
                             ipaddress.ip_address(self.ip).version)
            if self.startup_start is not None:
                logging.info("%s wait_ms=%d ip=%s",
                             "followup_reply" if self.followup is not None else "startup_reply",
                             (now - self.startup_start) * 1000, ipaddress.ip_address(self.ip).version)
            if self.sent or (self.received >= MEDIA_BYTES and (self.initial or not self.reuse)):
                self.finish_attempt()
            return
        if self.startup and self.watch_followup(now, gap, size):
            return
        if self.preconnect:
            # A TLS ticket can end the initial exchange before the player
            # requests any data. Allow exactly one late first upload, never
            # a follow-up to an earlier substantial request or a download.
            if self.early_bytes < REQUEST_BYTES and gap >= PRECONNECT_IDLE:
                self.finish_attempt()
                self.burst = now
            self.early_bytes += size
        if self.initial:
            if now - self.start > 3:
                self.finish_attempt()
                return
        else:
            if not self.reuse:
                return
            if self.timer is not None:
                if self.startup and self.burst is not None and now - self.burst <= BURST_WINDOW:
                    self.sent += size
                return
            if (self.received >= MEDIA_BYTES or self.startup_ready) and gap >= QUIET_INTERVAL:
                self.burst = now
                self.sent = 0
            # Do not accumulate small control frames over the lifetime of a video.
            if self.burst is None or now - self.burst > BURST_WINDOW:
                return
        self.sent += size
        threshold = STARTUP_BYTES if self.startup_ready else REQUEST_BYTES
        if self.sent >= threshold and self.timer is None:
            timeout = FIRST_REPLY_TIMEOUT
            if self.startup_ready:
                self.startup_start = now
                timeout = STARTUP_TIMEOUT
            elif self.preconnect and not self.initial:
                self.late_start = now
                timeout = PRECONNECT_TIMEOUT
            self.preconnect = False
            self.timer = self.loop.call_later(timeout, self.expire)

    def finish_attempt(self):
        self.cancel_timer()
        self.initial = False
        self.sent = 0
        self.burst = None
        self.late_start = None
        self.startup_start = None
        self.followup = None
        # A small first reply may precede the download. Keep observing until
        # we know a previously silent endpoint has actually delivered data.
        self.done = not self.reuse and self.received >= MEDIA_BYTES

    def expire(self):
        if self.done:
            return
        self.stop()
        late = self.late_start is not None
        startup = self.startup_start is not None
        if self.enabled and not self.enabled(self.initial, late, startup):
            return
        watch_size = None
        if self.startup and not self.initial and self.sent >= STARTUP_BYTES and self.followup is None:
            watch_size = self.sent
        if not HISTORY.timeout(self.host, self.ip, self.loop.time(), reset=self.abort is not None,
                               watch_size=watch_size):
            return
        reason = "first_reply_timeout" if self.initial else "reuse_timeout"
        timeout = FIRST_REPLY_TIMEOUT
        if self.followup is not None:
            reason, timeout = "followup_timeout", self.followup
        elif startup:
            reason, timeout = "startup_timeout", STARTUP_TIMEOUT
        elif late:
            reason, timeout = "preconnect_timeout", PRECONNECT_TIMEOUT
        logging.warning("%s wait_ms=%d ip=%s", reason, timeout * 1000, ipaddress.ip_address(self.ip).version)
        # Tell the local Xray client this was a failure. Normal EOF leaves
        # Xray waiting for the other half of the stream. Never reset the CDN.
        sock = self.local.get_extra_info("socket")
        if sock is not None:
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            except OSError:
                pass  # Still close both streams if linger is unavailable.
        self.abort()

    def cancel_timer(self):
        if self.timer is not None:
            self.timer.cancel()
            self.timer = None

    def stop(self):
        self.done = True
        self.cancel_timer()


async def pump(reader, writer, last_io, guard=None, down=False):
    while True:
        try:
            data = await asyncio.wait_for(reader.read(65536), 300)
        except asyncio.TimeoutError:
            # A long video may be busy in only one direction.
            if time.monotonic() - last_io[0] < 300:
                continue
            raise
        if guard is not None:
            guard.observe(down, len(data))
            if guard.done:
                guard = None
        if not data:
            writer.write_eof()
            return
        last_io[0] = time.monotonic()
        writer.write(data)
        await asyncio.wait_for(writer.drain(), 300)


def race_enabled():
    return os.path.isfile("/run/zapret2-race.ready") and not os.path.exists("/opt/zapret2/.race-paused")


def reply_limit_enabled(initial, late=False, startup=False):
    return (race_enabled() and os.path.isfile(FIRST_REPLY_FLAG)
            and (initial or os.path.isfile(REUSE_FLAG))
            and (not (late or startup) or os.path.isfile(PRECONNECT_FLAG))
            and (not startup or os.path.isfile(STARTUP_FLAG)))


async def handle(reader, writer, transparent=False):
    output = None
    guard = None
    pumps = []
    started = time.monotonic()
    progress = {"phase": "original_dst" if transparent else "socks", "fallback": "off"}
    try:
        racing = race_enabled()
        setup = transparent_open if transparent else negotiate
        upstream, output = await asyncio.wait_for(setup(reader, writer, racing, progress), HANDSHAKE_TIMEOUT)
        if racing and progress["phase"] != "passthrough":
            reset = os.path.isfile(FIRST_REPLY_FLAG)
            reuse = reset and os.path.isfile(REUSE_FLAG)
            preconnect = reuse and os.path.isfile(PRECONNECT_FLAG)
            guard = FirstReply(writer, asyncio.current_task().cancel if reset else None,
                               progress["host"], progress["ip"], reuse,
                               reply_limit_enabled if reset else lambda *_: race_enabled(),
                               preconnect=preconnect, startup=preconnect and os.path.isfile(STARTUP_FLAG))
        last_io = [time.monotonic()]
        pumps = [asyncio.create_task(pump(reader, output, last_io, guard)),
                 asyncio.create_task(pump(upstream, writer, last_io, guard, down=True))]
        await asyncio.gather(*pumps)
    except (OSError, EOFError, ValueError, asyncio.TimeoutError) as error:
        if output is None and progress["phase"] not in ("passthrough", "original_dst"):
            logging.warning(
                "handshake failed: %s phase=%s elapsed_ms=%d fallback=%s ingress=%s",
                type(error).__name__, progress["phase"], (time.monotonic()-started)*1000,
                progress["fallback"], "transparent" if transparent else "socks",
            )
    finally:
        if guard is not None:
            guard.stop()
        for task in pumps:
            task.cancel()
        if output is not None:
            output.close()
        writer.close()


async def transparent_listeners():
    async def accept(reader, writer):
        await handle(reader, writer, transparent=True)

    servers = {}
    for version, host in ((4, "127.0.0.1"), (6, "::1")):
        try:
            servers[version] = await asyncio.start_server(accept, host, TRANSPARENT_PORT, backlog=512)
        except OSError as error:
            logging.warning("transparent IPv%d unavailable errno=%s", version, error.errno)
        else:
            logging.info("transparent listening on [%s]:%d", host, TRANSPARENT_PORT)
    return servers


def heartbeat(servers, previous=None):
    """Advertise only families with a working original-destination socket option."""
    active = set()
    for version, listener in servers.items():
        if (listener.is_serving() and listener.sockets
                and supports_original_dst(listener.sockets[0])):
            (RUNTIME / f"ipv{version}").touch()
            active.add(version)
        elif previous is None or version in previous:
            logging.warning("transparent IPv%d unavailable: SO_ORIGINAL_DST", version)
    if servers:
        asyncio.get_running_loop().call_later(2, heartbeat, servers, active)


async def main():
    # Fail startup if systemd did not supply the capability required by this kernel.
    with socket.socket() as test:
        test.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, MARKS["direct"])
    server = await asyncio.start_server(handle, "127.0.0.1", PORT)
    servers = await transparent_listeners() if RUNTIME.is_dir() else {}
    heartbeat(servers)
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
