"""DIAG session: HDLC framing, DM channel open, SPC unlock, request/response.

Above the muxer, the diagnostic ("DIAG") protocol is HDLC-framed (0x7E delimiters,
0x7D escaping, reflected CRC-16/X-25 poly 0x8408). A DIAG packet starts with a
subsystem byte and a command byte; the two subsystems used here are:

* ``0x4B 0x46`` — PWRDB memory/record service (peek/poke/timer/script engine).
* ``0x4B 0x3E`` — EFS2-style file service (open/read/write/close).

Before privileged subsystems answer, the session must be unlocked with the SPC
command ``0x41`` + 6-digit service programming code (retail default ``000000``).
"""

import re
import struct
import time

from .transport import (EP_OUT, data_packet, drain, muxer_frame, readpkt,
                        reset_seq)


def crc16(data):
    """CRC-16/X-25 (reflected 0x8408), init/final 0xFFFF — the DIAG HDLC FCS."""
    crc = 0xFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ 0x8408 if crc & 1 else crc >> 1
    return crc ^ 0xFFFF


def parse_build_id(body):
    """Parse DIAG_BUILD_ID (0x7c), including the APP_x.y.z.w firmware tag."""
    if not body or body[0] != 0x7C:
        raise RuntimeError("invalid build-id response")
    strings = re.findall(rb"[ -~]{4,}", body[1:])
    if not strings:
        raise RuntimeError("build-id response contains no version string")
    build = max(strings, key=len).decode("ascii")
    app = re.search(r"(?:^| )APP_([0-9]+(?:\.[0-9]+){3})(?:$| )", build)
    if not app:
        raise RuntimeError("build-id response has no APP firmware version")
    os_version = re.search(r"(?:^| )OS_([0-9]+(?:\.[0-9]+){3})(?:$| )", build)
    return {
        "build": build,
        "app_version": app.group(1),
        "os_version": os_version.group(1) if os_version else None,
    }


def hdlc_encode(payload):
    body = payload + struct.pack("<H", crc16(payload))
    out = bytearray()
    for byte in body:
        if byte == 0x7E:
            out += b"\x7d\x5e"
        elif byte == 0x7D:
            out += b"\x7d\x5d"
        else:
            out.append(byte)
    return b"\x7e" + bytes(out) + b"\x7e"


def hdlc_decode(buf):
    """Yield (body, crc_ok) for each complete HDLC frame in ``buf``."""
    frames = []
    cur = bytearray()
    esc = False
    for byte in buf:
        if byte == 0x7E:
            if len(cur) >= 3:
                body = bytes(cur[:-2])
                crc = struct.unpack("<H", cur[-2:])[0]
                frames.append((body, crc16(body) == crc))
            cur = bytearray()
            esc = False
        elif byte == 0x7D:
            esc = True
        elif esc:
            cur.append(byte ^ 0x20)
            esc = False
        else:
            cur.append(byte)
    if len(cur) >= 3:
        body = bytes(cur[:-2])
        frames.append((body, crc16(body) == struct.unpack("<H", cur[-2:])[0]))
    return frames


def open_dm(dev):
    """Open the 'DM Channel' muxer channel and return its id (usually 4)."""
    drain(dev)
    reset_seq()
    name = b"DM Channel".ljust(16, b"\x00") + b"\x01"
    dev.write(EP_OUT, muxer_frame(0, 7, name), timeout=2000)
    end = time.time() + 2.0
    chan = 4
    while time.time() < end:
        r = readpkt(dev, tmo=300)
        if r and len(r) >= 6 and r[4] == 8:
            chan = struct.unpack_from("<H", r, 5)[0] & 0xFF
        elif r and len(r) >= 26 and r[4] == 9:
            chan = struct.unpack_from("<H", r, 24)[0] & 0xFF
    drain(dev)
    dev.write(EP_OUT, muxer_frame(0, 0x0A, bytes.fromhex("10030000"), target=chan),
              timeout=2000)
    rd = time.time() + 1.5
    while time.time() < rd:
        readpkt(dev, tmo=200)
    return chan


class DmSession:
    """A unlocked DIAG session on an open DM channel."""

    def __init__(self, dev, chan):
        self.dev = dev
        self.chan = chan

    @classmethod
    def open(cls, dev):
        return cls(dev, open_dm(dev))

    def spc(self, key="000000"):
        """Send SPC unlock; return the 0x41/0x42 response body (or None)."""
        payload = bytes([0x41]) + key.encode()
        self.dev.write(EP_OUT, data_packet(self.chan, hdlc_encode(payload)), timeout=2000)
        end = time.time() + 4.0
        while time.time() < end:
            r = readpkt(self.dev, tmo=300)
            if r and len(r) >= 4 and struct.unpack_from("<H", r, 0)[0] == self.chan:
                for body, _ok in hdlc_decode(r[4:]):
                    if body and body[0] in (0x41, 0x42) and _ok:
                        return body
        return None

    def firmware(self):
        """Read the firmware build id without issuing PWRDB or file-service commands."""
        body, crc_ok, _raw = self.request(
            b"\x7c", lambda b: bool(b) and b[0] == 0x7C, win=2.0, retries=1)
        if not body or not crc_ok:
            raise RuntimeError("firmware build-id query failed or returned a bad CRC")
        return parse_build_id(body)

    def request(self, payload, match, win=6.0, retries=2):
        """Send a DIAG payload and return the first frame matching ``match``.

        Returns ``(body, crc_ok, raw)``; ``body`` is None on timeout.
        """
        raw = bytearray()
        for attempt in range(retries + 1):
            self.dev.write(EP_OUT, data_packet(self.chan, hdlc_encode(payload)),
                           timeout=2000)
            end = time.time() + win
            while time.time() < end:
                try:
                    r = readpkt(self.dev, tmo=300)
                except Exception:
                    break
                if r is None:
                    continue
                if len(r) >= 4 and struct.unpack_from("<H", r, 0)[0] == self.chan:
                    raw += r[4:]
                    for body, ok in hdlc_decode(bytes(raw)):
                        if match(body):
                            return body, ok, bytes(raw)
            if attempt < retries:
                time.sleep(0.4)
        return None, False, bytes(raw)
