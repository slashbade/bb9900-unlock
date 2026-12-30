"""Restricted RIM JavaLoader client with bounded, verified COD installation."""

import struct
import time
from pathlib import Path

import usb.core

from .transport import EP_IN, EP_OUT, data_packet, drain, muxer_frame, reset_seq

OP_OPENED_SOCKET = 0x10
JL_HELLO = 0x64
JL_HELLO_ACK = 0x65
JL_SET_UNKNOWN1 = 0x70
JL_GOODBYE = 0x8D
JL_ACK = 0x64


def _jlcmd(sock, cmd, unknown=0, size=0):
    return struct.pack("<HHBBH", sock, 8, cmd, unknown, size)


class MuxReader:
    """Validate muxer boundaries and return complete frames, never fragments."""

    def __init__(self, dev):
        self.dev = dev
        self.buffer = bytearray()

    def _pop_frame(self):
        if len(self.buffer) < 4:
            return None
        size = struct.unpack_from("<H", self.buffer, 2)[0]
        if size < 4:
            raise RuntimeError("invalid muxer frame size %d" % size)
        if len(self.buffer) < size:
            return None
        frame = bytes(self.buffer[:size])
        del self.buffer[:size]
        return frame

    def next_raw(self, timeout):
        end = time.time() + timeout
        while True:
            frame = self._pop_frame()
            if frame is not None:
                if len(frame) >= 5 and frame[4] == 0x13:
                    reset_seq()
                    continue
                return frame
            remaining = end - time.time()
            if remaining <= 0:
                return None
            try:
                chunk = self.dev.read(EP_IN, 0x10000,
                                      timeout=max(1, min(300, int(remaining * 1000))))
                self.buffer.extend(bytes(chunk))
            except usb.core.USBTimeoutError:
                return None


class JavaLoader:
    def __init__(self, dev, sock, reader=None):
        self.dev = dev
        self.sock = sock
        self.reader = reader or MuxReader(dev)
        self.last_response = None
        self.response_timeout = 2.0
        self.chunk_delay = 0.01
        self.commit_attempted = False

    @classmethod
    def open(cls, dev):
        reader = MuxReader(dev)
        drain(dev)
        reset_seq()
        for stale in (5, 6, 7, 8):
            try:
                dev.write(EP_OUT, muxer_frame(0, 0x0B, target=stale), timeout=500)
                reader.next_raw(0.1)
            except Exception:
                pass
        drain(dev)
        reset_seq()
        name = b"RIM_JavaLoader".ljust(16, b"\x00")
        dev.write(EP_OUT, muxer_frame(0, 0x07, name, target=0x00FF), timeout=2000)
        end = time.time() + 3.0
        sock = None
        while time.time() < end:
            reply = reader.next_raw(end - time.time())
            if reply and len(reply) >= 7 and reply[4] == 0x08:
                sock = struct.unpack_from("<H", reply, 5)[0]
                break
        if sock is None:
            raise RuntimeError("RIM_JavaLoader select failed")
        drain(dev)
        dev.write(EP_OUT, muxer_frame(0, 0x0A, target=sock), timeout=2000)
        end = time.time() + 3.0
        while time.time() < end:
            reply = reader.next_raw(end - time.time())
            if reply and len(reply) >= 5 and reply[4] == OP_OPENED_SOCKET:
                break
        else:
            raise RuntimeError("RIM_JavaLoader socket open failed")
        drain(dev)
        loader = cls(dev, sock, reader)
        loader._handshake()
        return loader

    @classmethod
    def open_with_retries(cls, dev, attempts=3):
        last_error = None
        for attempt in range(attempts):
            try:
                return cls.open(dev)
            except RuntimeError as exc:
                last_error = exc
                if attempt + 1 < attempts:
                    drain(dev)
                    reset_seq()
                    time.sleep(0.2 * (attempt + 1))
        raise RuntimeError("JavaLoader open failed after %d attempts: %s"
                           % (attempts, last_error))

    def _handshake(self):
        for _ in range(3):
            self.dev.write(EP_OUT, _jlcmd(self.sock, JL_HELLO), timeout=2000)
            self._response((JL_HELLO_ACK,))
            return_value = True
            break
        else:
            raise RuntimeError("JavaLoader hello failed")
        for _ in range(3):
            self.dev.write(EP_OUT, _jlcmd(self.sock, JL_SET_UNKNOWN1, 0, 1),
                           timeout=2000)
            self.dev.write(EP_OUT, data_packet(self.sock, b"\x00"), timeout=2000)
            self._response((JL_ACK,))
            return
        raise RuntimeError("JavaLoader initialization failed")

    def _response(self, expected_codes, timeout=None, allow_timeout=False):
        timeout = self.response_timeout if timeout is None else timeout
        end = time.time() + timeout
        while True:
            remaining = end - time.time()
            if remaining <= 0:
                if allow_timeout:
                    self.last_response = None
                    return b""
                raise RuntimeError("JavaLoader response timeout")
            raw = self.reader.next_raw(remaining)
            if raw is None:
                continue
            if len(raw) < 8:
                continue
            if struct.unpack_from("<H", raw, 0)[0] != self.sock:
                continue
            code = raw[4]
            if code not in expected_codes:
                raise RuntimeError("unexpected JavaLoader response 0x%02x" % code)
            expected = struct.unpack_from("<H", raw, 6)[0]
            payload = bytearray()
            while len(payload) < expected:
                remaining = end - time.time()
                if remaining <= 0:
                    raise RuntimeError("truncated JavaLoader payload")
                part = self.reader.next_raw(remaining)
                if part is None:
                    continue
                if len(part) < 4 or struct.unpack_from("<H", part, 0)[0] != self.sock:
                    continue
                payload += part[4:]
            self.last_response = code
            return bytes(payload)

    def cmd(self, command, data=b"", unknown=0, expected=(JL_ACK,), allow_timeout=False,
            timeout=None):
        self.dev.write(EP_OUT, _jlcmd(self.sock, command, unknown, len(data)),
                       timeout=2000)
        if data:
            self.dev.write(EP_OUT, data_packet(self.sock, data), timeout=2000)
        return self._response(expected, timeout=timeout, allow_timeout=allow_timeout)

    def _reopen(self):
        self.close()
        fresh = JavaLoader.open_with_retries(self.dev)
        self.sock = fresh.sock
        self.reader = fresh.reader
        self.last_response = None

    def _verify_module(self, name):
        try:
            _response, module_id = self.module_id(name)
            if module_id is None:
                return None
            ids = self.directory()
            if not ids:
                return None
            if module_id not in ids:
                return False
            entry = self.entry(module_id)
            return name.encode() in entry
        except RuntimeError:
            return None

    def _install_once(self, blob, name):
        self.commit_attempted = False
        _response, module_id = self.module_id(name)
        self.cmd(0x67, struct.pack(">I", len(blob)))
        for offset in range(0, len(blob), self.chunk_size):
            last = offset + self.chunk_size >= len(blob)
            expected = (0x64, 0x6F) if last else (0x64,)
            self.cmd(0x68, blob[offset:offset + self.chunk_size],
                     expected=expected, allow_timeout=last)
            if offset % 0x400 == 0 or last:
                print("sent %d/%d bytes%s" % (
                    min(offset + self.chunk_size, len(blob)), len(blob),
                    " (no final ACK)" if last and self.last_response is None else ""),
                    flush=True)
            if self.chunk_delay:
                time.sleep(self.chunk_delay)
        self.commit_attempted = True
        response = self.cmd(0x7E,
                            struct.pack(">H", module_id) if module_id is not None else b"",
                            expected=(0x64, 0x68, 0x69, 0x00))
        return self.last_response, response, self._verify_module(name)

    def install(self, path):
        path = Path(path)
        blob = path.read_bytes()
        if len(blob) < 4 or blob[:4] != bytes.fromhex("dec0ffff"):
            raise RuntimeError("invalid ProbeSuite COD file")
        attempts = ((0x400, 2.0, 0.01), (0x200, 3.0, 0.04), (0x100, 4.0, 0.08))
        last_error = None
        for index, (chunk, timeout, delay) in enumerate(attempts, 1):
            self.chunk_size = chunk
            self.response_timeout = timeout
            self.chunk_delay = delay
            try:
                code, response, verified = self._install_once(blob, path.stem)
                return len(blob), code, response, verified
            except RuntimeError as exc:
                last_error = exc
                if self.commit_attempted:
                    verified = self._verify_module(path.stem)
                    if verified:
                        return len(blob), self.last_response, b"", verified
                    raise RuntimeError("install outcome could not be verified: %s" % exc)
                if index < len(attempts):
                    self._reopen()
        raise RuntimeError("install failed after %d attempts: %s"
                           % (len(attempts), last_error))

    def module_id(self, name):
        payload = self.cmd(0x80, name.encode() + b"\x00", expected=(0x64, 0x69))
        module_id = None
        if self.last_response == 0x64 and len(payload) >= 2:
            module_id = struct.unpack_from(">H", payload, 0)[0]
        return self.last_response, module_id

    def directory(self):
        data = self.cmd(0x6D)
        return [struct.unpack_from(">H", data, index)[0]
                for index in range(4, len(data) - 1, 2)]

    def entry(self, module_id):
        return self.cmd(0x6E, struct.pack(">H", module_id))

    def eventlog(self, tail=400):
        payload = self.cmd(0x73)
        if len(payload) < 4:
            raise RuntimeError("invalid eventlog count response")
        count = struct.unpack_from("<H", payload, 2)[0]
        lines = []
        for index in range(max(0, count - tail), count):
            data = self.cmd(0x74, struct.pack(">H", index),
                            expected=(0x64, 0x69, 0x6E, 0x71), allow_timeout=True,
                            timeout=1.0)
            if len(data) < 2:
                continue
            size = struct.unpack_from(">H", data, 0)[0]
            lines.append(data[2:2 + size].decode("utf-8", "replace"))
        return lines

    def close(self):
        try:
            self.dev.write(EP_OUT, _jlcmd(self.sock, JL_GOODBYE), timeout=2000)
            self._response((JL_ACK,), timeout=1.0, allow_timeout=True)
            self.dev.write(EP_OUT, muxer_frame(0, 0x0B, target=self.sock), timeout=2000)
        except Exception:
            pass


def parse_probe_log(lines):
    results = []
    summary = None
    for line in lines:
        start = line.find("PROBE|")
        if start >= 0:
            parts = line[start:].split("|", 4)
            if len(parts) == 5:
                results.append({"status": parts[1], "name": parts[2],
                                "elapsed": parts[3], "detail": parts[4]})
        start = line.find("SUITE|")
        if start >= 0:
            parts = line[start:].split("|", 2)
            if len(parts) == 3:
                summary = {"status": parts[1], "count": parts[2]}
    return results, summary
