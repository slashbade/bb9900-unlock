"""PWRDB memory/record service (DIAG subsys 0x4B cmd 0x46).

PWRDB is a tiny in-OS script engine. You upload a list of TLV records, then
trigger execution of a "routing key" group. Records can peek/poke memory,
register timers, and stop. A timer callback re-enters the executor with a
routing key, which is how we re-apply pokes after boot (and continuously).

Commands (little-endian, after the 0x4B 0x46 prefix)::

    0x1001                 reset -> state 3, clears routing/record/timer tables
    0x1002 [len u16][recs] upload records (state must be 3)
    0x1005                 state 3->4, execute routing key (2,1)
    0x1007 [k1 u32][k2 u32] execute arbitrary routing key (state must be 4)
    0x1006                 state 4->7 (finalize, makes logs readable)
    0x1003                 read execution logs (state must be 7)

TLV record: ``[cmd u16][len u16][fields...]``. A routing record (cmd 1) starts a
group keyed by (key1,key2); following records belong to it until the next
routing record. The executor only runs when service state == 4; a ``done``
record (cmd 7) sets state 7 and halts, so persistence scripts omit ``done``.
"""

import struct
import time

from .diag import DmSession

SUBSYS = bytes([0x4B, 0x46])


# --- TLV record builders ---------------------------------------------------

def rec_routing(key1=2, key2=1):
    return struct.pack("<HHII", 0x0001, 12, key1, key2)


def rec_peek32(addr):
    return struct.pack("<HHIB", 0x0152, 9, addr, 0)


def rec_poke32(addr, value):
    return struct.pack("<HHII", 0x0156, 12, addr, value)


def rec_poke8(addr, value):
    return struct.pack("<HHIB", 0x0154, 9, addr, value & 0xFF)


def rec_poke32_mask(addr, set_bits, clear_mask):
    """Read-modify-write: *addr = (*addr & ~clear) | (set & clear). cmd 0x15A."""
    return struct.pack("<HHIII", 0x015A, 16, addr, set_bits, clear_mask)


def rec_poke8_mask(addr, set_bits, clear_mask):
    return struct.pack("<HHIBB", 0x0158, 10, addr, set_bits & 0xFF, clear_mask & 0xFF)


def rec_timer(delay_ms, idx=1, delay2=0, periodic_table=False):
    """cmd 4 timer. delay is MILLISECONDS (mode2: ticks = freq*delay/1000).

    periodic_table=False (byte_b=0): one-shot in table 0x4bbeec4c; callback
    thunk1 executes routing key (1, idx) with arg=idx. Re-registering the same
    idx from inside the callback yields a self-rearming loop.
    """
    return struct.pack("<HHIHBB", 0x0004, 12, delay_ms, idx, delay2 & 0xFF,
                       1 if periodic_table else 0)


def rec_done():
    return struct.pack("<HH", 0x0007, 4)


# --- client ----------------------------------------------------------------

class Pwrdb:
    def __init__(self, session: DmSession):
        self.s = session

    def _cmd(self, subcmd, payload=b"", win=6.0, retries=2):
        prefix = SUBSYS + struct.pack("<H", subcmd)
        return self.s.request(prefix + payload,
                              lambda b: len(b) >= 4 and b[:4] == prefix,
                              win=win, retries=retries)

    def reset(self):
        return self._cmd(0x1001)

    def upload(self, records):
        data = b"".join(records)
        return self._cmd(0x1002, struct.pack("<H", len(data)) + data)

    def execute(self, key1=2, key2=1):
        return self._cmd(0x1005)

    def exec_key(self, key1, key2):
        return self._cmd(0x1007, struct.pack("<II", key1, key2))

    def finalize(self):
        return self._cmd(0x1006)

    def readlogs(self):
        return self._cmd(0x1003)


def parse_logs(body):
    """Parse a 0x1003 response into a list of log entries.

    Response: [4b46 0310][status u32][plen u16][records]. Each packed record is
    [cmd u16][len u16][ts u32][addr u32][status u32][value...].
    """
    out = []
    if not body or len(body) < 10:
        return out, 0
    status = struct.unpack_from("<I", body, 4)[0]
    plen = struct.unpack_from("<H", body, 8)[0]
    data = body[10:10 + plen]
    off = 0
    while off + 4 <= len(data):
        cmd, ln = struct.unpack_from("<HH", data, off)
        if ln < 4 or off + ln > len(data):
            break
        rec = data[off:off + ln]
        entry = {"cmd": cmd, "len": ln}
        if ln >= 16:
            entry["ts"], entry["addr"], entry["status"] = struct.unpack_from("<III", rec, 4)
        if cmd == 0x152 and ln >= 20:
            entry["value"] = struct.unpack_from("<I", rec, 16)[0]
        elif cmd == 0x151 and ln >= 18:
            entry["value"] = struct.unpack_from("<H", rec, 16)[0]
        elif cmd == 0x150 and ln >= 17:
            entry["value"] = rec[16]
        out.append(entry)
        off += ln
    return out, status


def run_script(pwrdb, records, settle=0.5):
    """reset -> upload -> execute(2,1) -> readlogs. Returns (logs, status).

    The script should end with rec_done() so logs become readable. NOTE: reset
    clears the timer table, so this cancels any pending persistence timer.
    """
    for attempt in range(3):
        pwrdb.reset()
        body, _ok, _raw = pwrdb.upload(records)
        status = struct.unpack_from("<I", body, 4)[0] if body and len(body) >= 8 else 0
        if status == 0:
            break
        if attempt == 2:
            raise RuntimeError("upload error status=%d" % status)
        time.sleep(0.3)
    pwrdb.execute()
    time.sleep(settle)
    body, _ok, _raw = pwrdb.readlogs()
    return parse_logs(body)


def peek32(pwrdb, addrs):
    """Read a list of u32 addresses; return {addr: value}."""
    logs, _status = run_script(pwrdb, [rec_routing()] + [rec_peek32(a) for a in addrs]
                               + [rec_done()])
    return {e["addr"]: e.get("value") for e in logs if e.get("cmd") == 0x152}
