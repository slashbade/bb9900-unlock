"""EFS2-style file service (DIAG subsys 0x4B cmd 0x3E).

Lets the host read/write files on the device flash filesystem over DIAG. Used to
install the persistence boot script at /pwrdb/pwrdb_apps_startup.pds. All payload
fields are little-endian; offsets are u32. The fd table has 6 slots.

Wire (after 0x4B 0x3E + subcmd u16)::

    OPEN  sub2 : [oflag u32][mode u32][path\\0]  -> [fd u32][errno u32]
    CLOSE sub3 : [fd u32]                       -> [errno u32]
    READ  sub4 : [fd u32][nbytes u32][offset u32] (nbytes<=0x400)
                 -> [fd][offset][nread][errno][data]
    WRITE sub5 : [fd u32][offset u32][data]     -> [fd][offset][written][errno]

oflag: 0=RDONLY 1=WRONLY 2=RDWR 0x40=CREAT 0x200=TRUNC.
"""

import struct

from .diag import DmSession

SUBSYS = bytes([0x4B, 0x3E])
O_RDONLY, O_WRONLY, O_CREAT, O_TRUNC = 0, 1, 0x40, 0x200
CHUNK = 0x400


def _le32(value):
    return struct.pack("<I", value)


class FsDiag:
    def __init__(self, session: DmSession):
        self.s = session

    def _cmd(self, subcmd, payload=b"", win=5.0, retries=2):
        prefix = SUBSYS + struct.pack("<H", subcmd)
        return self.s.request(prefix + payload,
                              lambda b: len(b) >= 4 and b[:4] == prefix,
                              win=win, retries=retries)

    def open(self, path, oflag=O_RDONLY, mode=0x1A4):
        body, _ok, _raw = self._cmd(2, _le32(oflag) + _le32(mode)
                                    + path.encode() + b"\x00")
        if not body or len(body) < 12:
            raise RuntimeError("open failed: %s" % (body.hex() if body else "no response"))
        fd, errno = struct.unpack_from("<II", body, 4)
        if errno != 0 or fd >= 6:
            raise RuntimeError("open %s errno=%d fd=%d" % (path, errno, fd))
        return fd

    def close(self, fd):
        self._cmd(3, _le32(fd))

    def read(self, fd, nbytes, offset):
        body, _ok, _raw = self._cmd(4, _le32(fd) + _le32(nbytes) + _le32(offset))
        if not body or len(body) < 20:
            raise RuntimeError("read failed @%d" % offset)
        nread, errno = struct.unpack_from("<II", body, 12)
        if errno != 0:
            raise RuntimeError("read errno=%d @%d" % (errno, offset))
        return body[20:20 + nread]

    def write(self, fd, offset, data):
        body, _ok, _raw = self._cmd(5, _le32(fd) + _le32(offset) + data)
        if not body or len(body) < 20:
            raise RuntimeError("write failed @%d" % offset)
        written, errno = struct.unpack_from("<II", body, 12)
        if errno != 0 or written <= 0:
            raise RuntimeError("write errno=%d @%d" % (errno, offset))
        return written

    def get(self, path):
        fd = self.open(path, O_RDONLY)
        chunks, offset = [], 0
        while True:
            data = self.read(fd, CHUNK, offset)
            if not data:
                break
            chunks.append(data)
            offset += len(data)
        self.close(fd)
        return b"".join(chunks)

    def put(self, path, data):
        fd = self.open(path, O_WRONLY | O_CREAT | O_TRUNC)
        offset = 0
        while offset < len(data):
            offset += self.write(fd, offset, data[offset:offset + CHUNK])
        self.close(fd)

    def exists(self, path):
        try:
            fd = self.open(path, O_RDONLY)
        except RuntimeError:
            return False
        self.close(fd)
        return True
