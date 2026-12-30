"""USB transport + RIM muxer framing (pyusb / libusb).

The 9900 exposes a single USB bulk interface (EP 0x02 out / 0x82 in). Everything
above it is the RIM "muxer": small little-endian frames that select a named
channel and carry opaque channel data. This module owns the wire framing and
packet I/O; protocol logic lives in :mod:`bb9900.diag` and above.

Frame layout (little-endian)::

    muxer control : [chan u16][size u16][op u8][target u16][seq u8][payload]
                    size = 8 + len(payload)
    channel data  : [chan u16][size u16][payload]
                    size = 4 + len(payload)

``op=7`` SELECT_MODE opens a named channel and returns its id (op=8 reply);
``op=3`` RESET reboots the device (op=4 ack). Channel 0 is the control channel.
"""

import struct
import sys
import time

try:
    import usb.core
    import usb.util
except ImportError:  # pragma: no cover
    sys.exit("pyusb is required: pip install pyusb (plus a libusb backend)")

VID = 0x0FCA
SUPPORTED_PID = 0x8004
KNOWN_PIDS = (SUPPORTED_PID,)
EP_IN, EP_OUT = 0x82, 0x02

OP_RESET = 0x03
OP_RESET_ACK = 0x04
OP_SELECT_MODE = 0x07
OP_MODE_SELECTED = 0x08
OP_OPEN_SOCKET = 0x0A
OP_SEQUENCE_HANDSHAKE = 0x13

_seq = 0


def reset_seq():
    global _seq
    _seq = 0


def muxer_frame(chan, op, payload=b"", target=0x00FF):
    """Build a muxer control frame with an auto-incrementing sequence byte."""
    global _seq
    seq = _seq
    _seq = (_seq + 1) & 0xFF
    return struct.pack("<HHBHB", chan, 8 + len(payload), op, target, seq) + payload


def data_packet(chan, data):
    """Wrap opaque channel data in a muxer data frame."""
    return struct.pack("<HH", chan, 4 + len(data)) + data


def find_device(pid=None):
    selected = SUPPORTED_PID if pid is None else pid
    if selected != SUPPORTED_PID:
        raise RuntimeError("unsupported USB PID 0x%04x; only 0x%04x is allowed"
                           % (selected, SUPPORTED_PID))
    return usb.core.find(idVendor=VID, idProduct=selected)


def open_dev(pid=None, reset=False):
    dev = find_device(pid)
    if dev is None:
        raise RuntimeError("no 0fca:8004 device present (phone connected in OS mode?)")
    if reset:
        try:
            dev.reset()
        except Exception:
            pass
        time.sleep(3)
        dev = find_device(pid)
        if dev is None:
            raise RuntimeError("device gone after reset (replug)")
    try:
        try:
            dev.set_configuration()
        except Exception:
            pass
        try:
            if dev.is_kernel_driver_active(0):
                dev.detach_kernel_driver(0)
        except Exception:
            pass
        cfg = dev.get_active_configuration()
        endpoints = {ep.bEndpointAddress for ep in cfg[(0, 0)]}
        missing = {EP_IN, EP_OUT} - endpoints
        if missing:
            raise RuntimeError("unexpected USB interface; missing endpoints %s"
                               % ", ".join(hex(ep) for ep in sorted(missing)))
        usb.util.claim_interface(dev, 0)
        return dev
    except RuntimeError:
        dispose(dev)
        raise
    except (usb.core.USBError, ValueError, IndexError) as exc:
        dispose(dev)
        raise RuntimeError("USB setup failed for 0fca:8004: %s" % exc) from exc


def drain(dev):
    """Discard pending input until the endpoint times out."""
    while True:
        try:
            dev.read(EP_IN, 0x10000, timeout=200)
        except usb.core.USBTimeoutError:
            return


def readpkt(dev, tmo=4000, verbose=False):
    """Read one muxer packet, transparently consuming sequence handshakes."""
    while True:
        try:
            raw = bytes(dev.read(EP_IN, 0x10000, timeout=tmo))
        except usb.core.USBTimeoutError:
            return None
        if len(raw) >= 5 and raw[4] == OP_SEQUENCE_HANDSHAKE:
            reset_seq()
            continue
        return raw


def reboot(dev):
    """Send muxer RESET (op3) and wait for the op4 ack. Device reboots."""
    drain(dev)
    reset_seq()
    dev.write(EP_OUT, muxer_frame(0, OP_RESET, b""), timeout=2000)
    end = time.time() + 3.0
    while time.time() < end:
        r = readpkt(dev, tmo=500)
        if r and len(r) >= 5 and r[4] == OP_RESET_ACK:
            return True
    return False


def dispose(dev):
    try:
        usb.util.dispose_resources(dev)
    except Exception:
        pass
