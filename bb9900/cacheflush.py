"""Clear the CMM signature negative cache (the new-install re-poison fix).

During early retail boot (secure=1) the verifier writes negative cache bits
for unsigned modules (key 51 / RRI = bit 0x800). The two-phase boot reload runs
with bit14 clear so it skips those bits and writes RRI_BYPASS into the module
masks anyway. But a NEW module installed later, while bit14 is set, triggers a
reload that DOES consult the negative cache: existing unsigned modules hit
their stale negative bit, verifySignature(51) returns 0, and RRI_BYPASS is
stripped from their masks (FS/DB fail again).

Clearing the negative cache removes those stale bits so a subsequent install's
reload (bit14 set) takes the secure=0 exemption instead of hitting a negative
bit. Note: early boot re-poisons the cache on every boot, and a NEW install
re-poisons it again — run `refresh` before new installs. Replace-installs do
not re-poison. A normal two-phase reboot re-grants all masks regardless.

Cache layout (cmm_context = 0x4780463c, derived from the native cache structure):
  +0x104 u32 length (slots), +0x108 u32 positive-array ptr,
  +0x10c u32 negative-array ptr. Entry = u32 bitmask of key-class bits.
"""

from . import targets as T
from .pwrdb import (peek32, rec_done, rec_peek32, rec_poke32, rec_routing,
                     run_script)

CMM_CTX = T.DEFAULT_PROFILE.cmm_ctx
OFF_LEN = 0x104
OFF_POS = 0x108
OFF_NEG = 0x10C


def _fast_peek(pwrdb, addrs, settle=0.05):
    logs, _ = run_script(pwrdb, [rec_routing()]
                         + [rec_peek32(a) for a in addrs] + [rec_done()],
                         settle=settle)
    return {e["addr"]: e.get("value") for e in logs if e.get("cmd") == 0x152}


def cache_info(pwrdb, target=T.DEFAULT_PROFILE):
    ctx = target.cmm_ctx
    got = peek32(pwrdb, [ctx + OFF_LEN, ctx + OFF_POS, ctx + OFF_NEG])
    return {"length": got[ctx + OFF_LEN],
            "pos": got[ctx + OFF_POS],
            "neg": got[ctx + OFF_NEG]}


def scan_neg(pwrdb, info=None, batch=16, progress=None):
    """Return {slot: value} for every non-zero negative-cache entry."""
    info = info or cache_info(pwrdb)
    base, length = info["neg"], info["length"]
    found = {}
    for off in range(0, length, batch):
        slots = list(range(off, min(off + batch, length)))
        got = _fast_peek(pwrdb, [base + s * 4 for s in slots])
        for s in slots:
            v = got.get(base + s * 4)
            if v:
                found[s] = v
        if progress and (off // batch) % 32 == 0:
            progress(off + len(slots), length, len(found))
    return found


def clear_neg(pwrdb, slots=None, info=None):
    """Zero the given negative-cache slots (default: scan for non-zero ones).

    Returns (cleared_slots, readback_ok).
    """
    info = info or cache_info(pwrdb)
    base = info["neg"]
    if slots is None:
        slots = sorted(scan_neg(pwrdb, info))
    if not slots:
        return [], True
    run_script(pwrdb, [rec_routing()]
               + [rec_poke32(base + s * 4, 0) for s in slots] + [rec_done()])
    back = {}
    for off in range(0, len(slots), 16):
        chunk = slots[off:off + 16]
        back.update(_fast_peek(pwrdb, [base + s * 4 for s in chunk]))
    ok = all(back.get(base + s * 4) == 0 for s in slots)
    return slots, ok
