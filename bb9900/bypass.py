"""The unlock: let the OS permission service itself grant full access (the
"RRI exemption" route), applied in two boot phases so filesystem/database
access AND the JVM memory-stats walkers both work.

Mechanism (retail 9900, BBOS 7.1.4.74, verified on hardware):

1. F_SECURE (ctx+0x70) = 0 — JVM "device not secure". The native signature
   verifier (cmm_verify_signature, 0x401adcb4) then takes an exemption helper
   (0x401adc68) that unconditionally returns success, so
   CodeModuleManager.verifySignature(handle, 51) reports true for every module.
   Key class 51 (0x33) = RRI; its signature-cache bit is 0x800.
2. F_RUNTIME (ctx+0x79) = 1 — keeps the permission subsystem active. With 0
   it degrades and fail-closes database access ("proper root list" errors).

When the permission service reloads module masks while secure=0,
ApplicationControlImpl.getCeilingAndControlPermissions sees verifySignature(51)
== true and grants RRI_BYPASS_MASK; combinePermissions preserves it (it is a
NON_USER_FLAGS bit) and doSetModulePermissions writes it into the native
per-module mask (module struct +0x10/+0x14). The live FS/DB adjudicator
(getCallingModulesPermission, 0x401f2c5c) reads that stored mask — NOT bit14 —
so once the mask carries RRI_BYPASS, FS/DB work regardless of bit14. The
service itself reconciles ALLOW: no table poking, no grant dialogs, no loop.

bit14 (GATE_FLAG) gates the CMM signature cache (FUN_40194824) and the
secure-API reference iterator (FUN_4019113c). It must be toggled in TWO phases:

  Phase 1 (before the permission reload): bit14 CLEAR. With the cache disabled
  the reload's verifySignature(51) cannot hit the negative cache (poisoned
  during early retail boot) and takes the secure=0 exemption, writing
  RRI_BYPASS into every module mask. FS/DB now work.

  Phase 2 (after the reload completes): bit14 SET. The JVM memory-stats walkers
  (Memory.getTransientStats / getExpensiveTransientStats) crash when bit14 is
  clear (cache mapping returns 0); setting it re-enables the cache so the
  Application Resource Monitor's 60-minute flash check no longer reboots the
  device. FS/DB keep working because the masks already carry RRI_BYPASS.

The masks are persisted (ApplicationRegistry "App Perms") and recomputed on a
global reload (late boot, or module install). The two-phase boot timer replays
this every boot. Early boot re-poisons the negative cache, but that is harmless
to masks granted by the bit14-clear reload. Caveat: a NEW module installed
while bit14 is set triggers a reload that hits the negative cache and strips
RRI_BYPASS from existing modules; `refresh` clears the negative cache (run it
before new installs), and a normal reboot re-grants all masks. Replace-installs
do not re-poison. See README §9 and targets.py.
"""

from . import targets as T
from .pwrdb import (peek32, rec_done, rec_poke8, rec_poke32_mask, rec_routing,
                    rec_timer)

BOOT_DELAY_MS = 40000    # phase 1 fires at boot+~66s: after 2nd init, before reload
BOOT_KEY = 7             # phase 1 timer idx -> routing group (1, 7)
BOOT_DELAY2_MS = 90000   # phase 2 fires ~90s after phase 1 (reload completes first)
BOOT_KEY2 = 8            # phase 2 timer idx -> routing group (1, 8)


def phase1_records(target=T.DEFAULT_PROFILE):
    """Build only the writes required by this target's reload model."""
    records = [rec_poke8(target.f_secure, 0)]
    if target.f_runtime is not None:
        records.append(rec_poke8(target.f_runtime, target.runtime_value))
    if target.clear_gate_during_reload:
        records.append(rec_poke32_mask(target.gate_flag, 0, T.GATE_BIT))
    return records


def phase2_records(target=T.DEFAULT_PROFILE):
    """Restore bit14 only on targets that clear it during the reload."""
    if not target.clear_gate_during_reload:
        return []
    return [rec_poke32_mask(target.gate_flag, T.GATE_BIT, T.GATE_BIT)]


def oneshot_script(delay_ms=None, key=BOOT_KEY, delay2_ms=None, key2=BOOT_KEY2,
                   target=T.DEFAULT_PROFILE):
    """Build the two-phase persistence boot script.

    routing(2,1): arm phase-1 timer (fires at boot+delay, ~66s).
    routing(1,key): phase-1 gates, then arm phase-2 timer (delay2 after phase 1).
    routing(1,key2): phase-2 bit14 set + done.

    Timing: the JVM's second security init (~60s) reverts earlier gates; the
    permission-mask reload runs after ~66s. Phase 1 lands in that window with
    bit14 clear so the reload writes RRI_BYPASS; phase 2 sets bit14 once the
    reload is done so the stats walkers work. No re-arm loop is needed.
    """
    delay_ms = target.boot_delay_ms if delay_ms is None else delay_ms
    delay2_ms = target.boot_delay2_ms if delay2_ms is None else delay2_ms
    if not target.clear_gate_during_reload:
        return b"".join([rec_routing(2, 1), rec_timer(delay_ms, idx=key),
                         rec_routing(1, key)] + phase1_records(target) + [rec_done()])
    return b"".join([rec_routing(2, 1), rec_timer(delay_ms, idx=key),
                     rec_routing(1, key)] + phase1_records(target)
                    + [rec_timer(delay2_ms, idx=key2),
                       rec_routing(1, key2)] + phase2_records(target) + [rec_done()])


def deploy_persistence(fs, delay_ms=None, delay2_ms=None,
                       target=T.DEFAULT_PROFILE):
    """Write the two-phase boot script to the device flash startup path."""
    blob = oneshot_script(delay_ms, delay2_ms=delay2_ms, target=target)
    fs.put(T.STARTUP_PATH, blob)
    return blob


def disable_persistence(fs):
    """Overwrite the boot script with a no-op (routing+done, 16 bytes)."""
    blob = rec_routing() + rec_done()
    fs.put(T.STARTUP_PATH, blob)
    return blob


def verify(pwrdb, target=T.DEFAULT_PROFILE):
    """Read back the gate state; return (ok, detail dict).

    A completed unlock requires secure=0, the target's runtime value when that
    field exists, and bit14 set. Clear bit14 denotes the transitional reload
    phase where the stats walkers are unsafe; set is the final safe phase. The native table is
    deliberately NOT checked: under RRI bypass its fields are free-running
    state/counters, not the causal gate.
    """
    secure_address = target.f_secure & ~3
    runtime_address = None if target.f_runtime is None else target.f_runtime & ~3
    addresses = [secure_address, target.gate_flag]
    if runtime_address is not None:
        addresses.append(runtime_address)
    got = peek32(pwrdb, addresses)
    secure_word = got.get(secure_address, 0xFFFFFFFF)
    secure_byte = (secure_word >> (8 * (target.f_secure & 3))) & 0xFF
    gate = got.get(target.gate_flag, 0xFFFFFFFF)
    runtime_byte = None
    if runtime_address is not None:
        runtime_word = got.get(runtime_address, 0xFFFFFFFF)
        runtime_byte = (runtime_word >> (8 * (target.f_runtime & 3))) & 0xFF
    detail = {
        "secure_byte": secure_byte,
        "gate_flag": gate,
        "gate_bit14_set": bool(gate & T.GATE_BIT),
        "runtime_byte": runtime_byte,
    }
    runtime_ok = target.f_runtime is None or runtime_byte == target.runtime_value
    ok = secure_byte == 0 and runtime_ok and bool(gate & T.GATE_BIT)
    return ok, detail


def read_state(pwrdb, target=T.DEFAULT_PROFILE):
    """Diagnostic: gates + all 26 native table fields (batched peeks).

    Split into two batches to stay under the ~510-byte DIAG response limit.
    """
    addresses = [target.f_secure & ~3, target.gate_flag]
    if target.f_runtime is not None:
        addresses.append(target.f_runtime & ~3)
    got = peek32(pwrdb, addresses + target.perm_addrs[:13])
    if target.perm_addrs[13:]:
        got.update(peek32(pwrdb, target.perm_addrs[13:]))
    return got
