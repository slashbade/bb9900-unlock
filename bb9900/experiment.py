"""Safety primitives for candidate validation, backup, and rollback."""

from . import bypass, targets as T
from .pwrdb import (peek32, rec_done, rec_poke8, rec_poke32_mask, rec_routing,
                    run_script)


def read_baseline(pwrdb, target):
    addresses = [target.ctx_ptr, target.f_secure & ~3, target.gate_flag]
    if target.f_runtime is not None:
        addresses.append(target.f_runtime & ~3)
    got = peek32(pwrdb, addresses)
    secure_address = target.f_secure & ~3
    runtime_address = None if target.f_runtime is None else target.f_runtime & ~3
    for address in addresses:
        if address not in got or got[address] is None:
            raise RuntimeError("baseline read failed at 0x%08x" % address)
    baseline = {
        "ctx": got[target.ctx_ptr],
        "secure_address": secure_address,
        "secure_word": got[secure_address],
        "runtime_address": runtime_address,
        "runtime_word": got[runtime_address] if runtime_address is not None else None,
        "gate_word": got[target.gate_flag],
    }
    if baseline["ctx"] != target.ctx:
        raise RuntimeError("candidate context mismatch: expected 0x%08x, got 0x%08x"
                           % (target.ctx, baseline["ctx"]))
    return baseline


def verify_noop_write(pwrdb, target, baseline=None):
    baseline = baseline or read_baseline(pwrdb, target)
    records = [rec_routing(),
               rec_poke8(target.f_secure,
                          (baseline["secure_word"] >> (8 * (target.f_secure & 3))) & 0xFF),
               rec_poke32_mask(target.gate_flag,
                               baseline["gate_word"] & T.GATE_BIT, T.GATE_BIT)]
    if target.f_runtime is not None:
        records.insert(2, rec_poke8(
            target.f_runtime,
            (baseline["runtime_word"] >> (8 * (target.f_runtime & 3))) & 0xFF))
    records.append(rec_done())
    run_script(pwrdb, records)
    got = peek32(pwrdb, [target.f_secure & ~3, target.gate_flag]
               + ([target.f_runtime & ~3] if target.f_runtime is not None else []))
    if got[target.f_secure & ~3] != baseline["secure_word"]:
        raise RuntimeError("no-op secure readback mismatch")
    if target.f_runtime is not None and got[target.f_runtime & ~3] != baseline["runtime_word"]:
        raise RuntimeError("no-op runtime readback mismatch")
    if got[target.gate_flag] & T.GATE_BIT != baseline["gate_word"] & T.GATE_BIT:
        raise RuntimeError("no-op bit14 readback mismatch")
    return True


def backup_startup(fs):
    try:
        return {"exists": True, "data": fs.get(T.STARTUP_PATH)}
    except RuntimeError as exc:
        if "errno=2" not in str(exc):
            raise
        return {"exists": False, "data": None}


def restore_startup(fs, backup):
    if backup["exists"]:
        fs.put(T.STARTUP_PATH, backup["data"])
        expected = backup["data"]
    else:
        expected = bypass.disable_persistence(fs)
    actual = fs.get(T.STARTUP_PATH)
    if actual != expected:
        raise RuntimeError("startup rollback readback mismatch")


def restore_fields(pwrdb, target, baseline):
    records = [rec_routing(),
               rec_poke8(target.f_secure,
                          (baseline["secure_word"] >> (8 * (target.f_secure & 3))) & 0xFF),
               rec_poke32_mask(target.gate_flag,
                               baseline["gate_word"] & T.GATE_BIT, T.GATE_BIT)]
    if target.f_runtime is not None:
        records.insert(2, rec_poke8(
            target.f_runtime,
            (baseline["runtime_word"] >> (8 * (target.f_runtime & 3))) & 0xFF))
    records.append(rec_done())
    run_script(pwrdb, records)
    got = peek32(pwrdb, [target.f_secure & ~3, target.gate_flag]
               + ([target.f_runtime & ~3] if target.f_runtime is not None else []))
    if got[target.f_secure & ~3] != baseline["secure_word"]:
        raise RuntimeError("secure rollback mismatch")
    if target.f_runtime is not None and got[target.f_runtime & ~3] != baseline["runtime_word"]:
        raise RuntimeError("runtime rollback mismatch")
    if got[target.gate_flag] & T.GATE_BIT != baseline["gate_word"] & T.GATE_BIT:
        raise RuntimeError("bit14 rollback mismatch")


def rollback(fs, pwrdb, target, backup, baseline):
    pwrdb.reset()
    restore_startup(fs, backup)
    restore_fields(pwrdb, target, baseline)
