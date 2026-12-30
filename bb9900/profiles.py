"""Evidence-backed target profile generation and validated persistence."""

import json
import os
from pathlib import Path

from . import targets as T

SCHEMA_VERSION = 1
DEFAULT_PATH = Path(".bb9900/profiles.json")


def profile_from_candidates(firmware, secure, gate, runtime=None, cache=None):
    if secure is None or gate is None:
        raise ValueError("secure and gate candidates are required")
    context = secure.context
    evidence = {
        "firmware": firmware,
        "secure": secure.__dict__,
        "runtime": runtime.__dict__ if runtime else None,
        "gate": gate.__dict__,
        "cache": cache.__dict__ if cache else None,
    }
    profile = T.TargetProfile(
        name="Derived APP_%s" % firmware["app_version"],
        app_version=firmware["app_version"],
        ctx_ptr=secure.pointer_address,
        ctx=context,
        gate_flag=gate.address,
        cmm_ctx=cache.context if cache else 0,
        secure_offset=secure.address - context,
        runtime_offset=(runtime.address - context) if runtime else None,
        runtime_value=1 if runtime else None,
        perm_offset=None,
        clear_gate_during_reload=True,
        validated=False,
        cache_slots=cache.length if cache else 0x2FFF,
    )
    return profile, evidence


def profile_to_dict(profile):
    return {
        "name": profile.name,
        "app_version": profile.app_version,
        "ctx_ptr": profile.ctx_ptr,
        "ctx": profile.ctx,
        "gate_flag": profile.gate_flag,
        "cmm_ctx": profile.cmm_ctx,
        "secure_offset": profile.secure_offset,
        "runtime_offset": profile.runtime_offset,
        "runtime_value": profile.runtime_value,
        "perm_offset": profile.perm_offset,
        "clear_gate_during_reload": profile.clear_gate_during_reload,
        "validated": profile.validated,
        "cache_slots": profile.cache_slots,
        "boot_delay_ms": profile.boot_delay_ms,
        "boot_delay2_ms": profile.boot_delay2_ms,
    }


def profile_from_dict(data):
    required = {"name", "app_version", "ctx_ptr", "ctx", "gate_flag", "cmm_ctx",
                "secure_offset", "runtime_offset", "runtime_value", "validated",
                "boot_delay_ms", "boot_delay2_ms"}
    missing = required - set(data)
    if missing:
        raise RuntimeError("profile is missing fields: %s" % ", ".join(sorted(missing)))
    for key in ("ctx_ptr", "ctx", "gate_flag", "cmm_ctx"):
        value = data[key]
        if not isinstance(value, int) or not 0 <= value <= 0xFFFFFFFF:
            raise RuntimeError("profile %s is not a u32" % key)
    if not isinstance(data["app_version"], str) or not data["app_version"]:
        raise RuntimeError("profile app_version is invalid")
    for key in ("secure_offset", "runtime_offset"):
        value = data[key]
        if value is not None and (not isinstance(value, int) or not 0 <= value < 0x100000):
            raise RuntimeError("profile %s is out of range" % key)
    for key in ("boot_delay_ms", "boot_delay2_ms"):
        if not isinstance(data[key], int) or data[key] <= 0:
            raise RuntimeError("profile %s must be positive" % key)
    if not isinstance(data["validated"], bool):
        raise RuntimeError("profile validated must be boolean")
    return T.TargetProfile(
        name=data["name"],
        app_version=data["app_version"],
        ctx_ptr=data["ctx_ptr"],
        ctx=data["ctx"],
        gate_flag=data["gate_flag"],
        cmm_ctx=data["cmm_ctx"],
        secure_offset=data["secure_offset"],
        runtime_offset=data["runtime_offset"],
        runtime_value=data["runtime_value"],
        perm_offset=data.get("perm_offset"),
        clear_gate_during_reload=bool(data["clear_gate_during_reload"]),
        validated=data["validated"],
        cache_slots=data.get("cache_slots", 0x2FFF),
        boot_delay_ms=data["boot_delay_ms"],
        boot_delay2_ms=data["boot_delay2_ms"],
    )


def save_validated_profile(profile, evidence, path=DEFAULT_PATH):
    if not profile.validated:
        raise ValueError("profile must pass device validation before saving")
    probe = evidence.get("probe", {})
    if probe.get("status") != "PASS" or probe.get("count") != "18/18":
        raise ValueError("a complete ProbeSuite PASS is required")
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema_version": SCHEMA_VERSION,
        "profile": profile_to_dict(profile),
        "evidence": evidence,
    }
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n",
                         encoding="utf-8")
    os.replace(temporary, path)


def validated_profile(app_version, path=None):
    path = DEFAULT_PATH if path is None else Path(path)
    if not path.exists():
        return None
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
        if payload.get("schema_version") != SCHEMA_VERSION:
            raise RuntimeError("unsupported profile schema version")
        profile = profile_from_dict(payload["profile"])
    except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
        raise RuntimeError("invalid validated profile at %s: %s" % (path, exc)) from exc
    if profile.app_version != app_version or not profile.validated:
        return None
    probe = payload.get("evidence", {}).get("probe", {})
    if probe.get("status") != "PASS" or probe.get("count") != "18/18":
        raise RuntimeError("validated profile lacks a complete ProbeSuite PASS")
    return profile
