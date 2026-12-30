"""Firmware-specific memory maps for the BlackBerry Bold 9900.

The CLI resolves the DIAG build-id APP tag to one of these profiles before any
memory, file, or reboot operation. JVM/OS code regions are XIP flash and must
never be poked.
"""

from dataclasses import dataclass
from typing import Optional

GATE_BIT = 0x4000
STARTUP_PATH = "/pwrdb/pwrdb_apps_startup.pds"
PERM_COUNT = 26


@dataclass(frozen=True)
class TargetProfile:
    name: str
    app_version: str
    ctx_ptr: int
    ctx: int
    gate_flag: int
    cmm_ctx: int
    secure_offset: int = 0x70
    runtime_offset: Optional[int] = 0x79
    runtime_value: Optional[int] = 1
    perm_offset: Optional[int] = 0x98
    clear_gate_during_reload: bool = True
    validated: bool = False
    cache_slots: int = 0x2FFF
    boot_delay_ms: int = 40000
    boot_delay2_ms: int = 90000

    @property
    def f_secure(self):
        return self.ctx + self.secure_offset

    @property
    def f_runtime(self):
        return None if self.runtime_offset is None else self.ctx + self.runtime_offset

    @property
    def perm_addrs(self):
        if self.perm_offset is None:
            return []
        return [self.ctx + self.perm_offset + 4 * i for i in range(PERM_COUNT)]


PROFILE_7_1_4_74 = TargetProfile(
    name="Bold 9900 APP 7.1.4.74",
    app_version="7.1.4.74",
    ctx_ptr=0x47800348,
    ctx=0x47800350,
    gate_flag=0x479F0BAC,
    cmm_ctx=0x4780463C,
    validated=True,
)

PROFILE_7_1_0_284 = TargetProfile(
    name="Bold 9900 APP 7.1.0.284",
    app_version="7.1.0.284",
    ctx_ptr=0x478003C0,
    ctx=0x478003C8,
    gate_flag=0x479F0BB4,
    cmm_ctx=0x478046B4,
    secure_offset=0x70,
    runtime_offset=0x79,
    runtime_value=1,
    perm_offset=None,
    clear_gate_during_reload=True,
    boot_delay2_ms=1000,
    validated=True,
)

PROFILES = {
    profile.app_version: profile
    for profile in (PROFILE_7_1_4_74, PROFILE_7_1_0_284)
}
DEFAULT_PROFILE = PROFILE_7_1_4_74
SUPPORTED_APP_VERSIONS = tuple(PROFILES)
SUPPORTED_APP_VERSION = DEFAULT_PROFILE.app_version


def profile_for_firmware(firmware):
    version = firmware.get("app_version")
    from .profiles import validated_profile
    profile = validated_profile(version)
    if profile is not None:
        return profile
    try:
        return PROFILES[version]
    except KeyError:
        raise RuntimeError("unsupported firmware APP_%s; supported versions: %s"
                           % (version, ", ".join(SUPPORTED_APP_VERSIONS))) from None


def firmware_known(firmware):
    from .profiles import validated_profile
    version = firmware.get("app_version")
    return version in PROFILES or validated_profile(version) is not None


def firmware_supported(firmware):
    from .profiles import validated_profile
    version = firmware.get("app_version")
    if validated_profile(version) is not None:
        return True
    profile = PROFILES.get(version)
    return profile is not None and profile.validated


CTX_PTR = DEFAULT_PROFILE.ctx_ptr
CTX = DEFAULT_PROFILE.ctx
F_SECURE = DEFAULT_PROFILE.f_secure
F_RUNTIME = DEFAULT_PROFILE.f_runtime
GATE_FLAG = DEFAULT_PROFILE.gate_flag
PERM_ADDRS = DEFAULT_PROFILE.perm_addrs

PWRDB_STATE = 0x4BE2E0F9
PWRDB_LOGIDX = 0x4BE2E128
PWRDB_BUSY = 0x4BE2E12C
