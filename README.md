# bb9900-unlock

Unlock the restricted APIs on a **retail BlackBerry Bold 9900 (BBOS 7.1)** so that
**unsigned** third-party `.cod` modules can call system / notification / security
APIs that normally require RIM code-signing (the `RBB` / `RRT` / `RCR` key
classes). Linux-first, one-click, with cross-reboot persistence.

> **WARNING — EXPERIMENTAL RESEARCH SOFTWARE.** This project is still in an
> experimental stage and can break your device, including boot loops, crashes,
> corrupted startup scripts, and **loss of important files or data**. Back up the
> device and the startup file before experimenting, and use only a secondary
> device you are prepared to recover. **This project is experimental and may damage your device or cause loss of important files or data. Back up the device and startup file before experimenting, and use only a secondary device you can recover.**

> **What this is, precisely.** This is an *enforcement bypass*, **not** a
> cryptanalytic break. RIM's code signatures are RSA-based and cryptographically
> sound; we do not forge or recover any private key. Instead we flip the JVM's
> *device secure-state* bytes through an exposed diagnostic service. Those
> bytes are **inputs to the OS's own policy decision**: with them set correctly,
> the native signature verifier takes a built-in exemption path, and the OS
> permission service — running normally, not patched — legitimately computes
> full-access permission masks for every module. We change the question the
> lock asks, we don't pick the lock.

**Status:** verified on a retail Bold 9900 (7.1.4.74). Full API regression
passes — including filesystem/database and the JVM memory-stats APIs — with no
periodic reboots, and the unlock survives reboots autonomously via a 114-byte
**two-phase** boot script. No permission-table poking, no grant dialogs, no
re-apply loop.

**Compatibility gate:** USB `0fca:8004` is required. `APP_7.1.4.74` and
`APP_7.1.0.284` are validated. They use the same secure/runtime/bit14 model but
different context addresses and phase-2 delays. Other APP builds are limited to
`fingerprint`, read-only `derive`, and guarded `auto` experiments; unvalidated
memory, file, and reboot operations are refused by default.

---

## 1. Quick start

```bash
# prerequisites: Linux, python3, libusb, phone on USB in OS mode (0fca:8004)
cd bb9900-unlock
python3 -m bb9900 fingerprint  # require a validated APP version and supported=True
./unlock.sh                    # deploy boot persistence + verify file readback
python3 -m bb9900 reboot       # the two phases auto-apply on every boot
# wait ~3 min (re-attach USB first if on WSL2), then:
python3 -m bb9900 wait-boot --seconds 0
```

`unlock.sh` installs `pyusb` if missing, then runs `python3 -m bb9900 unlock`.
The unlock command writes and read-back verifies the boot script; it does not
apply standalone phase-1 gates to the running JVM. After a reboot with
persistence deployed, the device unlocks itself in two phases: **phase 1 at
~66 s** (permission reload gets full-access masks) and **phase 2** to restore
bit14 (memory-stats safety, see §4.4). Phase 2 is ~156 s on 7.1.4.74 and ~67 s
on 7.1.0.284. **Do not send PWRDB commands before ~180 s** — they reset the
script engine and disarm the pending boot timers (§5).

**Install CODs before unlocking, or run `refresh` first** — see §9 for the
ordering constraints (JavaLoader installs fail while bit14 is cleared, and a
stale negative cache can strip permissions on new installs).

**WSL2 note.** If your Linux is WSL2 on Windows, attach the phone first:
`usbipd attach --busid <id> --wsl <Distro>` (device must be `0fca:8004`, not the
`0001` boot mode). After a device reboot you must re-attach. Native Linux needs
no such step. See §8.

---

## 2. Background: the BBOS 7.1 signing wall

BlackBerry OS gates a set of powerful APIs behind **code-signing access
controls**. A `.cod` module that references a restricted API must carry a
signature from the corresponding RIM signing key class:

| Key class | Typical restricted surface |
|-----------|----------------------------|
| `RBB`     | system / device: `Phone`, `DeviceInfo`, `HomeScreen`, themes |
| `RRT`     | runtime / IO: `PersistentStore`, `FileSystemRegistry`, `DatabaseFactory`, notifications, compression |
| `RCR`     | crypto: `SHA1Digest`, `MD5Digest`, `SHA256Digest`, cipher suites |

Enforcement happens in two places inside the JVM:

1. **Link time.** The Code Module Manager (CMM) resolves a module's external
   references. References to "secure" APIs are only resolved for modules whose
   signature chain satisfies the access policy. An unsigned module fails to
   link with *"module attempts to access a secure API"*.
2. **Run time.** Even after linking, sensitive calls consult per-module
   permission masks (the `ApplicationControl` / `ApplicationPermissions`
   machinery). A denied permission throws `ControlledAccessException` or, for
   the database layer, a `DatabasePathException` ("proper root list").

Normally you obtain signatures by registering with RIM's signing authority
(the old `SignatureTool` flow). On a retail device with no signing keys, the
realistic attack surface is **the enforcement state itself**, which lives in
writable data RAM and is reachable through a diagnostic service.

---

## 3. Attack surface: the diagnostic memory service

The 9900 exposes a USB diagnostic stack (intended for factory/service tooling)
that, once unlocked with the default **SPC** (`000000`), provides:

* a **memory peek/poke + script engine** (subsystem `0x4B 0x46`, "PWRDB"), and
* an **EFS2-style file service** (subsystem `0x4B 0x3E`) that reads/writes the
  device flash filesystem.

With these we can (a) rewrite the JVM security state directly, and (b) drop a
boot script onto flash that re-applies the rewrite on every boot. No signature
forgery, no flash/NVS security-key modification, no code patching (the code
regions are XIP flash and writing them crashes the device — only **data RAM**
is writable).

### Protocol stack

```
USB bulk (EP 0x02 out / 0x82 in, VID 0x0FCA PID 0x8004)
  └─ RIM muxer frames (little-endian)
       ├─ op7 SELECT_MODE "DM Channel"  -> op8 returns channel id (4)
       ├─ op3 RESET (reboot)            -> op4 ack
       └─ channel data frames
            └─ HDLC (0x7E delim, 0x7D escape, CRC-16 refl 0x1021, init/xor 0xFFFF)
                 └─ DIAG packet [subsys][cmd][payload]
                      ├─ 0x41 SPC "000000"            (unlock privileged subsys)
                      ├─ 0x4B 0x46  PWRDB memory/script service
                      └─ 0x4B 0x3E  EFS2 file service
```

All multi-byte fields are little-endian. The HDLC FCS is a reflected CRC-16
(poly `0x8408` = reflected `0x1021`, init and final XOR `0xFFFF`) — note this is
*not* CRC-16/ARC. The implementation is in `bb9900/diag.py`.

---

## 4. The permission model, and why two phases are needed

This section is the core of the mechanism. It was established from the native
verifier's code and data-structure behavior, then confirmed with on-device
isolation experiments.

### 4.1 Two independent permission layers

BBOS keeps **two** permission stores, and different APIs consult different ones:

* **Signing layer (`SystemPermissions`).** A per-module 64-bit mask derived from
  the module's code signatures. Persisted in the `ApplicationRegistry` under
  the "App Perms" key. **Filesystem and database APIs check this layer.**
* **User layer (`UserPermissions`).** Per-application user grants
  (Allow/Prompt/Deny), managed by `ApplicationPermissionsManager`.
  `PersistentStore` and `Phone` can be satisfied by user grants alone.

This explains a phenomenon that misled earlier attempts: the real
`invokePermissionsRequest` dialog works and flips Java-layer permissions to
Allow, yet `FileSystemRegistry`/`DatabaseFactory` keep failing — user grants
never touch the signing-layer mask.

### 4.2 The RRI exemption (the legitimate full-access path)

`ApplicationControlImpl.getModuleControlPermissions(handle, hash)` calls:

```java
ControlledAccess.verifyCodeModuleSignature(handle, 51)
// -> CodeModuleManager.verifySignature(handle, 51, null)   [native]
```

**51 is the RRI signing key class ID** (RIM Runtime Infrastructure — the key
class used for RIM's own runtime modules), *not* an attribute bit. If the call
returns true, the module is treated as trusted RRI code and receives
`RRI_BYPASS_MASK`: `getModulePermissions` returns early with **full access**,
skipping both layers' restrictions.

The native verifier `cmm_verify_signature` (`0x401adcb4`) contains an exemption
helper (`0x401adc68`) that **unconditionally returns success when the device is
not secure** — i.e. when the JVM "secure" byte (`ctx+0x70`) is 0. This is a
factory/development-state path built into the OS, not a patch. So:

```
secure byte = 0
  -> cmm_verify exemption helper returns 1
  -> verifySignature(handle, 51) = true for EVERY module
  -> permission service grants RRI_BYPASS_MASK to every module
  -> getModulePermissions returns early: full access, service-reconciled
```

**The cache caveat.** The verifier consults a per-module signature cache
(key 51 = bit `0x800` in the cache words). During early retail boot (secure=1)
the verifier writes **negative** cache entries for unsigned modules — and it
re-creates them on *every* boot, so the cache is never permanently "clean".
If a later verification hits a negative entry, it returns false *without*
reaching the secure=0 exemption. The cache is gated by **bit14** of the flag
at `0x479F0BAC`: with bit14 clear the cache lookup (and cache writes) are
skipped entirely. This is why the unlock clears bit14 *during the permission
reload* (§4.4, phase 1): the reload then grants masks regardless of any
poison, and the poison only matters for a later reload that runs with bit14
set (§9).

### 4.3 When masks are (re)computed — the timing constraint

The signing-layer masks are **persisted**, not computed on every launch:

* `ApplicationControlImpl.<clinit>` only calls `reloadModulePermissions()` when
  the user-permission store is empty (first boot); otherwise it loads the
  persisted masks.
* A **global reload** happens during late boot, and on **module install**.
  `deleteModule` does *not* trigger a global reload (but forces a reboot).

The reload chain is `applyDefaultPermissions` →
`getCeilingAndControlPermissions` (which calls `verifySignature(handle, 51)`)
→ `combinePermissions` → `doSetModulePermissions`. `combinePermissions`
preserves `RRI_BYPASS` (it is a `NON_USER_FLAGS` bit), and the result is written
into the native per-module mask (module struct `+0x10/+0x14`).

Crucially, the **live FS/DB adjudicator reads that stored mask, not bit14 and
not a live signature check** (`getCallingModulesPermission`, native
`0x401f2c5c`; see §13). So the masks reflect the security state **at the moment
of the last reload** — flipping secure=0 at runtime after boot completes is
too late for FS/DB. The unlock must have the gates in place **before the
late-boot reload**. That is exactly what the boot timer does (§6), and it is
why persistence is not merely convenient but the *correct* way to run this
unlock.

### 4.4 The gate fields and the two-phase bit14 toggle

The JVM security context is pointed to by `CTX_PTR = 0x47800348`, resolving to
`CTX = 0x47800350`. Three fields are involved (all data RAM):

| # | Address | Field | Write | Effect |
|---|---------|-------|-------|--------|
| 1 | `0x478003C0` | `ctx+0x70` "secure" byte | `0` | device "not secure" → RRI exemption (§4.2); unsigned modules link |
| 2 | `0x478003C9` | `ctx+0x79` subsystem-active byte | `1` | keeps the permission subsystem active (0 degrades it and fail-closes DB access) |
| 3 | `0x479F0BAC` | CMM cache / secure-reference gate flag | **bit14 two-phase** | clear during the reload, set after it (below) |

For `APP_7.1.0.284`, the verified layout is `CTX_PTR = 0x478003C0`,
`CTX = 0x478003C8`, secure `0x47800438`, runtime `0x47800441`, and gate
`0x479F0BB4`. Its phase-2 delay is **1000 ms**. A 90-second clear window caused
instability on this build, while the short window covered the reload and kept the
final bit14-set state safe.

bit14 gates two native consumers: the CMM **signature cache** (`FUN_40194824`)
and the **secure-API reference iterator** (`FUN_4019113c`). Its two consumers
have *opposite* requirements, which is why a single static value cannot work:

* **Phase 1 — bit14 CLEAR, before/during the permission reload (~66 s).**
  With the cache disabled, the reload's `verifySignature(51)` cannot hit the
  negative cache poisoned during early retail boot; it takes the secure=0
  exemption and writes `RRI_BYPASS` into **every** module's mask. FS/DB work.
  (Keeping bit14 set here — the earlier "one-shot, three writes" model — was
  falsified on hardware: the reload hits stale negative bits and FS/DB fail.)
* **Phase 2 — bit14 SET, after the reload completes (~156 s).** The JVM
  memory-stats walkers (`Memory.getTransientStats` /
  `getExpensiveTransientStats`) crash when bit14 is clear (the cache mapping
  returns 0). The OS **Application Resource Monitor** calls these walkers on a
  ~60-minute flash check — with bit14 left clear, that check crashes and
  **reboots the device periodically**. Setting bit14 re-enables the cache and
  the walkers. FS/DB keep working because the live adjudicator reads the
  stored masks (§4.3), which already carry `RRI_BYPASS`.

Notes for the RE reader:

* The flag has **runtime-drifting high bits** (observed `0x01a00000` ↔
  `0x05a00000`). Both phases use a **masked read-modify-write** that touches
  only bit14 (PWRDB record `0x15A`: `*a = (*a & ~clear) | (set & clear)`).
* Field #2 is `java_security_flags` (`0x401a4ed0`); the native permission-state
  table at `ctx+0x98..0xfc` (26 u32 fields) is **not** a permission table — it
  is per-process state/counters that drift at runtime. It is kept in
  `targets.py` for diagnostics only (`python3 -m bb9900 state`).

`bb9900/targets.py` holds the map; `bb9900/bypass.py` builds the phase records
and the boot script.

---

## 5. PWRDB: the in-OS script engine

PWRDB is a tiny TLV-record virtual machine. You **upload** records, then
**execute** a "routing key" group. Commands (after `4B 46`):

| Cmd | Meaning |
|-----|---------|
| `0x1001` | reset → state 3; **clears routing/record/timer tables** |
| `0x1002 [len][recs]` | upload records (state 3) |
| `0x1005` | state 3→4, execute routing key `(2,1)` |
| `0x1007 [k1][k2]` | execute arbitrary routing key (state 4) |
| `0x1006` | state 4→7 (finalize; logs become readable) |
| `0x1003` | read execution logs (state 7) |

Record = `[cmd u16][len u16][fields]`. A `routing` record (cmd 1) opens a group
keyed `(key1,key2)`; subsequent records belong to it until the next routing
record. Useful record cmds: `0x152` peek32, `0x154` poke8, `0x156` poke32,
`0x158/0x159/0x15A` masked poke8/16/32, `0x004` timer, `0x007` done.

**Two critical state-machine facts** (both verified on hardware):

1. The executor (`forced_4a0ca7b2`) **only runs when service state == 4**. A
   `done` record sets state 7 and halts. So a script that must leave a timer
   armed for later **must not contain `done` before the timer fires**.
2. `reset` (and therefore any peek/poke/upload/verify, which reset first)
   **cancels pending timers**. Don't run DIAG commands during the boot window
   before **phase 2** fires (~156 s), or you disarm persistence for that boot.
   After phase 2 fires, DIAG reads are harmless.

### Timers

`cmd 4` timer payload: `[delay u32][idx u16][delay2 u8][mode u8]`. **`delay` is
milliseconds** (mode 2 converts `ticks = freq·delay/1000`, freq 32768). With
`mode=0` (one-shot, table `0x4bbeec4c`), the callback is thunk
`0x4a0ca989` = `executor(1, idx)`; the dispatch passes `arg=idx` in `r1`. So a
timer fires the routing group `(1, idx)`. A timer record can itself be fired
*by* a timer — that is how the two phases chain.

---

## 6. Persistence: a two-phase boot timer

The OS PWRDB task (`0x49f2e2ec`) reads `/pwrdb/pwrdb_apps_startup.pds` at boot
(~26 s), parses it, sets state 4, and executes routing key `(2,1)`. We use this
to apply the gates at exactly the right moments on every boot:

```
routing(2,1):  timer(delay=40000ms, idx=7)      # arm phase 1; fires at boot+~66s
routing(1,7):  poke8       secure = 0           # phase 1: reload gets RRI bypass
               poke8       +0x79  = 1
               poke32_mask bit14  = 0           # cache off -> exemption, not neg cache
               timer(delay=90000ms, idx=8)      # arm phase 2; fires at ~156s
routing(1,8):  poke32_mask bit14  = 1           # phase 2: stats walkers safe
               done                             # one-shot: halt after firing
```

The whole script is **114 bytes / 10 records**. The timing windows were
established empirically:

```
boot ~26s: PWRDB parses script, arms phase-1 timer
     ~60s: JVM second security init reverts gates to retail  <- earlier pokes undone
     ~66s: phase 1 fires -> secure=0, runtime=1, bit14 CLEAR
     >66s: permission service reloads masks: cache skipped, secure=0 exemption
           -> RRI_BYPASS_MASK written into every module mask -> FS/DB full access
    ~156s: phase 2 fires -> bit14 SET -> memory-stats walkers work
           -> Application Resource Monitor's 60-min check no longer reboots
    >180s: safe for DIAG / verify / installs
```

* Pokes at ~26 s (direct boot script) are **reverted** by the second init.
* Manual gates at ~150 s are **too late**: the mask reload already ran with
  secure=1 (and apps launched meanwhile may have negative cache entries).
* Leaving bit14 clear forever breaks the memory-stats walkers → periodic ARM
  reboots (§4.4). Leaving it set during the reload hits the negative cache →
  FS/DB fail. **Two phases are necessary and sufficient.** After phase 2,
  nothing drifts back: the stored masks carry RRI bypass and the live
  adjudicator never re-verifies. No re-arm loop, no table pinning.

`bypass.oneshot_script()` builds it; `bypass.deploy_persistence()` writes it via
the file service; `bypass.disable_persistence()` overwrites it with a 16-byte
no-op (`routing+done`) to return the device to retail boot behavior.

> **Why not patch code or NVS?** Code regions (`0x40000000` JVM, `0x49ad0000`
> OS) are XIP flash; poking them crashes the device. The secure boot field is
> provisioned from NVS at boot, but no USB-exposed NVS *write* primitive was
> found. The data-RAM script route is the reliable, reproducible path.

---

## 7. Project layout

```
bb9900-unlock/
├── unlock.sh              # one-click entry (Linux)
├── requirements.txt       # pyusb
├── requirements-derive.txt # optional Capstone for automatic layout analysis
├── README.md
├── bb9900/
│   ├── transport.py       # USB/pyusb + RIM muxer framing + reboot
│   ├── diag.py            # HDLC FCS, DM channel open, SPC, request/response
│   ├── pwrdb.py           # PWRDB client + TLV record builders + log parsing
│   ├── fsdiag.py          # EFS2 file service (open/read/write/close/put/get)
│   ├── targets.py         # per-firmware memory maps and timing profiles
│   ├── autodetect.py      # read-only verifier/candidate derivation
│   ├── auto.py            # bounded profile experiments, reconnection, rollback
│   ├── experiment.py      # no-op validation, startup backup, field rollback
│   ├── profiles.py        # evidence schema and validated profile registry
│   ├── bypass.py          # the unlock: two-phase gates, boot script, verify
│   ├── cacheflush.py      # CMM negative-cache scan/clear (refresh command)
│   ├── javaloader.py      # restricted COD install, directory, and log client
│   └── __main__.py        # CLI (python3 -m bb9900 ...)
├── probes/
│   ├── ProbeSuite.java    # native BBOS UI with 18 categorized checks
│   ├── build.ps1          # RAPC build with internal-memory stubs and icon
│   └── stubs/
└── tests/
    └── test_offline.py    # no-device protocol, layout, and CLI safety tests
```

The layering mirrors the protocol stack: `transport` → `diag` → `pwrdb`/`fsdiag`
→ `bypass` → CLI. Each layer is independently usable.

---

## 8. Full flow from a fresh device

1. **Host setup.** Linux with `python3`, `pip`, and a libusb backend
   (`libusb-1.0-0` on Debian/Ubuntu). `pip install pyusb`. Add a udev rule or run
   as root so the device is accessible.
   *WSL2:* install `usbipd-win` on Windows, `usbipd bind --busid <id>`, then
   `usbipd attach --busid <id> --wsl <Distro>`.
2. **Device and firmware.** Plug the phone in; it must enumerate as `0fca:8004`
   (OS session). `0001`/`8001` is boot/ROM mode — wait or reboot into OS. Run
   `python3 -m bb9900 fingerprint` and continue only with `APP=7.1.4.74` and
   `supported=True`. Other APP builds have all memory, file, and reboot commands
   locked by default.
3. **Install your unsigned CODs first**, while the device is still retail.
   See §9.
4. **Unlock + persist.** `./unlock.sh` — checks the firmware, opens the DM
   channel, sends SPC `000000`, writes the 114-byte two-phase boot script to
   `/pwrdb/pwrdb_apps_startup.pds`, and verifies its exact file readback. The
   running JVM is left for the boot-timed phases rather than an immediate poke.
5. **Reboot.** `python3 -m bb9900 reboot`. On WSL2, re-attach USB once the phone
   re-enumerates (~30–60 s). Phase 1 lands at ~66 s (reload → RRI bypass for
   all modules); phase 2 at ~156 s (stats-safe). **No DIAG before ~180 s.**
6. **Verify.** After ~3 min: `python3 -m bb9900 wait-boot --seconds 0` (expect
   `secure=0`, `runtime=1`, `bit14_set=True`, `UNLOCK OK`), then launch your
   apps on the device — restricted calls succeed.

From then on every boot self-unlocks; no host interaction is needed. To install
*new* modules later, run `python3 -m bb9900 refresh` first (§9).

---

## 9. Installing unsigned restricted CODs

Module installation uses the separate RIM **JavaLoader** muxer channel
(`SELECT_MODE "RIM_JavaLoader"`), which is mutually exclusive with the DIAG DM
channel on the same USB session.

**Constraint 1 — bit14 (hardware-verified):** with **bit14=0**, JavaLoader
installs fail — the last `SendStream` chunk returns `0x6f`
(`SB_COMMAND_JVM_UNKNOWN03`) and the loader aborts. Installs work with
**bit14=1 even if secure=0**. So install CODs **before unlocking**, or after
boot phase 2 has completed (>180 s), never in the phase-1 window.

**Constraint 2 — negative-cache re-poison:** early in *every* boot (secure=1,
bit14=1) the CMM re-verifies the installed unsigned modules and writes
**negative** cache bits (key 51 = `0x800`). This poison does **not** break
FS/DB after a normal two-phase boot: phase 1 clears bit14 before the permission
reload, so the reload skips the cache and grants `RRI_BYPASS` anyway (§4.4).
The poison only bites a **later reload that runs with bit14 set** — namely a
**new module install**: that reload hits the negative bits,
`verifySignature(51)` returns false, and `RRI_BYPASS` is stripped from the
affected modules' masks → FS/DB fail.

The `refresh` command scans the negative cache (`cmm ctx 0x4780463c`:
`+0x104` length, `+0x108` positive ptr, `+0x10c` negative ptr; key 51 =
bit `0x800`) and zeroes every non-zero slot. Run it **before** a new install
to remove the stale bits so the install's reload grants RRI cleanly.

Observed on hardware:

* **Replace-install** (module already present) does **not** re-poison — its
  positive cache bits persist — and leaves granted masks intact. Safe.
* **New install** (module absent) re-poisons the negative cache. Run `refresh`
  after it; if FS/DB still fail (masks stripped), reboot to re-grant.
* A **normal two-phase reboot** re-grants all masks (the reload runs after
  phase 1) even though the neg cache is re-poisoned early. Reboot + `refresh`
  is therefore the universal recovery.
* `deleteModule(..., true)` **forces a reboot**. On that reboot the reload was
  observed to run *before* phase 1 (the pending deletion is processed early),
  stripping masks → FS/DB fail. Recover with a normal reboot + `refresh`.
  The reboot itself is normal BBOS behavior, not an unlock crash.

For installation and validation, use the bundled `python3 -m bb9900 probe`
command. No separate loader download is required.

Example restricted APIs confirmed working unsigned after unlock: `SHA256Digest`,
`SHA1Digest`, `MD5Digest` (RCR); `NotificationsManager`, `PersistentStore`,
`FileSystemRegistry.listRoots`, `DatabaseFactory.exists/getDefaultRoot`,
`GZIPOutputStream` (RRT); `Phone`, `DeviceInfo.getDeviceName`,
`HomeScreen.getActiveThemeName` (RBB); `Memory.getTransientStats` /
`getExpensiveTransientStats` (stats walkers, phase-2 dependent).

---

## 10. CLI reference

```
python3 -m bb9900 [--pid PID] [--spc CODE] <command>

  fingerprint read the DIAG build id; allowed before firmware validation
  derive      read-only layout inference from verifier code and RAM invariants
              [--window START:LENGTH] [--image FILE:BASE] [--no-cache]
  auto        derive, validate, and register a profile
              [--profile APP] [--yes] [--max-attempts N] [--phase2 MS]
              [--probe-result PASS|FAIL]
  probe       install ProbeSuite and summarize its 18 checks
              [--yes] [--no-install] [--wait N] [--tail N] [--no-log]
  unlock      deploy persistence + verify file readback
              [--delay MS] [--reboot] (reboot only after a matching readback)
  persist     write the two-phase boot script only [--delay MS]
  unpersist   disable persistence (16-byte no-op boot script)
  refresh     scan + clear the CMM negative cache (run before new installs)
  verify      require secure=0, runtime=1, and bit14 set (stats-safe final state)
  state       diagnostic: gates + 26 native table fields
  reboot      reboot the device (muxer op3)
  wait-boot   wait N seconds then verify [--seconds N] (default 180)
  peek        read u32 addresses --addr 0x...,0x...
  poke        write a u32 address --addr A --value V --yes   (destructive)
  put/get     transfer a file --path /device/path --file local
```

Run the offline tests (no device): `python3 -m unittest discover -s tests`.

`derive` follows the `cmm_verify_signature` prologue and its BL call chain rather
than accepting every byte-load candidate. It requires
`pip install -r requirements-derive.txt` and never issues memory or file writes.
A full JVM scan is slow; use targeted `--window` ranges while researching.

`auto` adds a guarded experiment loop: candidate profiles must pass a no-op write
check, startup-file backup, reboot, final-state verification, and the complete
ProbeSuite. Failures restore the startup file and original field values. Only a
`PASS 18/18` registers `validated=True` in `.bb9900/profiles.json`; later CLI
commands use that validated profile. `--profile APP_VERSION` selects a builtin
profile for exercising the same guarded flow, while `--max-attempts` remains 1 by
default and only permits additional timing windows when explicitly increased.

`probes/ProbeSuite.java` combines 18 checks in a native BBOS UI with a summary,
progress, expandable categories, and full per-check details. Build it with
`powershell -File probes/build.ps1` (BlackBerry 7.1 SDK and JDK 6), then use
`python3 -m bb9900 probe --yes`. Event-log export is optional because the device's
loader log interface is unreliable; `--no-log` stops after module-directory
verification. The installer retries only pre-commit failures, progressively uses
smaller chunks and longer delays, and never assumes a commit ACK means success.

---

## 11. Verification & evidence

The mechanism was developed and confirmed on a retail Bold 9900 (7.1.4.74):

* **Field-level:** after a persisted boot, readback shows `secure_byte=0`,
  `runtime=1`, `bit14_set=True` (phase "stats-safe (final)").
* **Second-build validation:** a second Bold 9900 reported
  `OS_5.1.0.230 APP_7.1.0.284`. Its `cmm_verify_signature` at `0x401abafc`
  reaches `underlying_security_flags` at `0x401a2de0`, which reads `ctx+0x70`;
  the adjacent runtime reader uses `ctx+0x79`. The final short-window state is
  `secure=0`, `runtime=1`, `bit14_set=True`, with `ProbeFS` showing roots and
  `exists=`, `ProbeCrypto` reporting `SHA256 PASS`, and `ProbePhone` reporting
  `Phone API PASS`. The combined `ProbeSuite2` then passed all 18 checks,
  including memory statistics.
* **Application-level:** a full unsigned-probe regression passes after a clean
  reboot — crypto (SHA-256/SHA-1/MD5), notifications, system info, phone,
  persistent store, registry/runtime/apps probes, `ProbeFS` (`listRoots` = 3
  roots, `exists` without exception), `ProbeStore` (database API), a
  storage-using chat app, and `ProbeMemStats`
  (`Memory.getTransientStats`/`getExpensiveTransientStats` return normally, no
  reboot). No grant dialogs, no table pokes.

The combined `ProbeSuite2` also passed **18/18** on the second build. Installation
uses bounded whole-attempt retries, validated muxer framing, command-specific
responses, chunk backoff, and module-directory verification; commit codes are not
treated as proof of installation. The guarded `auto --profile 7.1.0.284` flow also
passed and wrote a validated profile after the complete 18/18 result.
* **Cross-reboot:** with the 114-byte two-phase boot script deployed, a normal
  reboot restores the full working state autonomously (~156 s to final phase);
  the early-boot negative-cache poison does not affect the granted masks. A
  `deleteModule`-forced reboot may strip masks (early reload) and need one
  normal reboot + `refresh` to recover (§9).
* **Root cause of the periodic reboots:** with bit14 left clear, calling
  `Memory.getTransientStats` crashes the VM; the Application Resource
  Monitor's ~60-minute flash check calls it → reboot. Phase 2 eliminates this
  (confirmed by the on-device observations described in this section).
* **Falsified models:** "keep bit14 set always" breaks FS/DB (negative cache
  hit during reload); "keep bit14 clear always" breaks the stats walkers
  (periodic reboots); the native 26-field table is *not* the causal gate
  (fields drift 0/10/47/19/29… while all apps keep working).
* **Isolation experiments:** secure=0 with `+0x79=0` fails DB while `+0x79=1`
  passes (subsystem-active byte); bit14=0 alone links unsigned CODs; the real
  permission dialog fixes only the Java layer; clearing the negative cache +
  a bit14-clear reload re-grants stripped masks; replace-install leaves the
  cache clean. See the research log (§13).

---

## 12. Gotchas & safety

* **Don't poke code.** Only data RAM (`0x478xxxxx`, `0x479xxxxx`, `0x4bbxxxxx`,
  `0x4bexxxxx`) is writable. Writing JVM/OS code (XIP flash) crashes → reboot.
* **Phase-2 timing is profile-specific.** The 7.1.0.284 profile restores bit14
  after 1000 ms, not after the 90 s used by 7.1.4.74. Never copy that longer
  window to this build.
* **PWRDB reset cancels armed timers.** Any `peek`/`poke`/`upload`/`verify`
  issues a PWRDB `reset`. During the first ~156 s of boot this disarms the
  persistence timers for that boot — **wait ≥180 s after a reboot before any
  DIAG command**. After phase 2 has fired, reads are harmless (one-shot,
  nothing left armed).
* **Negative-cache re-poison.** Every boot re-poisons the negative cache early
  (harmless to granted masks). A **new** install can then strip masks via its
  bit14-set reload (§9); run `refresh` before/after new installs. Replace-
  installs are safe. Universal recovery: normal reboot + `refresh`.
* **`deleteModule` reboots are normal.** Deleting a module forces a reboot.
  That reboot may strip masks (early reload); if FS/DB fail afterwards, do a
  normal reboot + `refresh`. Don't mistake the forced reboot for a crash.
* **SPC / mode.** Privileged subsystems need SPC unlock. DIAG and JavaLoader
  are exclusive per USB session; a reboot restores a clean state. On WSL2,
  every DIAG reopen after a device reboot needs a usbipd re-attach.
* **No standalone phase 1.** Arbitrary `poke` requires `--yes`. The `unlock`
  command only deploys and read-back verifies the boot script; the three data-RAM
  fields are changed later by the boot-timed phases. `unlock --reboot` is blocked
  on a readback mismatch, and `verify` reports `UNLOCK OK` only in the final
  bit14-set, stats-safe state.
* **Firmware specificity.** Addresses/offsets are for `APP_7.1.4.74` only. The
  CLI refuses other PIDs and APP builds before memory, file, or reboot commands.
  Re-derive and independently validate a new target before adding another build.

---

## 13. How it was found (RE notes)

For collaborators continuing the research, these are the self-contained native
landmarks used by the current implementation and offline tests:

* PWRDB record runner `0x4a0c99a6` (cmd dispatch), executor `0x4a0ca7b2`
  (state-4 gate), timer dispatch `0x49ddb776` (arg in `r1`), timer registration
  `0x49ddbf18`, ms→ticks `0x49de479c`.
* Boot script loader `0x4a0cb160` (reads `/pwrdb/pwrdb_apps_startup.pds`,
  sets state 4, executes `(2,1)`), called from PWRDB task main `0x49f2e2ec`.
* Masked poke32 record handler `0x4a0ca4d0` (`cmd 0x15A`).
* Native signature verifier `cmm_verify_signature` `0x401adcb4`; exemption
  helper `0x401adc68` (unconditional success when predicate `0x401a4e40` == 0);
  signature cache gate `FUN_40194824`, secure-API reference iterator
  `FUN_4019113c` (both gated by bit14).
* Cache layout: cmm ctx `0x4780463c`, `+0x104` length (0x2fff slots), `+0x108`
  positive-array ptr, `+0x10c` negative-array ptr (dynamic per boot); entry =
  u32 bitmask of key-class bits, key 51 (RRI) = bit `0x800`.
* **Native adjudication chain (proves the stored-mask model):**
  `getModulePermissions` JNI `0x40286918` → `FUN_40196d54` (reads module struct
  `+0x10/+0x14` via slot lookup `FUN_401d984c` → `FUN_401cd85c`; no bit14, no
  live verify); `getCallingModulesPermission` JNI `0x40286a6c` → `FUN_401f2c5c`
  (stored masks only); `setModulePermissions` JNI `0x40286990` → `FUN_40196dd0`
  (writes `+0x10/+0x14`, no gate).
* Reload chain: `applyDefaultPermissions` → `getCeilingAndControlPermissions`
  (`verifySignature(handle, 51)` JNI `0x401b1c14`) → `combinePermissions`
  (tail `result |= policy & NON_USER_FLAGS_MASK`, preserves RRI bypass) →
  `doSetModulePermissions` if changed.
* `java_security_flags` `0x401a4ed0`; native table getter `0x401a2fa8`
  (permuted index map), JNI wrapper `0x403032ec`.
* Decompiled Java: `net/rim/device/internal/applicationcontrol/`
  (`ApplicationControlImpl`, `SystemPermissions`, `UserPermissions`) and
  `api/system/{ControlledAccess,CodeModuleManager}` in `net_rim_cldc`.
* EFS2 file service handlers around `0x49f47a80` (subsys `0x4B 0x3E`).

The protocol implementation, target profiles, offline regression tests, and
ProbeSuite source used for on-device validation are included in this repository.

---

## 14. Disclaimer

**Still in experimental stage and can break your device.** This software may
cause boot loops, crashes, corrupted startup scripts, and loss of important
files or data. Back up the device and the startup file before experimenting,
and use only a secondary device you are prepared to recover.
**This project is experimental and may damage your device or cause loss of important files or data. Back up the device and startup file before experimenting, and use only a secondary device you can recover.**

For research and interoperability on devices you own. Modifying security state
may violate terms of service and weakens the device's application sandbox — any
unsigned module granted these permissions can access sensitive APIs. Use
deliberately.
