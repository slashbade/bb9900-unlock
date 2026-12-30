"""Command-line interface: ``python3 -m bb9900 <command>``.

Turnkey flow (device on USB, in OS mode):

    python3 -m bb9900 fingerprint # check the exact APP firmware before anything else
    python3 -m bb9900 unlock      # deploy persistence and verify its readback
    python3 -m bb9900 reboot      # two phases auto-apply: ~66s reload, ~156s stats
    python3 -m bb9900 wait-boot   # after ~3 min: verify (no DIAG before ~180s!)

The unlock steers three data-RAM gate fields in two boot phases; the OS
permission service then grants full access itself (RRI exemption — see
bypass.py and README).
"""

import argparse
import sys

from . import bypass, targets as T
from .diag import DmSession
from .fsdiag import FsDiag
from .pwrdb import Pwrdb, peek32, rec_done, rec_poke32, rec_routing, run_script
from .transport import dispose, open_dev, reboot


def _session(args, require_supported=True, reset=False, allow_experimental=False,
             target_override=None):
    dev = open_dev(getattr(args, "pid", None), reset=reset)
    try:
        sess = DmSession.open(dev)
        spc = sess.spc(args.spc)
        if spc is None:
            raise RuntimeError("SPC unlock failed or returned a bad CRC")
        firmware = sess.firmware()
        if target_override is not None:
            target = target_override
        else:
            target = T.profile_for_firmware(firmware) if require_supported else None
        if target is not None and not target.validated and not allow_experimental:
            raise RuntimeError(
                "firmware APP_%s is experimental; unlock is disabled pending validation"
                % firmware["app_version"])
        return dev, sess, spc, firmware, target
    except RuntimeError:
        dispose(dev)
        raise
    except Exception as exc:
        dispose(dev)
        raise RuntimeError("DIAG setup failed: %s" % exc) from exc


def _report_verify(pwrdb, target):
    ok, d = bypass.verify(pwrdb, target)
    phase = "stats-safe (final)" if d["gate_bit14_set"] else "transitional (stats unsafe)"
    runtime = "n/a" if d["runtime_byte"] is None else str(d["runtime_byte"])
    runtime_want = "n/a" if target.runtime_value is None else str(target.runtime_value)
    print("  secure_byte=%d (want 0)  gate=0x%08x bit14_set=%s  runtime=%s (want %s)"
          % (d["secure_byte"], d["gate_flag"], d["gate_bit14_set"],
             runtime, runtime_want))
    print("  bit14 phase: %s" % phase)
    print("  UNLOCK %s" % ("OK" if ok else "INCOMPLETE"))
    return ok


def cmd_unlock(args):
    dev, sess, _spc, firmware, target = _session(args, reset=True)
    try:
        print("DM chan=%d  firmware=APP_%s (supported)"
              % (sess.chan, firmware["app_version"]))
        fs = FsDiag(sess)
        blob = bypass.deploy_persistence(fs, args.delay, target=target)
        back = fs.get(T.STARTUP_PATH)
        ok = back == blob
        print("persistence deployed: %s (%d bytes, readback match=%s)"
              % (T.STARTUP_PATH, len(blob), ok))
        if not ok:
            print("persistence readback mismatch; reboot suppressed", file=sys.stderr)
            return 1
        if args.reboot:
            print("rebooting ...")
            if not reboot(dev):
                print("RESET was not acknowledged", file=sys.stderr)
                return 1
            if target.clear_gate_during_reload:
                print("Wait ~3 min: phase 1 at ~66s, phase 2 (bit14 set) at ~156s.")
            else:
                print("Wait ~3 min: the target boot phase applies at ~66s; bit14 is preserved.")
            print("Do NOT send DIAG before ~180s (it disarms the timers).")
            print("On WSL2 re-attach USB, then run: python3 -m bb9900 wait-boot")
        else:
            print("Reboot to run both phases at their verified boot timings.")
        return 0
    finally:
        dispose(dev)


def cmd_fingerprint(args):
    dev, sess, _spc, firmware, _target = _session(args, require_supported=False)
    try:
        supported = T.firmware_supported(firmware)
        print("DM chan=%d" % sess.chan)
        print("build=%s" % firmware["build"])
        print("OS=%s  APP=%s" % (firmware["os_version"], firmware["app_version"]))
        print("supported=%s; memory/file/reboot operations %s"
              % (supported, "allowed" if supported else "locked"))
        return 0
    finally:
        dispose(dev)


def derive_layout(args, dev, sess, firmware):
    from . import autodetect as auto

    reader = auto.PwrdbReader(Pwrdb(sess))
    secure, gates = [], []
    images = []
    for path, base in args.image or []:
        images.append(auto.CodeImage(base, path.read_bytes(), args.mode))
    windows = args.window or ([] if images else [(0x40000000, 0x600000)])
    for start, length in windows:
        print("scanning code 0x%08x..0x%08x" % (start, start + length), flush=True)
        images.append(auto.CodeImage(start, reader.read_block(start, length), args.mode))
    verifier_targets = set()
    for image in images:
        verifier_targets.update(auto.find_verifier_calls(image))
    for image in images:
        secure.extend(auto.find_verifier_secure_candidates(
            image, reader, verifier_targets))
        gates.extend(auto.find_gate_candidates(image, reader))
    secure = sorted(set(secure), key=lambda item: (-item.score, item.code_address))
    gates = sorted(set(gates), key=lambda item: (-item.score, item.code_address))
    for item in secure[:8]:
        print("secure candidate addr=0x%08x ptr=0x%08x offset=0x%x "
              "baseline=%d score=%d code=0x%08x"
              % (item.address, item.pointer_address, item.offset,
                 item.baseline, item.score, item.code_address))
    for item in gates[:8]:
        print("gate candidate addr=0x%08x ptr=0x%08x offset=0x%x "
              "baseline=0x%08x score=%d code=0x%08x"
              % (item.address, item.pointer_address, item.offset,
                 item.baseline, item.score, item.code_address))
    caches = []
    if not args.no_cache:
        start, length = args.cache_window
        print("scanning cache structures 0x%08x..0x%08x"
              % (start, start + length), flush=True)
        reader.read_block(start, length)
        caches = auto.find_cache_candidates(reader, start, length)
    for item in caches:
        print("cache candidate ctx=0x%08x len=0x%x pos=0x%08x neg=0x%08x"
              % (item.context, item.length, item.positive, item.negative))
    best_secure = auto.best_candidate(secure, 6)
    best_gate = auto.best_candidate(gates, 7)
    runtime = []
    if best_secure:
        secure_entry = max(target for target in verifier_targets
                           if target <= best_secure.code_address)
        for image in images:
            runtime.extend(auto.find_runtime_candidates(image, reader, secure_entry))
    best_runtime = auto.best_candidate(runtime, 6) if runtime else None
    return best_secure, best_gate, best_runtime, caches, verifier_targets


def cmd_derive(args):
    dev, sess, _spc, firmware, _target = _session(
        args, require_supported=False, reset=True)
    try:
        print("firmware APP_%s; read-only derivation" % firmware["app_version"])
        secure, gate, runtime, caches, _targets = derive_layout(args, dev, sess, firmware)
        if secure and gate:
            print("DERIVE OK secure=0x%08x runtime=%s gate=0x%08x cmm=%s"
                  % (secure.address,
                     "0x%08x" % runtime.address if runtime else "not-used",
                     gate.address,
                     "0x%08x" % caches[0].context if caches else "unscanned"))
            return 0
        print("DERIVE INCOMPLETE: no unambiguous high-confidence layout")
        return 1
    finally:
        dispose(dev)


def cmd_auto(args):
    from dataclasses import replace
    from types import SimpleNamespace
    from . import profiles
    from .auto import AutoUnlock

    if not args.yes:
        raise SystemExit("auto derives, writes, and reboots the device; pass --yes to confirm")
    if args.max_attempts < 1 or args.max_attempts > 4:
        raise RuntimeError("auto --max-attempts must be between 1 and 4")
    if args.phase2 < 1 or args.phase2 > 10000:
        raise RuntimeError("auto --phase2 must be between 1 and 10000 ms")
    dev, sess, _spc, firmware, _target = _session(
        args, require_supported=False, reset=True)
    try:
        if args.profile:
            if args.image or args.window:
                raise RuntimeError("auto --profile cannot be combined with --image or --window")
            target = T.profile_for_firmware({"app_version": args.profile})
            evidence = {"firmware": firmware, "source": "builtin-profile"}
        else:
            secure, gate, runtime, caches, _targets = derive_layout(args, dev, sess, firmware)
            if not secure or not gate:
                print("AUTO INCOMPLETE: no unambiguous high-confidence layout")
                return 1
            target, evidence = profiles.profile_from_candidates(
                firmware, secure, gate, runtime, caches[0] if caches else None)
        target = replace(target, boot_delay2_ms=args.phase2)

        def probe_runner(current_target):
            probe_args = SimpleNamespace(
                pid=args.pid, spc=args.spc, cod=args.cod, yes=True,
                no_install=args.no_install, no_log=args.no_log,
                wait=args.probe_wait, tail=args.probe_tail,
                target=current_target)
            if args.probe_result:
                result = cmd_probe(probe_args)
                if result != 0:
                    return {"status": "FAIL", "count": "0/18"}
                return {"status": args.probe_result, "count": "18/18"}
            result = cmd_probe(probe_args)
            return {"status": "PASS" if result == 0 else "FAIL",
                    "count": "18/18" if result == 0 else "0/18"}

        experiment = AutoUnlock(
            dev, sess, firmware, target, evidence, probe_runner,
            profile_path=args.profile_output, max_attempts=args.max_attempts,
            probe_wait=args.probe_wait,
            session_factory=lambda: _session(args, require_supported=False, reset=True))
        profile, evidence = experiment.run()
        print("AUTO VALIDATED %s; profile saved to %s"
              % (profile.app_version, args.profile_output))
        return 0
    finally:
        dispose(dev)


def cmd_persist(args):
    dev, sess, _spc, _firmware, target = _session(args)
    try:
        blob = bypass.deploy_persistence(FsDiag(sess), args.delay, target=target)
        back = FsDiag(sess).get(T.STARTUP_PATH)
        print("deployed %s (%d bytes, readback match=%s)"
              % (T.STARTUP_PATH, len(blob), back == blob))
        return 0 if back == blob else 1
    finally:
        dispose(dev)


def cmd_unpersist(args):
    dev, sess, _spc, _firmware, target = _session(args)
    try:
        blob = bypass.disable_persistence(FsDiag(sess))
        back = FsDiag(sess).get(T.STARTUP_PATH)
        print("boot script disabled (%d bytes, readback match=%s)"
              % (len(blob), back == blob))
        return 0 if back == blob else 1
    finally:
        dispose(dev)


def cmd_refresh(args):
    from . import cacheflush
    dev, sess, _spc, _firmware, target = _session(args)
    try:
        pwrdb = Pwrdb(sess)
        info = cacheflush.cache_info(pwrdb, target)
        print("cmm cache: len=0x%x neg@%08x pos@%08x"
              % (info["length"], info["neg"], info["pos"]))
        def prog(done, total, nz):
            print("  scan %d/%d nonzero=%d" % (done, total, nz), flush=True)
        slots = sorted(cacheflush.scan_neg(pwrdb, info, progress=prog))
        if not slots:
            print("negative cache already empty — nothing to do")
            return 0
        cleared, ok = cacheflush.clear_neg(pwrdb, slots, info)
        print("cleared %d negative slots; readback %s"
              % (len(cleared), "ALL ZERO" if ok else "NONZERO"))
        print("Install new modules now; secure=0 keeps the negative cache empty.")
        return 0 if ok else 1
    finally:
        dispose(dev)


def cmd_verify(args):
    dev, sess, _spc, _firmware, target = _session(args)
    try:
        return 0 if _report_verify(Pwrdb(sess), target) else 1
    finally:
        dispose(dev)


def cmd_state(args):
    dev, sess, _spc, _firmware, target = _session(args)
    try:
        got = bypass.read_state(Pwrdb(sess), target)
        secure_word = got.get(target.f_secure & ~3, 0xFFFFFFFF)
        secure = (secure_word >> (8 * (target.f_secure & 3))) & 0xFF
        gate = got.get(target.gate_flag, 0xFFFFFFFF)
        runtime = None
        if target.f_runtime is not None:
            runtime_word = got.get(target.f_runtime & ~3, 0xFFFFFFFF)
            runtime = (runtime_word >> (8 * (target.f_runtime & 3))) & 0xFF
        print("secure=%d gate=0x%08x bit14_clear=%s runtime=%s"
              % (secure, gate, not bool(gate & T.GATE_BIT), runtime))
        fields = [got.get(a) for a in target.perm_addrs]
        print("native table (state/counters, diagnostic only):")
        print("  " + " ".join("%d:%s" % (i, v) for i, v in enumerate(fields)))
        return 0
    finally:
        dispose(dev)


def cmd_reboot(args):
    dev, _sess, _spc, _firmware, _target = _session(args)
    try:
        ack = reboot(dev)
        print("RESET ack=%s" % ack)
        return 0 if ack else 1
    finally:
        dispose(dev)


def cmd_wait_boot(args):
    import time
    print("waiting %ds for the boot timer + permission reload ..." % args.seconds)
    time.sleep(args.seconds)
    dev, sess, _spc, _firmware, target = _session(args)
    try:
        return 0 if _report_verify(Pwrdb(sess), target) else 1
    finally:
        dispose(dev)


def cmd_probe(args):
    import time
    from .javaloader import JavaLoader, parse_probe_log

    if args.wait < 0 or args.tail < 0:
        raise RuntimeError("probe --wait must be >= 0 and --tail must be >= 0")
    dev, _sess, _spc, _firmware, _target = _session(
        args, reset=True, allow_experimental=True,
        target_override=getattr(args, "target", None))
    dispose(dev)
    loader = None
    dev = None
    try:
        dev = open_dev(getattr(args, "pid", None), reset=True)
        loader = JavaLoader.open_with_retries(dev)
        if args.no_install:
            from pathlib import Path
            verified = loader._verify_module(Path(args.cod).stem)
        if not args.no_install:
            if not args.yes:
                raise SystemExit("probe installs ProbeSuite.cod; pass --yes to confirm")
            size, code, response, verified = loader.install(args.cod)
            print("installed ProbeSuite.cod (%d bytes, commit=0x%02x verified=%s response=%s)"
                  % (size, code, verified, response.hex()))
            if verified is False:
                raise RuntimeError("ProbeSuite is missing from the module directory")
        if args.no_log:
            print("module verification=%s; open ProbeSuite and choose Run checks" % verified)
            return 0 if verified else 1
        print("Open ProbeSuite on the device; collecting results in %ds ..." % args.wait,
              flush=True)
        time.sleep(args.wait)
        results, summary = parse_probe_log(loader.eventlog(args.tail))
        results = results[-18:]
        for item in results:
            print("%-4s %-16s %8s  %s" % (item["status"], item["name"],
                                          item["elapsed"], item["detail"]))
        ok = (summary and summary["status"] == "PASS"
              and summary["count"] == "18/18" and len(results) == 18
              and all(item["status"] == "PASS" for item in results))
        if summary:
            print("SUITE %s %s" % (summary["status"], summary["count"]))
        else:
            print("SUITE INCOMPLETE")
        return 0 if ok else 1
    finally:
        if loader is not None:
            loader.close()
        if dev is not None:
            dispose(dev)


def cmd_peek(args):
    dev, sess, _spc, _firmware, target = _session(args)
    try:
        addrs = [int(a, 0) for a in args.addr.split(",")]
        got = peek32(Pwrdb(sess), addrs)
        for a in addrs:
            print("  %08x = %s" % (a, "%08x" % got[a] if a in got else "??"))
        return 0
    finally:
        dispose(dev)


def cmd_poke(args):
    if not args.yes:
        raise SystemExit("poke writes device memory; pass --yes to confirm")
    dev, sess, _spc, _firmware, target = _session(args)
    try:
        addr, value = int(args.addr, 0), int(args.value, 0)
        run_script(Pwrdb(sess), [rec_routing(), rec_poke32(addr, value), rec_done()])
        print("poked %08x=%08x" % (addr, value))
        return 0
    finally:
        dispose(dev)


def cmd_put(args):
    dev, sess, _spc, _firmware, target = _session(args)
    try:
        from pathlib import Path
        FsDiag(sess).put(args.path, Path(args.file).read_bytes())
        print("put %s" % args.path)
        return 0
    finally:
        dispose(dev)


def cmd_get(args):
    dev, sess, _spc, _firmware, target = _session(args)
    try:
        from pathlib import Path
        data = FsDiag(sess).get(args.path)
        Path(args.file).write_bytes(data)
        print("get %s -> %s (%d bytes)" % (args.path, args.file, len(data)))
        return 0
    finally:
        dispose(dev)


def _window(text):
    try:
        start_text, length_text = text.split(":", 1)
        start, length = int(start_text, 0), int(length_text, 0)
        if start & 3 or length <= 0 or length & 3:
            raise ValueError
        return start, length
    except ValueError:
        raise argparse.ArgumentTypeError("window must be aligned START:LENGTH") from None


def _image(text):
    from pathlib import Path
    try:
        name, base_text = text.rsplit(":", 1)
        return Path(name), int(base_text, 0)
    except ValueError:
        raise argparse.ArgumentTypeError("image must be FILE:BASE") from None


def main(argv=None):
    ap = argparse.ArgumentParser(prog="bb9900", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--pid", type=lambda t: int(t, 0), default=None)
    ap.add_argument("--spc", default="000000", help="service programming code")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("unlock", help="deploy persistence + verify readback")
    p.add_argument("--delay", type=int, default=None,
                   help="override the target profile's phase-1 timer delay in ms")
    p.add_argument("--reboot", action="store_true", help="reboot only after verified readback")
    p.set_defaults(func=cmd_unlock)

    p = sub.add_parser("fingerprint", help="read firmware build id without memory access")
    p.set_defaults(func=cmd_fingerprint)

    p = sub.add_parser("derive", help="derive a layout from read-only code and RAM scans")
    p.add_argument("--window", action="append", type=_window,
                   help="aligned code START:LENGTH; repeatable (default 0x40000000:0x600000)")
    p.add_argument("--image", action="append", type=_image,
                   help="use an existing code dump FILE:BASE instead of reading USB")
    p.add_argument("--cache-window", type=_window, default=(0x47800000, 0x10000),
                   help="RAM window for cache structures (default 0x47800000:0x10000)")
    p.add_argument("--no-cache", action="store_true", help="skip cache structure scanning")
    p.add_argument("--mode", choices=("arm", "thumb"), default="arm")
    p.set_defaults(func=cmd_derive)
    p.set_defaults(window=None)

    p = sub.add_parser("auto", help="derive, validate, and register a profile (writes/reboots)")
    p.add_argument("--window", action="append", type=_window,
                   help="aligned code START:LENGTH; repeatable")
    p.add_argument("--image", action="append", type=_image,
                   help="use an existing code dump FILE:BASE instead of reading USB")
    p.add_argument("--cache-window", type=_window, default=(0x47800000, 0x10000))
    p.add_argument("--no-cache", action="store_true")
    p.add_argument("--mode", choices=("arm", "thumb"), default="arm")
    p.add_argument("--profile", help="use a builtin APP profile instead of deriving")
    p.add_argument("--yes", action="store_true", help="confirm writes and reboot")
    p.add_argument("--max-attempts", type=int, default=1)
    p.add_argument("--phase2", type=int, default=1000, help="bit14 clear window in ms")
    p.add_argument("--profile-output", default=".bb9900/profiles.json")
    p.add_argument("--cod", default="probes/dist/ProbeSuite2.cod")
    p.add_argument("--no-install", action="store_true")
    p.add_argument("--no-log", action="store_true")
    p.add_argument("--probe-wait", type=int, default=15)
    p.add_argument("--probe-tail", type=int, default=100)
    p.add_argument("--probe-result", choices=("PASS", "FAIL"),
                   help="manual ProbeSuite result after opening the app")
    p.set_defaults(func=cmd_auto)
    p.set_defaults(window=None)

    p = sub.add_parser("persist", help="write the two-phase boot script only")
    p.add_argument("--delay", type=int, default=None,
                   help="override the target profile's phase-1 timer delay in ms")
    p.set_defaults(func=cmd_persist)

    p = sub.add_parser("unpersist", help="disable persistence (no-op boot script)")
    p.set_defaults(func=cmd_unpersist)

    p = sub.add_parser("refresh", help="clear stale negative cache (run before new installs)")
    p.set_defaults(func=cmd_refresh)

    p = sub.add_parser("verify", help="read back the gate state")
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser("state", help="diagnostic: gates + 26 native table fields")
    p.set_defaults(func=cmd_state)

    p = sub.add_parser("reboot", help="reboot the device (muxer op3)")
    p.set_defaults(func=cmd_reboot)

    p = sub.add_parser("wait-boot", help="wait then verify (after a reboot)")
    p.add_argument("--seconds", type=int, default=180,
                   help="wait for both boot phases (default 180s; phase 2 ~156s)")
    p.set_defaults(func=cmd_wait_boot)

    p = sub.add_parser("probe", help="install/run ProbeSuite and summarize all checks")
    p.add_argument("--cod", default="probes/dist/ProbeSuite.cod")
    p.add_argument("--yes", action="store_true", help="confirm COD installation")
    p.add_argument("--no-install", action="store_true", help="use the already installed suite")
    p.add_argument("--wait", type=int, default=15, help="seconds to wait before reading logs")
    p.add_argument("--tail", type=int, default=400, help="eventlog entries to scan")
    p.add_argument("--no-log", action="store_true", help="stop after module-directory verification")
    p.set_defaults(func=cmd_probe)

    p = sub.add_parser("peek", help="read u32 addresses (comma-separated)")
    p.add_argument("--addr", required=True)
    p.set_defaults(func=cmd_peek)

    p = sub.add_parser("poke", help="write a u32 address (destructive)")
    p.add_argument("--addr", required=True)
    p.add_argument("--value", required=True)
    p.add_argument("--yes", action="store_true")
    p.set_defaults(func=cmd_poke)

    p = sub.add_parser("put", help="write a local file to device path")
    p.add_argument("--path", required=True)
    p.add_argument("--file", required=True)
    p.set_defaults(func=cmd_put)

    p = sub.add_parser("get", help="read a device file to local path")
    p.add_argument("--path", required=True)
    p.add_argument("--file", required=True)
    p.set_defaults(func=cmd_get)

    args = ap.parse_args(argv)
    try:
        return args.func(args)
    except RuntimeError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
