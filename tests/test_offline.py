"""Offline tests (no device): protocol, firmware, records, and CLI safety.

Run: python3 -m unittest discover -s tests
"""

import contextlib
import io
import shutil
import struct
import unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from bb9900 import __main__ as cli
from bb9900 import autodetect as auto
from bb9900 import bypass, targets as T, transport
from bb9900.diag import crc16, hdlc_decode, hdlc_encode, parse_build_id
from bb9900.pwrdb import (parse_logs, rec_done, rec_poke32, rec_poke32_mask,
                          rec_routing, rec_timer)


class TestRecords(unittest.TestCase):
    def test_routing(self):
        self.assertEqual(rec_routing(2, 1), bytes.fromhex("01000c000200000001000000"))

    def test_poke32(self):
        self.assertEqual(rec_poke32(0x478003E8, 1),
                         struct.pack("<HHII", 0x156, 12, 0x478003E8, 1))

    def test_mask(self):
        r = rec_poke32_mask(T.GATE_FLAG, 0, T.GATE_BIT)
        cmd, ln, addr, s, c = struct.unpack("<HHIII", r)
        self.assertEqual((cmd, ln, addr, s, c), (0x15A, 16, T.GATE_FLAG, 0, 0x4000))

    def test_timer_ms(self):
        r = rec_timer(500, idx=7)
        cmd, ln, delay, idx, d2, bb = struct.unpack("<HHIHBB", r)
        self.assertEqual((cmd, ln, delay, idx, d2, bb), (4, 12, 500, 7, 0, 0))

    def test_phase_record_count(self):
        self.assertEqual(len(bypass.phase1_records()), 3)
        self.assertEqual(len(bypass.phase2_records()), 1)

    def test_oneshot_structure(self):
        blob = bypass.oneshot_script()
        self.assertEqual(len(blob), 114)
        off, cmds = 0, []
        while off + 4 <= len(blob):
            cmd, ln = struct.unpack_from("<HH", blob, off)
            cmds.append(cmd)
            off += ln
        self.assertEqual(off, len(blob))
        self.assertEqual(cmds, [1, 4, 1, 0x154, 0x154, 0x15A, 4, 1, 0x15A, 7])
        delay, idx = struct.unpack_from("<IH", blob, 16)
        self.assertEqual((delay, idx), (40000, 7))
        # phase-2 timer record starts at 70; delay/idx fields at 70+4=74
        delay2, idx2 = struct.unpack_from("<IH", blob, 74)
        self.assertEqual((delay2, idx2), (90000, 8))

    def test_phase1_clears_bit14_phase2_sets(self):
        p1 = bypass.phase1_records()[-1]
        cmd, ln, addr, s, c = struct.unpack("<HHIII", p1)
        self.assertEqual((cmd, addr, s, c), (0x15A, T.GATE_FLAG, 0, T.GATE_BIT))
        p2 = bypass.phase2_records()[0]
        cmd, ln, addr, s, c = struct.unpack("<HHIII", p2)
        self.assertEqual((cmd, addr, s, c), (0x15A, T.GATE_FLAG, T.GATE_BIT, T.GATE_BIT))

    def test_second_profile_uses_its_own_addresses(self):
        target = T.PROFILE_7_1_0_284
        p1 = bypass.phase1_records(target)
        self.assertEqual(len(p1), 3)
        self.assertEqual(struct.unpack_from("<I", p1[0], 4)[0], 0x47800438)
        self.assertEqual(struct.unpack_from("<I", p1[1], 4)[0], 0x47800441)
        self.assertEqual(struct.unpack_from("<I", p1[2], 4)[0], 0x479F0BB4)
        self.assertEqual(len(bypass.phase2_records(target)), 1)
        self.assertEqual(target.cmm_ctx, 0x478046B4)
        self.assertEqual(target.runtime_value, 1)
        self.assertEqual(target.boot_delay2_ms, 1000)
        self.assertEqual(len(bypass.oneshot_script(target=target)), 114)

    def test_disable_noop(self):
        blob = rec_routing() + rec_done()
        self.assertEqual(len(blob), 16)


class TestFirmware(unittest.TestCase):
    def setUp(self):
        self._profile_path = mock.patch(
            "bb9900.profiles.DEFAULT_PATH", Path(".test-no-profile/profiles.json"))
        self._profile_path.start()

    def tearDown(self):
        self._profile_path.stop()

    BUILD_7_1_0_284 = bytes.fromhex(
        "7c02000000605820800000004d37363330412d414142514d4e5a4d2d312e322e363030"
        "3130544d50204f535f352e312e302e323330204150505f372e312e302e3238340000")

    def test_parse_build_id(self):
        info = parse_build_id(self.BUILD_7_1_0_284)
        self.assertEqual(info["app_version"], "7.1.0.284")
        self.assertEqual(info["os_version"], "5.1.0.230")
        self.assertIn("APP_7.1.0.284", info["build"])
        self.assertTrue(T.firmware_known(info))
        self.assertTrue(T.firmware_supported(info))
        self.assertIs(T.profile_for_firmware(info), T.PROFILE_7_1_0_284)

    def test_supported_firmware(self):
        self.assertTrue(T.firmware_supported(
            {"app_version": T.SUPPORTED_APP_VERSION}))

    def test_missing_app_version(self):
        with self.assertRaisesRegex(RuntimeError, "no APP firmware version"):
            parse_build_id(b"\x7cno firmware tag")


class TestAutodetect(unittest.TestCase):
    NEW_SECURE = bytes.fromhex(
        "c00300e3800744e3000090e5ad01d0e51eff2fe1")
    OLD_SECURE = bytes.fromhex(
        "8c2f0fe304d04de29f2744e3f30608e3010040e3001092e500108de5000082e5"
        "480300e3800744e3000090e57030d0e5000053e37800d0050100a013001082e5"
        "04d08de21eff2fe1")
    ADD_SECURE = bytes.fromhex(
        "c00300e3800744e3000090e5010980e27c02d0e5000050e34700000a14009de5")
    NEW_GATE = bytes.fromhex(
        "981300e308402de9801744e30d00a0e1001091e5010050e10400003a001000e3"
        "801744e3001091e5010050e10100009af40d00e3385800ebb40b04e3800744e3"
        "000090e5f41190e55117e0e7000051e3f0119015d110e017000051130100000a08"
        "40bde8ae2101ea")

    def memory(self):
        return {
            0x47800348: 0x47800350,
            0x478003C0: 0x478003C8,
            0x47800574: 0x00000101,
            0x47804BB4: 0x479F09C0,
            0x479F0BB4: 0x01A04000,
        }

    def test_new_secure_pattern(self):
        values = self.memory()
        found = auto.find_secure_candidates(
            auto.CodeImage(0x401A4DF0, self.NEW_SECURE), values.get)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].address, 0x47800575)
        self.assertEqual(found[0].offset, 0x1AD)

    def test_secure_pattern_with_base_addition(self):
        values = self.memory()
        values[0x47804644] = 1
        found = auto.find_secure_candidates(
            auto.CodeImage(0x401A4188, self.ADD_SECURE), values.get)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].address, 0x47804644)

    def test_old_secure_pattern(self):
        values = self.memory()
        values[0x478003C0] = 1
        found = auto.find_secure_candidates(
            auto.CodeImage(0x401A4E40, self.OLD_SECURE), values.get)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].address, 0x478003C0)
        self.assertEqual(found[0].offset, 0x70)

    def test_verifier_chain_selects_underlying(self):
        base = 0x401A0000
        data = bytearray(0xC000)

        def put(address, raw):
            offset = address - base
            data[offset:offset + len(raw)] = raw

        put(0x401ABAFC, auto.CMM_VERIFY_PROLOGUE)
        put(0x401ABF7C, bytes.fromhex("97dbffeb"))
        put(0x401ABDF4, bytes.fromhex("080197e5"))
        put(0x401ABE04, bytes.fromhex("0c0197e5"))
        put(0x401A2DE0, bytes.fromhex(
            "8c2f0fe304d04de29f2744e3f30608e3010040e3001092e500108de5000082e5"
            "c00300e3800744e3000090e57030d0e5000053e37800d0050100a013001082e5"
            "04d08de21eff2fe1"))
        put(0x401A2E70, bytes.fromhex(
            "8ccf0fe308402de99fc744e300009ce500008de5ca0608e3010040e300008ce5"
            "d2ffffeb000050e30500001ac00300e3800744e3000090e57900d0e5000050e3"
            "0000000a0100a0e300109de500108ce50880bde8"))
        put(0x401A4DF0, self.NEW_SECURE)
        values = self.memory()
        values[0x47800438] = 0x00001201
        found = auto.find_verifier_secure_candidates(
            auto.CodeImage(base, bytes(data)), values.get)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].address, 0x47800438)
        self.assertEqual(found[0].code_address, 0x401A2E00)

    def test_runtime_getter_chain(self):
        base = 0x401A0000
        data = bytearray(0xC000)

        def put(address, raw):
            offset = address - base
            data[offset:offset + len(raw)] = raw

        put(0x401ABAFC, auto.CMM_VERIFY_PROLOGUE)
        put(0x401ABF7C, bytes.fromhex("97dbffeb"))
        put(0x401ABDF4, bytes.fromhex("080197e5"))
        put(0x401ABE04, bytes.fromhex("0c0197e5"))
        put(0x401A2DE0, bytes.fromhex(
            "8c2f0fe304d04de29f2744e3f30608e3010040e3001092e500108de5000082e5"
            "c00300e3800744e3000090e57030d0e5000053e37800d0050100a013001082e5"
            "04d08de21eff2fe1"))
        put(0x401A2E70, bytes.fromhex(
            "8ccf0fe308402de99fc744e300009ce500008de5ca0608e3010040e300008ce5"
            "d2ffffeb000050e30500001ac00300e3800744e3000090e57900d0e5000050e3"
            "0000000a0100a0e300109de500108ce50880bde8"))
        put(0x401A4DF0, self.NEW_SECURE)
        values = self.memory()
        values[0x47800438] = 0x00001201
        values[0x47800440] = 0x00000100
        found = auto.find_runtime_candidates(
            auto.CodeImage(base, bytes(data)), values.get, 0x401A2DE0)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].address, 0x47800441)

    def test_gate_pattern(self):
        found = auto.find_gate_candidates(
            auto.CodeImage(0x4019006C, self.NEW_GATE), self.memory().get)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].address, 0x479F0BB4)
        self.assertEqual(found[0].offset, 0x1F4)

    def test_byte_load_without_offset(self):
        insn = SimpleNamespace(mnemonic="ldrb", op_str="r0, [r0]")
        self.assertEqual(auto._byte_load(insn), ("r0", 0))

    def test_cache_structure(self):
        values = self.memory()
        values.update({0x478047B8: 0x2FFF, 0x478047BC: 0x40C53688,
                       0x478047C0: 0x40C47680, 0x40C53688: 0,
                       0x40C47680: 0})
        found = auto.find_cache_candidates(values.get, 0x478047B8, 4)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].context, 0x478046B4)


class TestDeviceSelection(unittest.TestCase):
    def test_find_uses_only_supported_pid(self):
        dev = object()
        with mock.patch.object(transport.usb.core, "find", return_value=dev) as find:
            self.assertIs(transport.find_device(), dev)
        find.assert_called_once_with(idVendor=transport.VID,
                                     idProduct=transport.SUPPORTED_PID)

    def test_find_does_not_fall_back_to_unknown_device(self):
        with mock.patch.object(transport.usb.core, "find", return_value=None) as find:
            self.assertIsNone(transport.find_device())
        find.assert_called_once()

    def test_explicit_unsupported_pid_is_rejected(self):
        with mock.patch.object(transport.usb.core, "find") as find:
            with self.assertRaisesRegex(RuntimeError, "unsupported USB PID"):
                transport.find_device(0x1234)
        find.assert_not_called()


class TestBypassVerify(unittest.TestCase):
    def verify(self, secure, gate, runtime=1):
        values = {T.F_SECURE: secure, T.GATE_FLAG: gate,
                  T.F_RUNTIME - 1: runtime << 8}
        with mock.patch.object(bypass, "peek32", return_value=values):
            return bypass.verify(mock.Mock())

    def test_final_state_is_safe(self):
        ok, _detail = self.verify(0, T.GATE_BIT)
        self.assertTrue(ok)

    def test_phase1_is_not_a_completed_unlock(self):
        ok, _detail = self.verify(0, 0)
        self.assertFalse(ok)

    def test_retail_state_is_not_unlocked(self):
        ok, _detail = self.verify(1, T.GATE_BIT)
        self.assertFalse(ok)

    def test_unaligned_secure_and_absent_runtime(self):
        target = replace(T.PROFILE_7_1_0_284, secure_offset=0x1AD,
                         runtime_offset=None, runtime_value=None)
        values = {target.f_secure & ~3: 0x00000001,
                  target.gate_flag: T.GATE_BIT}
        with mock.patch.object(bypass, "peek32", return_value=values):
            ok, detail = bypass.verify(mock.Mock(), target)
        self.assertTrue(ok)
        self.assertIsNone(detail["runtime_byte"])


class TestCliSafety(unittest.TestCase):
    def setUp(self):
        self._profile_path = mock.patch(
            "bb9900.profiles.DEFAULT_PATH", Path(".test-no-profile/profiles.json"))
        self._profile_path.start()

    def tearDown(self):
        self._profile_path.stop()

    def test_unsupported_firmware_is_rejected_and_disposed(self):
        dev, sess = mock.Mock(), mock.Mock()
        sess.spc.return_value = b"\x41\x01"
        sess.firmware.return_value = {"app_version": "7.1.0.999"}
        args = SimpleNamespace(pid=None, spc="000000")
        with mock.patch.object(cli, "open_dev", return_value=dev), \
                mock.patch.object(cli.DmSession, "open", return_value=sess), \
                mock.patch.object(cli, "dispose") as dispose:
            with self.assertRaisesRegex(RuntimeError, "unsupported firmware"):
                cli._session(args)
        dispose.assert_called_once_with(dev)

    def test_experimental_firmware_requires_opt_in(self):
        dev, sess = mock.Mock(), mock.Mock()
        sess.spc.return_value = b"\x41\x01"
        sess.firmware.return_value = {"app_version": "7.1.0.284"}
        args = SimpleNamespace(pid=None, spc="000000")
        with mock.patch.dict(T.PROFILES, {
                "7.1.0.284": replace(T.PROFILE_7_1_0_284, validated=False)}):
            with mock.patch.object(cli, "open_dev", return_value=dev), \
                    mock.patch.object(cli.DmSession, "open", return_value=sess), \
                    mock.patch.object(cli, "dispose") as dispose:
                with self.assertRaisesRegex(RuntimeError, "experimental"):
                    cli._session(args)
        dispose.assert_called_once_with(dev)

    def test_removed_unsafe_modes_do_not_open_usb(self):
        with mock.patch.object(cli, "open_dev") as open_dev:
            for argv in (["gates"], ["unlock", "--no-persist"]):
                with self.subTest(argv=argv), contextlib.redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit):
                        cli.main(argv)
        open_dev.assert_not_called()

    def unlock_args(self):
        return SimpleNamespace(pid=None, spc="000000",
                               delay=bypass.BOOT_DELAY_MS, reboot=True)

    def test_unlock_suppresses_reboot_on_readback_mismatch(self):
        dev, sess, fs = mock.Mock(), mock.Mock(), mock.Mock()
        sess.chan = 4
        fs.get.return_value = b"different"
        firmware = {"app_version": T.SUPPORTED_APP_VERSION}
        with mock.patch.object(cli, "_session", return_value=(dev, sess, b"", firmware, T.DEFAULT_PROFILE)), \
                mock.patch.object(cli.bypass, "deploy_persistence", return_value=b"blob"), \
                mock.patch.object(cli, "FsDiag", return_value=fs), \
                mock.patch.object(cli, "Pwrdb") as pwrdb, \
                mock.patch.object(cli, "reboot") as reboot, \
                mock.patch.object(cli, "dispose"), \
                contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.cmd_unlock(self.unlock_args()), 1)
        reboot.assert_not_called()
        pwrdb.assert_not_called()

    def test_unlock_reboots_only_after_matching_readback(self):
        dev, sess, fs = mock.Mock(), mock.Mock(), mock.Mock()
        sess.chan = 4
        fs.get.return_value = b"blob"
        firmware = {"app_version": T.SUPPORTED_APP_VERSION}
        with mock.patch.object(cli, "_session", return_value=(dev, sess, b"", firmware, T.DEFAULT_PROFILE)), \
                mock.patch.object(cli.bypass, "deploy_persistence", return_value=b"blob"), \
                mock.patch.object(cli, "FsDiag", return_value=fs), \
                mock.patch.object(cli, "Pwrdb") as pwrdb, \
                mock.patch.object(cli, "reboot", return_value=True) as reboot, \
                mock.patch.object(cli, "dispose"):
            self.assertEqual(cli.cmd_unlock(self.unlock_args()), 0)
        reboot.assert_called_once_with(dev)
        pwrdb.assert_not_called()


class TestProfiles(unittest.TestCase):
    def setUp(self):
        self.path = Path(".test-profiles/profiles.json")

    def tearDown(self):
        shutil.rmtree(self.path.parent, ignore_errors=True)

    def test_profile_roundtrip(self):
        from bb9900 import profiles
        profile = replace(T.DEFAULT_PROFILE, validated=True)
        evidence = {"probe": {"status": "PASS", "count": "18/18"}}
        profiles.save_validated_profile(profile, evidence, self.path)
        loaded = profiles.validated_profile(profile.app_version, self.path)
        self.assertEqual(loaded, profile)
        self.assertIsNone(profiles.validated_profile("9.9.9.9", self.path))

    def test_unvalidated_profile_cannot_be_saved(self):
        from bb9900 import profiles
        with self.assertRaisesRegex(ValueError, "must pass device validation"):
            profiles.save_validated_profile(
                replace(T.DEFAULT_PROFILE, validated=False),
                {"probe": {"status": "PASS", "count": "18/18"}}, self.path)

    def test_incomplete_probe_cannot_be_saved(self):
        from bb9900 import profiles
        with self.assertRaisesRegex(ValueError, "complete ProbeSuite PASS"):
            profiles.save_validated_profile(
                replace(T.DEFAULT_PROFILE, validated=True),
                {"probe": {"status": "FAIL", "count": "17/18"}}, self.path)

    def test_loaded_profile_requires_probe_pass(self):
        from bb9900 import profiles
        profile = replace(T.DEFAULT_PROFILE, validated=True)
        profiles.save_validated_profile(profile,
                                        {"probe": {"status": "PASS", "count": "18/18"}},
                                        self.path)
        payload = __import__("json").loads(self.path.read_text())
        payload["evidence"]["probe"]["status"] = "FAIL"
        self.path.write_text(__import__("json").dumps(payload))
        with self.assertRaisesRegex(RuntimeError, "lacks a complete ProbeSuite PASS"):
            profiles.validated_profile(profile.app_version, self.path)


class TestAutoUnlock(unittest.TestCase):
    def setUp(self):
        from bb9900.auto import AutoUnlock
        self.AutoUnlock = AutoUnlock
        self.dev = mock.Mock()
        self.sess = mock.Mock()
        self.target = replace(T.DEFAULT_PROFILE, validated=False)
        self.fs = mock.Mock()
        self.blob = b"boot-script"
        self.fs.get.return_value = self.blob

    def test_success_registers_profile(self):
        from bb9900.auto import AutoUnlock
        save = mock.Mock()
        with mock.patch("bb9900.auto.experiment.read_baseline", return_value={"ctx": self.target.ctx}), \
                mock.patch("bb9900.auto.experiment.verify_noop_write", return_value=True), \
                mock.patch("bb9900.auto.experiment.backup_startup", return_value={"exists": True, "data": b"original"}), \
                mock.patch("bb9900.auto.experiment.rollback") as rollback, \
                mock.patch("bb9900.auto.FsDiag", return_value=self.fs), \
                mock.patch("bb9900.auto.Pwrdb"), \
                mock.patch("bb9900.auto.bypass.deploy_persistence", return_value=self.blob), \
                mock.patch("bb9900.auto.bypass.verify", return_value=(True, {})), \
                mock.patch("bb9900.auto.profiles.save_validated_profile", save):
            experiment = AutoUnlock(
                self.dev, self.sess, {"app_version": "7.1.4.74"}, self.target, {},
                lambda _target: {"status": "PASS", "count": "18/18"},
                profile_path=Path(".test-auto/profiles.json"),
                reboot_func=mock.Mock(), sleep_func=mock.Mock())
            profile, evidence = experiment.run()
        self.assertTrue(profile.validated)
        self.assertEqual(profile.boot_delay_ms, 40000)
        self.assertEqual(evidence["probe"]["count"], "18/18")
        rollback.assert_not_called()
        save.assert_called_once()

    def test_reconnects_after_reboot(self):
        from bb9900.auto import AutoUnlock
        new_dev, new_sess = mock.Mock(), mock.Mock()
        factory = mock.Mock(return_value=(new_dev, new_sess, None, None, None))
        with mock.patch("bb9900.auto.experiment.read_baseline", return_value={"ctx": self.target.ctx}), \
                mock.patch("bb9900.auto.experiment.verify_noop_write", return_value=True), \
                mock.patch("bb9900.auto.experiment.backup_startup", return_value={"exists": True, "data": b"original"}), \
                mock.patch("bb9900.auto.experiment.rollback"), \
                mock.patch("bb9900.auto.FsDiag", return_value=self.fs), \
                mock.patch("bb9900.auto.Pwrdb") as pwrdb, \
                mock.patch("bb9900.auto.bypass.deploy_persistence", return_value=self.blob), \
                mock.patch("bb9900.auto.bypass.verify", return_value=(True, {})), \
                mock.patch("bb9900.auto.profiles.save_validated_profile"), \
                mock.patch("bb9900.auto.dispose") as dispose:
            experiment = AutoUnlock(
                self.dev, self.sess, {"app_version": "7.1.4.74"}, self.target, {},
                lambda _target: {"status": "PASS", "count": "18/18"},
                session_factory=factory, reboot_func=mock.Mock(), sleep_func=mock.Mock())
            experiment.run()
        factory.assert_called_once_with()
        dispose.assert_called_with(self.dev)
        pwrdb.assert_called_with(new_sess)

    def test_failure_rolls_back_without_registering(self):
        from bb9900.auto import AutoUnlock
        save = mock.Mock()
        with mock.patch("bb9900.auto.experiment.read_baseline", return_value={"ctx": self.target.ctx}), \
                mock.patch("bb9900.auto.experiment.verify_noop_write", return_value=True), \
                mock.patch("bb9900.auto.experiment.backup_startup", return_value={"exists": True, "data": b"original"}), \
                mock.patch("bb9900.auto.experiment.rollback") as rollback, \
                mock.patch("bb9900.auto.FsDiag", return_value=self.fs), \
                mock.patch("bb9900.auto.Pwrdb"), \
                mock.patch("bb9900.auto.bypass.deploy_persistence", return_value=self.blob), \
                mock.patch("bb9900.auto.bypass.verify", return_value=(False, {})), \
                mock.patch("bb9900.auto.profiles.save_validated_profile", save):
            experiment = AutoUnlock(
                self.dev, self.sess, {"app_version": "7.1.4.74"}, self.target, {},
                mock.Mock(), reboot_func=mock.Mock(), sleep_func=mock.Mock())
            with self.assertRaisesRegex(RuntimeError, "automatic validation failed"):
                experiment.run()
        rollback.assert_called_once()
        save.assert_not_called()

    def test_probe_failure_can_retry_next_delay(self):
        from bb9900.auto import AutoUnlock
        with mock.patch("bb9900.auto.experiment.read_baseline", return_value={"ctx": self.target.ctx}), \
                mock.patch("bb9900.auto.experiment.verify_noop_write", return_value=True), \
                mock.patch("bb9900.auto.experiment.backup_startup", return_value={"exists": True, "data": b"original"}), \
                mock.patch("bb9900.auto.experiment.rollback") as rollback, \
                mock.patch("bb9900.auto.FsDiag", return_value=self.fs), \
                mock.patch("bb9900.auto.Pwrdb"), \
                mock.patch("bb9900.auto.bypass.deploy_persistence", return_value=self.blob), \
                mock.patch("bb9900.auto.bypass.verify", return_value=(True, {})), \
                mock.patch("bb9900.auto.profiles.save_validated_profile") as save:
            probe = mock.Mock(side_effect=[{"status": "FAIL", "count": "0/18"},
                                           {"status": "PASS", "count": "18/18"}])
            experiment = AutoUnlock(
                self.dev, self.sess, {"app_version": "7.1.4.74"}, self.target, {}, probe,
                max_attempts=2, reboot_func=mock.Mock(), sleep_func=mock.Mock())
            profile, _evidence = experiment.run()
        self.assertEqual(profile.boot_delay_ms, 60000)
        self.assertEqual(probe.call_count, 2)
        rollback.assert_called_once()
        save.assert_called_once()


class FakeUsb:
    def __init__(self, chunks=()):
        self.chunks = list(chunks)
        self.writes = []

    def read(self, *_args, **_kwargs):
        import usb.core
        if not self.chunks:
            raise usb.core.USBTimeoutError("timeout")
        return self.chunks.pop(0)

    def write(self, *_args, **_kwargs):
        self.writes.append((_args, _kwargs))


class TestMuxReader(unittest.TestCase):
    def test_fragmented_and_concatenated_frames(self):
        from bb9900.javaloader import MuxReader
        from bb9900.transport import data_packet, muxer_frame
        first = data_packet(6, b"abc")
        second = data_packet(6, b"defg")
        handshake = muxer_frame(0, 0x13)
        stream = handshake + first + second
        dev = FakeUsb([stream[:3], stream[3:11], stream[11:]])
        reader = MuxReader(dev)
        self.assertEqual(reader.next_raw(0.01), first)
        self.assertEqual(reader.next_raw(0.01), second)
        self.assertIsNone(reader.next_raw(0.01))

    def test_invalid_frame_size(self):
        from bb9900.javaloader import MuxReader
        reader = MuxReader(FakeUsb([b"\x06\x00\x01\x00"]))
        with self.assertRaisesRegex(RuntimeError, "invalid muxer frame size"):
            reader.next_raw(0.01)


class TestLoaderResponse(unittest.TestCase):
    def loader(self, chunks):
        from bb9900.javaloader import JavaLoader
        return JavaLoader(FakeUsb(chunks), 6)

    def test_response_payload_and_channel_filter(self):
        from bb9900.javaloader import _jlcmd
        from bb9900.transport import data_packet
        wrong = _jlcmd(5, 0x64, 0, 0)
        ack = _jlcmd(6, 0x64, 0, 2)
        payload = data_packet(6, b"\x22\xad")
        loader = self.loader([wrong + ack + payload])
        self.assertEqual(loader._response((0x64,), timeout=0.1), b"\x22\xad")
        self.assertEqual(loader.last_response, 0x64)

    def test_unexpected_response_is_rejected(self):
        from bb9900.javaloader import _jlcmd
        loader = self.loader([_jlcmd(6, 0x71, 0, 0)])
        with self.assertRaisesRegex(RuntimeError, "unexpected JavaLoader response"):
            loader._response((0x64,), timeout=0.1)

    def test_truncated_payload_is_rejected(self):
        from bb9900.javaloader import _jlcmd
        from bb9900.transport import data_packet
        loader = self.loader([_jlcmd(6, 0x64, 0, 4) + data_packet(6, b"\x01\x02")])
        with self.assertRaisesRegex(RuntimeError, "truncated JavaLoader payload"):
            loader._response((0x64,), timeout=0.01)


class TestInstallerRetries(unittest.TestCase):
    COD = b"\xde\xc0\xff\xffDATA"

    def test_open_retries(self):
        from bb9900.javaloader import JavaLoader
        with mock.patch("bb9900.javaloader.time.sleep", lambda _seconds: None), \
                mock.patch("bb9900.javaloader.JavaLoader.open",
                           side_effect=[RuntimeError("timeout"), "ready"]) as open_mock:
            self.assertEqual(JavaLoader.open_with_retries(FakeUsb(), attempts=2), "ready")
        self.assertEqual(open_mock.call_count, 2)

    def test_retry_reopens_and_shrinks_chunks(self):
        from bb9900.javaloader import JavaLoader
        loader = JavaLoader(FakeUsb(), 6)
        loader._install_once = mock.Mock(
            side_effect=[RuntimeError("timeout"), (0x64, b"", True)])
        loader._reopen = mock.Mock()
        with mock.patch("pathlib.Path.read_bytes", return_value=self.COD):
            size, code, _response, verified = loader.install("ProbeSuite2.cod")
        self.assertEqual(size, len(self.COD))
        self.assertEqual(code, 0x64)
        self.assertTrue(verified)
        self.assertEqual(loader._install_once.call_count, 2)
        loader._reopen.assert_called_once_with()
        self.assertEqual(loader.chunk_size, 0x200)

    def test_commit_failure_is_not_blindly_retried(self):
        from bb9900.javaloader import JavaLoader
        loader = JavaLoader(FakeUsb(), 6)
        loader.commit_attempted = True
        loader._install_once = mock.Mock(side_effect=RuntimeError("save timeout"))
        loader._verify_module = mock.Mock(return_value=False)
        loader._reopen = mock.Mock()
        with mock.patch("pathlib.Path.read_bytes", return_value=self.COD):
            with self.assertRaisesRegex(RuntimeError, "could not be verified"):
                loader.install("ProbeSuite2.cod")
        self.assertEqual(loader._install_once.call_count, 1)
        loader._reopen.assert_not_called()

    def test_commit_failure_can_be_verified_from_directory(self):
        from bb9900.javaloader import JavaLoader
        loader = JavaLoader(FakeUsb(), 6)
        loader.commit_attempted = True
        loader._install_once = mock.Mock(side_effect=RuntimeError("save timeout"))
        loader._verify_module = mock.Mock(return_value=True)
        with mock.patch("pathlib.Path.read_bytes", return_value=self.COD):
            _size, _code, _response, verified = loader.install("ProbeSuite2.cod")
        self.assertTrue(verified)
        self.assertEqual(loader._install_once.call_count, 1)


class TestProbeLog(unittest.TestCase):
    def test_parse_only_structured_probe_records(self):
        from bb9900.javaloader import parse_probe_log
        lines = ["unrelated device log",
                 "prefix PROBE|PASS|RRI51|1ms|verify=true",
                 "PROBE|FAIL|RRT.FS|2ms|ControlledAccessException",
                 "SUITE|FAIL|1/2"]
        results, summary = parse_probe_log(lines)
        self.assertEqual(len(results), 2)
        self.assertEqual(results[0]["name"], "RRI51")
        self.assertEqual(results[0]["elapsed"], "1ms")
        self.assertEqual(results[1]["status"], "FAIL")
        self.assertEqual(summary, {"status": "FAIL", "count": "1/2"})


class TestHdlc(unittest.TestCase):
    def test_roundtrip(self):
        payload = bytes([0x4B, 0x46, 0x01, 0x10]) + b"\x7e\x7d\x00\xff"
        frames = hdlc_decode(hdlc_encode(payload))
        self.assertEqual(len(frames), 1)
        body, ok = frames[0]
        self.assertEqual(body, payload)
        self.assertTrue(ok)

    def test_crc_known(self):
        # DIAG FCS: reflected poly 0x8408 (=0x1021), init/xorout 0xFFFF.
        # Regression anchor for "123456789" (not the CRC-16/ARC check value).
        self.assertEqual(crc16(b"123456789"), 0x906E)


class TestLogs(unittest.TestCase):
    def test_parse_peek(self):
        rec = struct.pack("<HHIII", 0x152, 20, 0x1234, 0x478003E8, 0) + struct.pack("<I", 1)
        body = bytes.fromhex("4b460310") + struct.pack("<I", 0) + struct.pack("<H", len(rec)) + rec
        logs, status = parse_logs(body)
        self.assertEqual(status, 0)
        self.assertEqual(logs[0]["addr"], 0x478003E8)
        self.assertEqual(logs[0]["value"], 1)


if __name__ == "__main__":
    unittest.main()
