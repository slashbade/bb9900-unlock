"""Bounded automatic profile experiments with rollback and probe validation."""

from dataclasses import replace

from . import bypass, experiment, profiles
from .fsdiag import FsDiag
from .pwrdb import Pwrdb
from .transport import dispose, reboot

DEFAULT_DELAYS = (40000, 60000, 90000, 120000)


class AutoUnlock:
    def __init__(self, dev, sess, firmware, target, evidence, probe_runner,
                 profile_path=profiles.DEFAULT_PATH, delays=DEFAULT_DELAYS,
                 max_attempts=1, wait_seconds=180, probe_wait=15,
                 reboot_func=reboot, sleep_func=None, session_factory=None):
        if max_attempts < 1 or max_attempts > len(delays):
            raise ValueError("max_attempts must be between 1 and %d" % len(delays))
        self.dev = dev
        self.sess = sess
        self.firmware = firmware
        self.target = target
        self.evidence = dict(evidence)
        self.probe_runner = probe_runner
        self.profile_path = profile_path
        self.delays = delays[:max_attempts]
        self.wait_seconds = wait_seconds
        self.probe_wait = probe_wait
        self.reboot_func = reboot_func
        import time
        self.sleep_func = sleep_func or time.sleep
        self.session_factory = session_factory or (
            lambda: (self.dev, self.sess, None, None, None))

    def _reconnect(self):
        dispose(self.dev)
        last_error = None
        for _attempt in range(10):
            try:
                self.dev, self.sess, _spc, _firmware, _target = self.session_factory()
                return
            except Exception as exc:
                last_error = exc
                self.sleep_func(1.0)
        raise RuntimeError("could not reconnect after reboot: %s" % last_error)

    def run(self):
        pwrdb = Pwrdb(self.sess)
        fs = FsDiag(self.sess)
        baseline = experiment.read_baseline(pwrdb, self.target)
        experiment.verify_noop_write(pwrdb, self.target, baseline)
        backup = experiment.backup_startup(fs)
        last_error = None
        for delay in self.delays:
            try:
                blob = bypass.deploy_persistence(fs, delay, target=self.target)
                if fs.get(bypass.T.STARTUP_PATH) != blob:
                    raise RuntimeError("startup readback mismatch")
                self.reboot_func(self.dev)
                dispose(self.dev)
                self.sleep_func(self.wait_seconds)
                self._reconnect()
                pwrdb = Pwrdb(self.sess)
                ok, detail = bypass.verify(pwrdb, self.target)
                if not ok:
                    raise RuntimeError("unlock state is incomplete: %s" % detail)
                probe = self.probe_runner(self.target)
                if probe.get("status") != "PASS" or probe.get("count") != "18/18":
                    raise RuntimeError("ProbeSuite did not pass: %s" % probe)
                profile = replace(self.target, validated=True,
                                  boot_delay_ms=delay)
                evidence = dict(self.evidence)
                evidence["probe"] = probe
                profiles.save_validated_profile(profile, evidence, self.profile_path)
                return profile, evidence
            except Exception as exc:
                last_error = exc
                self._reconnect()
                pwrdb = Pwrdb(self.sess)
                fs = FsDiag(self.sess)
                experiment.rollback(fs, pwrdb, self.target, backup, baseline)
        raise RuntimeError("automatic validation failed after %d attempt(s): %s"
                           % (len(self.delays), last_error))
