# lit test format used by the site config that run.py generates.
# Each test gets a private exec dir <exec_root>/<path>.dir: the cwd of its RUN
# lines and the parent of its %t files, so nothing is shared between tests.
# The directory is removed when the test passes without a difflink mismatch,
# and otherwise loses its files over 32 MiB (the aarch64 thunk tests leave
# 100-400 MiB each unless their last RUN line runs): the exec root is on tmpfs.
import os
import shutil
import threading

import lit.formats
import lit.Test


class PrivateDirShTest(lit.formats.ShTest):
    skip = None  # per worker process: names in skip_file

    def __init__(self, difflink_log, skip_file, keep):
        super().__init__()
        self.difflink_log = difflink_log  # diff mode: difflink's log directory
        self.skip_file = skip_file  # reference/fail.txt: not compared
        self.keep = keep  # keep the directory of every test

    def execute(self, test, lit_config):
        suite_path = test.suite.getExecPath(test.path_in_suite)
        private = suite_path + ".dir"
        name = "/".join(test.path_in_suite)
        if self.difflink_log:
            cls = PrivateDirShTest
            if cls.skip is None:
                cls.skip = set()
                if self.skip_file:
                    with open(self.skip_file) as f:
                        cls.skip = {ln.strip() for ln in f if ln.strip()}
            env = test.config.environment
            env["DIFFLINK_NAME"] = name
            env["DIFFLINK_SCOPE"] = private
            env.pop("DIFFLINK_SKIP", None)
            if name in cls.skip:
                env["DIFFLINK_SKIP"] = "1"
        # The instance attribute must go before the test is pickled back.
        test.getExecPath = lambda: os.path.join(private, os.path.basename(suite_path))
        try:
            result = super().execute(test, lit_config)
            mismatch = self.difflink_log and os.path.exists(
                f"{self.difflink_log}/.mismatch/{name.replace('/', '+')}")
            if self.keep:
                pass
            elif result.code == lit.Test.PASS and not mismatch:
                shutil.rmtree(private, ignore_errors=True)
            else:
                for d, _, files in os.walk(private):
                    for f in files:
                        path = os.path.join(d, f)
                        try:
                            if os.lstat(path).st_blocks > 32 << 11:
                                os.unlink(path)
                        except OSError:
                            pass
            return result
        finally:
            del test.getExecPath
            # lit leaves its timeout timer running when a RUN line raises (a
            # missing redirect input); the worker would linger until it fires.
            for t in threading.enumerate():
                if isinstance(t, threading.Timer):
                    t.cancel()
