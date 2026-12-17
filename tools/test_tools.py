"""Tests for the result tooling (tools/archive_run.py, tools/make_claims.py) and for the replay keys of
the second implementation. Run by run_tests.sh as its own block, so the published per-suite counts
of the implementations are unchanged. Nothing here writes to results/: runs go to a temporary folder.

    cd tools && python3 -m unittest test_tools
"""
import contextlib
import importlib.util
import io
import os
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
import archive_run  # noqa: E402
import make_claims  # noqa: E402


def _load_indep():
    spec = importlib.util.spec_from_file_location("sar_indep_under_test", ROOT / "independent" / "sar_indep.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


class ArchiveExpectFail(unittest.TestCase):
    def archive(self, *cmd):
        with tempfile.TemporaryDirectory() as d, mock.patch.object(archive_run, "RUNS", pathlib.Path(d)), \
                mock.patch.object(sys, "argv", ["archive_run.py", "t", "--expect-fail", "--", sys.executable, *cmd]), \
                contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(SystemExit):
                archive_run.main()
            import json
            return json.loads((pathlib.Path(d) / "t.json").read_text())

    def test_crash_is_not_the_expected_failure(self):
        self.assertFalse(self.archive("-c", "import nonexistent_module_xyz")["passed"])

    def test_clean_exit_is_not_the_expected_failure(self):
        self.assertFalse(self.archive("-c", "pass")["passed"])

    def test_signal_is_not_the_expected_failure(self):
        self.assertFalse(self.archive("-c", "import os, signal; os.kill(os.getpid(), signal.SIGTERM)")["passed"])

    def test_failing_unittest_is_the_expected_failure(self):
        with tempfile.TemporaryDirectory() as d:
            t = pathlib.Path(d) / "test_x.py"
            t.write_text("import unittest\nclass T(unittest.TestCase):\n    def test_a(self): self.fail('no')\n"
                         "unittest.main()\n")
            self.assertTrue(self.archive(str(t))["passed"])
        log = "F\n======\nFAIL: test_a\nTraceback (most recent call last):\n  x\n----\nRan 1 test in 0.001s\n\nFAILED (failures=1)\n"
        blocks = archive_run.unittest_blocks(log)
        self.assertTrue(archive_run.expected_failure(1, log, blocks))
        self.assertFalse(archive_run.expected_failure(2, log, blocks))           # other exit code
        self.assertFalse(archive_run.expected_failure(-15, log, blocks))         # signal
        crash = log + "Traceback (most recent call last):\n  File x\nRuntimeError: boom\n"
        self.assertFalse(archive_run.expected_failure(1, crash, blocks))         # uncaught after the summary
        err = log.replace("FAILED (failures=1)", "FAILED (errors=1)")
        self.assertFalse(archive_run.expected_failure(1, err, archive_run.unittest_blocks(err)))  # import error etc.
        self.assertFalse(archive_run.expected_failure(1, "Traceback (most recent call last):\n", []))

    def test_stub_gaps_record_still_counts(self):
        log = (ROOT / "results" / "runs" / "stub_gaps.log").read_text()
        self.assertTrue(archive_run.expected_failure(1, log, archive_run.unittest_blocks(log)))


class ArchiveSanitize(unittest.TestCase):
    def test_symlinked_home_real_path_is_scrubbed(self):
        with tempfile.TemporaryDirectory() as d:
            real = os.path.realpath(d)
            os.mkdir(os.path.join(real, "real"))
            os.symlink(os.path.join(real, "real"), os.path.join(real, "home"))
            home = os.path.join(real, "home")
            homes = sorted({home, os.path.realpath(home)}, key=len, reverse=True)
            with mock.patch.object(archive_run, "HOMES", homes):
                self.assertEqual(archive_run.sanitize(f"{real}/real/sar-cose"), "~/sar-cose")
                self.assertEqual(archive_run.sanitize(f"{real}/home/sar-cose"), "~/sar-cose")
                self.assertEqual(archive_run.sanitize(f"cwd={real}/real"), "cwd=~")

    def test_only_whole_components(self):
        with mock.patch.object(archive_run, "HOMES", ["/home/al"]):
            self.assertEqual(archive_run.sanitize("/home/al/x /home/alex/y /home/al"), "~/x /home/alex/y ~")


class ClaimsStatLines(unittest.TestCase):
    def setUp(self):
        self.log = (ROOT / "results" / "runs" / "deep.log").read_text()
        make_claims.ERR.clear()

    def tearDown(self):
        make_claims.ERR.clear()

    def test_archived_log_has_no_problems(self):
        make_claims.stats(self.log)
        self.assertEqual(make_claims.ERR, [])

    def test_disagreement_is_an_error(self):
        make_claims.stats(self.log.replace("allowed, 0 disagreements", "allowed, 3 disagreements", 1))
        self.assertTrue(any("disagreements" in e for e in make_claims.ERR))

    def test_reworded_line_is_an_error_not_zero(self):
        bad = self.log.replace("allowed, 0 disagreements", "allowed, 3 disagreements", 1)
        i = bad.index("3 disagreements")
        start = bad.rindex("\n", 0, i)
        line = bad[start:bad.index("\n", i)]
        bad = bad.replace(line, line.replace("cross random/seed", "cross-random seed")
                          .replace("cross fault/seed", "cross-fault seed"))
        make_claims.stats(bad)
        self.assertTrue(any("unrecognised statistics line" in e for e in make_claims.ERR), make_claims.ERR)

    def test_missing_line_is_an_error(self):
        lines = [ln for ln in self.log.splitlines() if "cross fault/seed" not in ln]
        make_claims.stats("\n".join(lines))
        self.assertTrue(any("no cross_fault statistics" in e for e in make_claims.ERR), make_claims.ERR)

    def test_dropped_line_is_an_error(self):
        line = next(ln for ln in self.log.splitlines() if "differential seed=" in ln and "scitt" not in ln)
        make_claims.stats(self.log.replace(line, "", 1))
        self.assertTrue(any("unevenly" in e for e in make_claims.ERR), make_claims.ERR)

    def test_uncaptured_disagreements_are_checked(self):
        # equivalence and model-differential lines print a disagreement count the claims never stored
        bad = self.log.replace("denied, 0 disagreements with the model", "denied, 2 disagreements with the model", 1)
        make_claims.stats(bad)
        self.assertIn("random: disagreements", make_claims.ERR)

    def test_fault_line_with_status_on_the_same_line_is_counted(self):
        line = next(ln for ln in self.log.splitlines() if "single-fault seed=" in ln)
        out = make_claims.stats(self.log.replace(line, line.rstrip() + " ok", 1))
        self.assertEqual(make_claims.ERR, [])
        self.assertEqual(out["fault"], make_claims.stats(self.log)["fault"])

    def test_empty_log_is_an_error(self):
        make_claims.stats("")
        self.assertTrue(make_claims.ERR)


class IndepReplayKeys(unittest.TestCase):
    def test_keys_are_unambiguous_with_free_text_policy_ids(self):
        m = _load_indep()

        def k(pid, n):
            return m._replay_keys({"policy_id": pid, "nonce": n, "proposal_id": "00" * 16,
                                   "proposal_digest": "d"}, None)[2]
        self.assertTrue(m._is_id("a|t:x"))
        self.assertNotEqual(k("a", "x|t:y"), k("a|t:x", "y"))
        self.assertNotEqual(k("a", "x"), k("a", b"x"))     # text and bytes nonces stay distinct
        self.assertEqual(k("a", "x"), k("a", "x"))
        self.assertNotEqual(k("a", "N1"), k("a", "n1"))    # compared exactly


if __name__ == "__main__":
    unittest.main()
