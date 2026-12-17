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


if __name__ == "__main__":
    unittest.main()
