# Changes since v1.3.0 (unreleased)

Two repairs from a review of v1.3.0 (findings F4 and F5, 23 November 2026). The figures in `README.md`, `RESULTS.md` and `results/` still describe the v1.3.0 release runs; they have to be re-derived from new archived runs before a release.

## F4: Boolean accepted where the profile requires the integer 1

In Python `True == 1`, so a protected header with Boolean `true` in place of the integer `1` was accepted:

- `sar_cose.py` and `independent/sar_indep.py`: as the `alg` label of a proposal or ratification (SAR-REQ-002);
- `sar_scitt.py`: as the `alg` label, the `vds` value or the CWT `iss` label of a Receipt (SAR-REQ-130).

`independent/scitt/` already rejected all three Receipt forms. This is a conformance defect, not a forgery: the malformed statement still has to be signed by an authorized key. The checks now compare types as well as values. New vectors: `gate-022b`, `sc-019c`, `sc-019d`, `sc-019e`. The reconstructed blind version in `independent/original_blind/` is a historical record and is unchanged.

## F5: a failure after the commit was reported like an ordinary denial

If publishing the checkpoint failed after the consumption had been committed, the gate denied, but with the same reason as a denial that consumes nothing. The authorization was in fact used up, and a retry was denied as a replay.

- The gate now returns the distinct reason `committed_unconfirmed` (class `store_failure`). The authorization stays consumed. This is at-most-once, not exactly-once: the operation may never run, and a new proposal and ratification are then needed.
- SAR-REQ-084 is limited to denials before the commit, and the new SAR-REQ-086 covers this case. Vector `seq-133` checks the class and the consumed state. It does not check the reason string, because reasons are local to an implementation; `test_postcommit_failure_is_reported_as_committed_unconfirmed` does.
- The crash test counted statements only without an anchor (7) and therefore missed two positions with one (9). It now covers every position in both modes. These are injected SQL errors, not power loss.
- SAR-REQ-093 and the `StaticAnchor` documentation now state that a fixed checkpoint does not protect authorizations consumed after it was taken.
