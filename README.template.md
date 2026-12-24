# sar-cose: minimal SAR reference implementation

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.23270795.svg)](https://doi.org/10.5281/zenodo.23270795)

This is a small working implementation of the Sovereign Acceptance Runtime (SAR) authorization path, including Registration Policy evaluation at a SCITT Transparency Service and Receipt-gated execution, described in the working paper *Sovereign Acceptance Runtime: Verifiable Human Ratification and Evidentiary Audit Trails for Autonomous AI Agents under the EU AI Act* (v1.3 in preparation; v1.2, October 2026; §4 and §6), together with a normative profile that others can implement. It exists so that the paper's implementation claims rest on code and tests anyone can re-run.

**The paper** is in [`paper/`](paper/): v1.2 ([PDF](paper/SARWP_working_paper_v1.2.pdf), [doi:10.5281/zenodo.23280006](https://doi.org/10.5281/zenodo.23280006)) and v1.1 ([PDF](paper/SARWP_working_paper_v1.1.pdf), [doi:10.5281/zenodo.23270905](https://doi.org/10.5281/zenodo.23270905)).

It comes with second implementations of both layers, each written by a separate instance of the same AI assistant without access to the reference code: `independent/sar_indep.py` (core path, from the paper's §3–4 (v1.1) plus a fixed wire-format specification, `independent/BRIEF.md`, amended afterwards; the blind version is reconstructed in `independent/original_blind/`) and `independent/scitt/` (Transparency Service and Receipt-gated execution, written blind from the normative profile; brief in `independent/scitt/BRIEF.md`). All are checked against the same test vectors.

> **Status:** research prototype. It is not production software and has not had an independent security review. See *Limits* below.

## In brief

An AI agent signs a proposal describing an action it wants to take. One or more human overseers named in a policy review it and sign ratifications. The Execution Gate lets the action run only if the signatures, the policy, the ratified payload digest, the validity times and the replay checks all pass; otherwise it denies. Each decision is appended to a hash-chained log, and anyone holding the artifacts and the policy's trust anchors can verify an authorization offline. The optional SCITT layer adds a Transparency Service, which evaluates the Registration Policy before it registers an authorization in its log and issues a Receipt, and a gate that executes only with a valid Receipt.

## Quick start

```bash
git clone https://github.com/rnfck88qng-a11y/sar-cose && cd sar-cose
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
PYTHON=.venv/bin/python ./run_tests.sh
```

The last command runs every suite: the reference implementations, both second implementations and the reconstructed blind version. Each suite ends with `OK` and the script exits with status 0. The published runs used CPython {{meta.python}} on {{meta.os}} with cbor2 {{meta.libs.cbor2}}, cryptography {{meta.libs.cryptography}}, hypothesis {{meta.libs.hypothesis}} and pycose {{meta.libs.pycose}}.

## Checking the published results

The figures in this README and in the paper v1.3 are rendered from `results/paper_claims.json`, which `tools/make_claims.py` derives from the archived run records in [`results/runs/`](results/README.md); `RESULTS.md` is regenerated from the same records. Each record holds the command, seeds, environment, git commit, counts and the full log of one run. To check them:

1. Run the test suite as in *Quick start*, and the spec checks listed under *Run* below (`spec/gen_vectors.py --check`, `spec/cddl_check.py`, `spec/run_vectors.py`, `spec/check_manifest.py --check`). The suite prints the statistics of the default run (scenarios, instants, decision pairs, disagreements), which you can compare with the *Results* table.
2. Run `.venv/bin/python tools/check_claims.py README.md`. It fails if a placeholder is unresolved or a count in the README (tests, mutants, scenarios and so on) is not a value in the claims file.
3. In a full clone (the script reads an older `RESULTS.md` from git history), run `.venv/bin/python tools/make_claims.py`, then `git diff results/paper_claims.json`. The values should not change; the list of source runs gains `claims_check.json`, a run record added after the claims were made. Restore the file with `git checkout -- results/paper_claims.json`.

`make_results.sh` and `tools/run_slow.sh` re-run everything and overwrite the records in `results/`, which is how the published records were made. Use `git diff` afterwards to compare your counts with the released ones.

## What it does

- **Proposal and Ratification Statements** are tagged `COSE_Sign1` objects (RFC 9052).
- **Payloads** are deterministic CBOR (RFC 8949 §4.2.1, checked against the Appendix A vectors).
- **Signatures** are Ed25519 with the fully specified algorithm identifier `-19` (RFC 9864).
- **Normative profile (v1.3):** [`spec/sar-profile.md`](spec/sar-profile.md) specifies the wire format, deterministic CBOR, statement bodies, digests, policy, time, quorum, replay, logging, a deny-reason taxonomy and offline verification as BCP 14 requirements, with CDDL ([`spec/sar-profile.cddl`](spec/sar-profile.cddl)), byte-stable test vectors built from RFC 8032 test keys ([`spec/test-vectors/`](spec/test-vectors/), generated by `spec/gen_vectors.py` without importing either implementation), a conformance manifest ([`spec/conformance_manifest.csv`](spec/conformance_manifest.csv)) and a decision log ([`spec/ISSUES.md`](spec/ISSUES.md)). An outside implementer should start there.
- **The Execution Gate** follows the decision rules in [`SEMANTICS.md`](SEMANTICS.md) (S1–S13, now SAR-REQ-050–102 of the profile). It:
  - verifies both statement types;
  - enforces separation of roles in the policy, which it re-reads on every request (revocation takes effect immediately);
  - denies on any invalid, expired, duplicate or rejecting ratification;
  - compares the full runtime payload digest with the ratified one;
  - applies one time rule (S2) to its clock, so that it allows at an instant exactly when offline verification at that instant succeeds;
  - consumes the proposal id, nonce and transaction id atomically with recording the decision, before returning ALLOW (consume-then-execute: at most once).
- **`Gate.authorize_bytes`** takes the payload as deterministic CBOR bytes and returns exactly those bytes on ALLOW, so the executor can send what was checked.
- **The store** is a SQLite hash chain. Its head is signed as a checkpoint after each commit, and the signing key can be kept across restarts. A checkpoint kept outside the database detects later truncation or rewriting. Writers take the database write lock before reading the chain tip (`BEGIN IMMEDIATE`), so several gates can share one database file. With an optional **anchor** (`FileAnchor`, or a retained checkpoint), every ALLOW first checks that the database has not been rolled back, truncated or had consumed keys deleted.
- **Offline verification** needs only the artifacts and the policy's trust anchors. It uses no clock; an optional evaluation instant is checked with the gate's rule.
- **SCITT (`sar_scitt.py`, v1.3):** a Transparency Service evaluates the Registration Policy at its registration instant before appending an entry to an append-only Merkle log (RFC 9162 hashing) and issuing a Receipt (RFC 9942 structure: `vds` = RFC9162_SHA256, one inclusion proof, CWT claims with log id and registration time, detached root). It registers at most one authorization per proposal and refuses authorizations for proposals with a registered rejection (registered veto). `ReceiptGate` executes only with a valid Receipt from a trusted log that covers exactly the presented statements, registered within their validity and fresh under the gate's own clock, and then applies every check of `Gate`. Signed checkpoints and consistency proofs support monitoring. `verify_tar_offline` verifies a Transparent Authorization Record with its Receipt. The log is in memory, with no HTTP interface. Profile §15–18 lists the deviations from RFC 9943/9942 and the analysis of the registration time as trusted time (it is not: the gate still needs its own clock).

**Trust assumptions.** The gate, its store, its clock (the caller supplies `now`) and the anchor must be outside the agent's control, and protected tools must be reachable only through the gate. None of this is enforced by the code; see paper §3.8.

## Run

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
PYTHON=.venv/bin/python ./run_tests.sh              # {{tests.reference_suite}} tests on sar_cose and sar_scitt + second implementations
SAR_DEEP=1 PYTHON=.venv/bin/python ./run_tests.sh   # 10x scenarios, 1,000 Hypothesis examples
SAR_SEEDS=101,202,303,404,505 PYTHON=.venv/bin/python ./run_tests.sh  # add seeds (the deep run in RESULTS.md uses these)
PYTHON=.venv/bin/python ./run_mutants.sh            # {{mutants.hand.total}} hand-written mutants, each must be killed
.venv/bin/python spec/gen_vectors.py --check        # vectors regenerate byte-identically
.venv/bin/python spec/cddl_check.py                 # CDDL parses; every vector artifact satisfies it (or violates it where intended)
.venv/bin/python spec/run_vectors.py                # all vectors against sar_cose and sar_indep
.venv/bin/python spec/check_manifest.py --check     # every MUST has a vector; referenced tests exist; statuses
.venv/bin/python tools/audit_mutants.py --jobs 8    # {{mutants.audit.total}} semantic mutants from an external audit
.venv/bin/python tools/mutation_sweep.py --module sar_cose.py --jobs 12 --json results/sweep_sar_cose.json   # classified sweep
.venv/bin/python tools/mutation_sweep.py --module sar_scitt.py --jobs 12 --json results/sweep_sar_scitt.json
PYTHON=.venv/bin/python tools/reproduce_blind_diff.sh  # sar_cose@e2e39dd vs reconstructed blind version
PYTHON=.venv/bin/python ./run_stub_against_gaps.sh  # gap tests vs the harness stub (failures expected)
.venv/bin/python bench.py 2000                      # indicative micro-benchmark
```

Each run is archived as a machine-readable record in [`results/`](results/README.md) (command, seeds, environment, load, git commit, counts, pass/fail, full log). `make_results.sh` archives the default runs and `tools/run_slow.sh` the deep run, the classified mutation sweeps and repeated benchmarks; `RESULTS.md` is regenerated from the archived records.

**Status tags.** From v1.3 the paper tags claims [Specified], [Implemented] or [Empirically Verified]. [Empirically Verified] means demonstrated in this implementation by automated tests whose adequacy is checked by mutation analysis; it is not a formal proof, and it holds only within the enforcement boundary of paper §3.8 (it replaces the earlier tag name "Proven").

## Layout

| Path | Contents |
|---|---|
| `sar_cose.py` | The reference implementation (core path) |
| `sar_scitt.py` | Transparency Service, Receipts, Merkle log, Receipt-gated execution |
| `spec/` | Normative profile, CDDL, test vectors, vector runner, conformance manifest, decision log |
| `SEMANTICS.md` | Normative decision rules S1–S13, and why each was chosen |
| `paper/` | The SARWP paper: v1.2 and v1.1 PDFs (identical to Zenodo), Markdown sources and build script |
| `independent/` | Second core implementation, with its own {{tests.indep_own}} tests, `DECISIONS.md` and the verbatim brief (`BRIEF.md`); `original_blind/` reconstructs the blind version; `scitt/` is the second SCITT implementation with its own {{tests.indep_scitt_own}} tests, `DECISIONS.md` and brief |
| `harness/` | Original 12-test conformance harness and illustrative stub (unmodified) |
| `test_sar_*.py` | Test suites (see below) |
| `tools/mutation_sweep.py`, `tools/EQUIVALENT_MUTANTS.md`, `tools/equivalent_mutants.json` | Automated mutation sweep; every survivor is classified mechanically as equivalent (pointing to a written argument id) or live |
| `tools/archive_run.py`, `results/` | Machine-readable archive of every run |
| `tools/audit_mutants.py` | The {{mutants.audit.total}} semantic mutants of the external audit, ported to the current code |
| `tools/cross_diff.py`, `tools/reproduce_blind_diff.sh` | Report of disagreements between the two implementations; reproduction of the pre-resolution comparison |
| `CHANGES_v1.3.1.md`, `CHANGES_v1.3.md`, `CHANGES_v1.2_round2.md` | What changed since v1.3.0, in v1.3 and in the second fix round of v1.2, and why |
| `run_tests.sh`, `run_mutants.sh`, `run_stub_against_gaps.sh`, `make_results.sh`, `bench.py` | Runners |

> The figures in the next two sections describe the v1.3.0 release runs. Changes made since that release are listed in [`CHANGES_v1.3.1.md`](CHANGES_v1.3.1.md).

## Test suites ({{tests.reference_suite}} tests on sar_cose and sar_scitt)

| File | Tests | Purpose |
|---|---|---|
| `harness/test_sar_conformance.py` | {{tests.by_module.test_sar_conformance}} | Original scenario tests, written before the implementation, used unmodified |
| `test_sar_gaps.py` | {{tests.by_module.test_sar_gaps}} | Defects the original tests missed (C07c–C13) |
| `test_sar_cose_specific.py` | {{tests.by_module.test_sar_cose_specific}} | RFC 8949 vectors, COSE structure, algorithm/kid/content-type confusion, non-deterministic CBOR, pycose interop in both directions |
| `test_sar_properties.py` | {{tests.by_module.test_sar_properties}} | Differential vs a reference model, gate/offline equivalence at every interval bound, bit flips, payload properties, time boundaries, concurrency (threads and processes), persistence |
| `test_sar_hardening.py` | {{tests.by_module.test_sar_hardening}} | Rules S1–S13, external checkpoints, tests for mutation-sweep and audit survivors, revocation, rollback with and without anchor, crash injection, exact-bytes interface |
| `test_sar_cross.py` | {{tests.by_module.test_sar_cross}} | sar_cose vs the second implementation: byte-identical artifacts, identical decisions, gate/offline equivalence in both |
| `test_sar_scitt.py` | {{tests.by_module.test_sar_scitt}} | End to end to execution of exact bytes, registration under the policy, Receipts, Merkle log and consistency proofs, adversarial Receipts, trusted time, registration differential, sweep-survivor tests |

## Results (see `RESULTS.md` and `results/`)

| Check | Default run | Deep run (`SAR_DEEP=1`, seeds {{deep.seeds_extra}} added) |
|---|---|---|
| Gate vs model, randomized | {{default.random.scenarios}} scenarios, 0 disagreements | {{deep.random.scenarios}}, 0 disagreements |
| Gate vs model, single fault | {{default.fault.scenarios}}; all {{default.fault.fault_free_allowed}} fault-free allowed, all {{default.fault.fault_types}} fault types always denied | {{deep.fault.scenarios}}; all {{deep.fault.fault_free_allowed}} fault-free allowed, all faults denied |
| Gate allows at t ⇔ offline verification at t (S13) | {{default.equiv.instants}} instants of {{default.equiv.scenarios}} scenarios; both implementations: {{default.equiv_both.instants_each}} instants each | {{deep.equiv.instants}} instants of {{deep.equiv.scenarios}} scenarios; both implementations: {{deep.equiv_both.instants_each}} instants each |
| sar_cose vs second implementation | {{default.cross.pairs}} decision pairs, 0 disagreements | {{deep.cross.pairs}}, 0 disagreements |
| TS registers at t ⇔ model allows at t; receipt gate then allows | {{default.scitt_diff.instants}} instants of {{default.scitt_diff.scenarios}} scenarios ({{default.scitt_diff.registered}} registered) | {{deep.scitt_diff.instants}} instants ({{deep.scitt_diff.registered}} registered) |
| Replay (where the first presentation was allowed) | {{default.replay_relevant}} cases, second always denied | {{deep.replay_relevant}} cases, second always denied |
| Concurrency | thread test {{concurrency.threads_ok}}/{{concurrency.threads_runs}}, process test {{concurrency.processes_ok}}/{{concurrency.processes_runs}} runs; `deferred_tx` mutant killed {{concurrency.deferred_killed}}/{{concurrency.deferred_runs}} | |
| Test vectors ({{vectors.total}}; every one of the {{spec.must}} MUSTs covered) | sar_cose {{vectors.impl.sar_cose.pass}} pass, sar_indep {{vectors.impl.sar_indep.pass}} pass + {{vectors.impl.sar_indep.na}} n/a, sar_scitt {{vectors.impl.sar_scitt.pass}} pass, sar_indep_scitt {{vectors.impl.sar_indep_scitt.pass}} pass; 0 failures | |
| Hand-written mutants | {{mutants.hand.killed}}/{{mutants.hand.total}} killed ({{mutants.hand.core_total}} core, {{mutants.hand.scitt_total}} SCITT); the vectors alone detect {{mutants.vectors_detect.detected}} | |
| External audit mutants | {{mutants.audit.killed}}/{{mutants.audit.total}} killed | |
| Automated sweep, `sar_cose.py` | {{sweep.sar_cose.killed}}/{{sweep.sar_cose.total}} killed ({{sweep.sar_cose.score_percent|pct}}%); survivors: {{sweep.sar_cose.equivalent}} equivalent, {{sweep.sar_cose.live}} live | |
| Automated sweep, `sar_scitt.py` | first sweep {{sweep.sar_scitt_first.killed}}/{{sweep.sar_scitt_first.total}} ({{sweep.sar_scitt_first.live}} live, tests added); final {{sweep.sar_scitt.killed}}/{{sweep.sar_scitt.total}} ({{sweep.sar_scitt.score_percent|pct}}%); survivors: {{sweep.sar_scitt.equivalent}} equivalent, {{sweep.sar_scitt.live}} live | |
| Pre-resolution comparison (`tools/reproduce_blind_diff.sh`) | {{blind_diff.disagreements}} disagreements in {{blind_diff.decisions}} decisions | |

All randomized tests use fixed seeds, which makes them a reproducible test set. `SAR_SEEDS` adds seeds and `SAR_DEEP` scales. Every figure above is rendered from `results/paper_claims.json` (`tools/render_claims.py`, checked by `tools/check_claims.py`).

## What testing found

1. **Ratification binding untested.** The original harness never presented an approval issued for one proposal with a different proposal. Test C13 was added.
2. **Concurrent writers forked the hash chain.** Fixed with `BEGIN IMMEDIATE`; the `deferred_tx` mutant is killed by the thread test.
3. **Found by the second implementation.** The original differential reported 118 disagreements in 6,000 decisions (raw output not preserved); the reproducible reconstruction gives {{blind_diff.disagreements}}. All trace to choices the paper left open, now resolved in `SEMANTICS.md`. They exposed:
   - expired approvals ignored instead of denied, contrary to paper §4.7;
   - **no separation of roles**: one key under two overseer ids could meet a quorum of 2, and an agent listed as an overseer could approve its own proposal;
   - the gate could allow what offline verification later rejects.
4. **Gaps found by the automated mutation sweep.** These included missing tests for chained-comparison boundaries, ratifications with the right digest but the wrong id, touching but disjoint validity intervals, ratified proposals with a bad agent signature, and two anchor paths. Tests were added.
5. **Found by the first sweep of `sar_scitt.py` (v1.3):** {{sweep.sar_scitt_first.live}} live survivors, among them unchecked malformed Receipt structures, audit paths with trailing elements, the right-edge branch of the audit-path walk, proposal faults at the Transparency Service and an unloggable receipt denial; tests were added.
6. **Found by the blind second SCITT implementation (v1.3):** {{spec.issues_blind_scitt|words}} ambiguities or gaps in the profile (classes for TS refusals, which rules apply to rejection requests, checkpoint envelope, encoding of trusted-log keys, determinism of the whole Receipt, consistency with an older size of 0, documentation of the vector format); decided in `spec/ISSUES.md` (ISS-111–120).
7. **Found by the external audit of v1.2** (see `CHANGES_v1.2_round2.md`): the time rules S1/S2/S13 contradicted each other (offline verification at the gate's own instant could reject an ALLOW); seven semantic mutants survived, including replay one second later and an 8-byte digest comparison; a failed COMMIT could leave the store's connection inside a transaction. All fixed and tested.

## Limits

- **Trust boundary.** SAR protects only actions routed through the gate. The gate, its store, its clock (the caller supplies `now`) and the anchor must be outside the agent's control, and protected tools must be reachable only through the gate. Nothing here demonstrates bypass resistance (paper §3.8).
- **Origin of the tests.** The reference model, the extra tests and `sar_cose` were written by the author with AI assistance in one session. `independent/` was written by a separate instance of the same AI assistant from the paper plus a fixed wire-format specification, without access to `sar_cose`, and amended afterwards. It catches misreadings shared by `sar_cose` and its tests, and it caught several. It cannot catch misreadings the paper or the shared wire-format specification induce in every reader, or tendencies shared by the model family. An implementation by an unrelated party is still the strongest check.
- **Transparency Service is a prototype.** In memory, one log, no HTTP interface (SCRAPI), no independent monitoring of its checkpoints, no federation; the gate does not query the log, so a rejection registered after an authorization does not stop it. The registration time is not trusted time (profile §18.1).
- **Policy extensions** (`policy_version`, action types, targets, maximum validity, replay policy) are specified as future members, not implemented; a v1 policy containing them is rejected.
- **Independence.** All implementations, the profile, the vectors and the tests were produced with the same AI assistant; an implementation by an unrelated party from `spec/` is the check that is still missing.
- **Checkpoints and rollback.** Without an anchor, anyone who can write the database file can re-enable a consumed authorization (restoring an old copy, deleting consumed keys). The optional anchor detects this only if it lives in a separate trust domain; it costs O(n) per ALLOW.
- **At most once, not exactly once.** A crash after the gate commits leaves the authorization consumed and unexecuted.
- **Replay** is covered for gates sharing one database (threads and processes tested). Gates that do not share a consumed-key store, on one machine or several, each accept the same authorization once: replay protection is per store, so such deployments need a shared consumed-key service. Transaction ids are compared as CBOR values (`"5"` ≠ `5`) and only at the top level of the payload.
- **The second implementation keeps no checkpoint.** It fails gap test C10b (log truncation), a known limitation recorded in its `DECISIONS.md` (D18).
- **Interop:** pycose 1.1.0 lacks algorithm `-19`, so the pycose checks use `-8`, which the gate rejects. pycose is also incompatible with cbor2 6, so `requirements.txt` pins `cbor2<6`.
- **Performance:** indicative single-thread medians on an {{meta.cpu}}, five runs of `bench.py 2000` (1-minute load average {{bench.load_1min_min|f2}}–{{bench.load_1min_max|f2}} at the start of the runs):
  - signing: {{bench.rows.make_proposal_sign.range_us|raw}} µs; offline verification: {{bench.rows.verify_record_offline.range_ms|raw}} ms;
  - authorization: {{bench.rows.gate_authorize_in_memory_store.range_ms|raw}} ms in memory, {{bench.rows.gate_authorize_file_backed_store.range_ms|raw}} ms file-backed;
  - receipt-gated authorization: {{bench.rows.receiptgate_authorize_bytes_in_memory.range_ms|raw}} ms in memory, {{bench.rows.receiptgate_authorize_bytes_file_backed.range_ms|raw}} ms file-backed; registration: {{bench.rows.ts_register_log_grows_to_2000.range_ms|raw}} ms;
  - baselines: unsigned flag in memory {{bench.rows.baseline_unsigned_flag_in_memory.range_us|raw}} µs; unsigned flag in a file-backed SQLite table with payload comparison and consumption {{bench.rows.baseline_unsigned_flag_file_backed.range_ms|raw}} ms.
- **Keys:** keys are generated in memory, with no HSM or rotation procedure; revocation is a policy change. The overseer's review interface (what the human actually saw) is not addressed.
- **Not a security audit.** Tests and mutants show that the specified guards exist and are exercised. They do not show the absence of other bugs.

## Related

- [AI, the Future, and Digital Legacy](https://ai-digital-legacy.pages.dev/) is a position paper that applies the same human-approval gate to AI acting after a person's death. Its [companion page](https://ai-digital-legacy.pages.dev/sar/) explains SAR for general readers.

## License

Apache License 2.0. See `LICENSE`.

## Citing

Version v1.3.0 (used in the SARWP v1.3 paper): [doi:10.5281/zenodo.23341360](https://doi.org/10.5281/zenodo.23341360). Version v1.2.0 (used in the SARWP v1.2 paper): [doi:10.5281/zenodo.23279965](https://doi.org/10.5281/zenodo.23279965). For all versions, use [doi:10.5281/zenodo.23270795](https://doi.org/10.5281/zenodo.23270795). [`CITATION.cff`](CITATION.cff) carries the citation metadata with the all-versions DOI; GitHub shows it as "Cite this repository".

> Mikulić, A. (2026). *sar-cose: minimal reference implementation of the Sovereign Acceptance Runtime (SAR)* (v1.3.0). Zenodo. https://doi.org/10.5281/zenodo.23341360

Please also cite the paper:

> Mikulić, A. (2026). *Sovereign Acceptance Runtime: Verifiable Human Ratification and Evidentiary Audit Trails for Autonomous AI Agents under the EU AI Act* (v1.2). Zenodo. https://doi.org/10.5281/zenodo.23280006
