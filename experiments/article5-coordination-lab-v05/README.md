# Article 5: local coordination mechanism

This experiment implements the read-set and temporal-condition coordination protocol of Article 5 using the **unchanged pure selector of Article 4**. A local ordinary document service makes the physical service-binding outcome observable over HTTP. The server binds to an OS-assigned `127.0.0.1` port; the runner accepts no target or host parameter.

## Scope and evidence

The positive phase, resource hypotheses, intervention premise and forecast vectors are declared engineering inputs. They are **not inferred attacks, trained predictions or calibrated upper bounds**. The separately audited archived Lab02 outputs remain ambiguous and cannot activate this path. The experiment measures whether an initially prepared action remains supported at local execution; it does not measure compromise prevention, production SLA, distributed consistency or the full live estimator-to-action mapping.

The authoritative task lifecycle, budget, configuration pointer and execution-slot registry share one lock. The service reads that same pointer. Time continues while the lock is held: the journal keeps the final sampled validation time, application bracket and any crossed time boundary. A future remote actuator needs a separate contract.

## Files

- `admission.py`: immutable decision tickets, tracked reads, full candidate time signatures, guarded local apply, one execution slot, duplicate identity checking and separate postcondition observation.
- `adapters.py`, `vendor/select4.py`: typed adapter and exact pinned original Select4 bytes; see `ADAPTER_CONTRACT.md` and `vendor/PROVENANCE.json`.
- `benign_service.py`: fixed document, two controlled ordinary file workers and assigned client operations.
- `run_trial.py`: fixed-plan measured series; preserves every assigned episode and all 20 assigned business operations per episode.
- `analyze_trial.py`: independent reconstruction from raw snapshots, timestamps, HTTP replies and version vectors.
- `MEASUREMENT_PLAN.json`: conditions, pairing, seed, fixed denominators, reporting rules and limitations, frozen before the primary measurement.
- `audit_archived_phase_sets.py`, `evidence_offline/`: compatibility check of already collected Lab02 data. These are not new physical sessions.
- `test_admission.py`, `test_adapters.py`: focused software contract checks, separate from experimental observations.

## Reproduce the local mechanism

Use Python 3.12 or later and its standard library. No service container or external machine is needed.

```bash
python3 -m unittest discover -s experiments/article5-coordination-lab-v05 -p 'test_*.py' -v
python3 experiments/article5-coordination-lab-v05/run_trial.py \
  --output /tmp/article5-new-attempt \
  --registered-commit FULL_PREREGISTRATION_COMMIT
python3 experiments/article5-coordination-lab-v05/analyze_trial.py \
  /tmp/article5-new-attempt --output-dir /tmp/article5-new-analysis
```

Use the exact registration commit identified in the published result manifest, not the later result commit. The output directory must be empty. A repeated run is a new labeled attempt and must never overwrite or replace the published first primary series. The primary series contains 12 blocks × 6 conditions × 2 protocols = 144 reset episodes, or 72 pairs. Each episode has 20 assigned business operations; each normally issues one binding lookup and one document request. The 2,880 denominator counts operations, not HTTP messages or independent statistical observations.

`--smoke` runs one separate engineering block before registration. It is not part of the 144-episode primary series. Both prior engineering smoke attempts are preserved with their own code hashes and are not substituted for any primary observation. The first exposed a diagnostic time-flag issue; the corrected final-code smoke has no independent integrity or evidence issues.

## Interpreting outcomes

Both protocols share preparation, identity checks, the execution slot, the local actuator and physical probes. The diagnostic `precheck_control` deliberately omits final dependency, time, semantic and current-budget validation. The `atomic_revalidation` path performs it. A correctly rejected action leaves the service binding unchanged; that is a measured decision outcome, not a technical failure.

For `budget_spent`, exactly the assigned zero-based slot 3 uses a stale binding. Its actual failed operation remains within N=20 and consumes one error. Other observed late or unsuccessful operations are also counted once; diagnostic probes never consume this budget. Predicted U1 is never booked as an already observed error. The forecasting values only exercise the gate; they do not prove future response quality.

The full primary records, independent reconstruction and hashes belong with the result commit. Case-wise descriptive counts are the main result. No p-values or effectiveness percentages across heterogeneous case types are inferred.
