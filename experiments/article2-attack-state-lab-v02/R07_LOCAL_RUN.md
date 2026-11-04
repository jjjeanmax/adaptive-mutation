# lab02 r07 integrated P1/P2/P3 benchmark with Source Trust Context

## Kali run

```bash
cd ~/Desktop/adaptive-mutation
git status --short
git switch main
git pull --ff-only origin main
cd experiments/article2-attack-state-lab-v02
bash run_r07.sh
```

M2 now includes Source Trust Context. An approved test source is considered authorized only when identity is verified, the source uses an allowlisted IP or managed corporate VPN, an approval ticket is active, the target is in scope and the test window is valid. Allowlisting/VPN alone never makes every action legitimate. Unknown external sources are not automatically attacks. In a real deployment, source_context must be enriched by trusted firewall/WAF, VPN, identity and approval-ticket systems; never accept these flags from client-controlled HTTP headers. The IP is used as a policy lookup key, not as a raw model feature.

The generated fixture includes hard negatives: anonymous public client, normal/high-load customers, approved infrastructure monitoring, approved web and vulnerability scans, QA fuzzing, API automation and user authentication retries. Attack cases include reconnaissance, brute force/password spraying, enumeration, fuzzing, mixed low-rate attack and a deliberately out-of-scope activity from an otherwise approved source.

P1/P2/P3 are trained and evaluated on disjoint scenario families. Thresholds are selected on validation to maximize recall under overall FPR <= 5% and FPR <= 5% in each benign source-context subgroup. Test reports include Macro-F1, FPR, Recall, Brier scores, detection delay, paired family bootstrap for P2/P1, P3/P1 and P3/P2, per-source-context subgroup metrics, and SHA-256 manifests for the dataset, code, protocol, taxonomy and trained models.

**Evidence boundary:** scenario data are synthetic. This is a complete software/pipeline check and controlled benchmark, not field evidence for a real enterprise. Use actual lab captures before claiming operational efficacy.

## Review of 2026-11-04

The working branch is `main`, as requested by the project owner. The r07 work
continues the prior `lab02-calibration-guard-v4` implementation and preserves
the existing main changes. Historical handoff metrics are retained in
`HISTORICAL_BASELINE.json`; archived manifests keep their original branch and
commit provenance.

Use `r07_train.py --augment-source-context` for the fixed train-only robustness
variant. Keep a separately named unaugmented output as its control. This adds
three source-context variants to TRAIN only; validation/test families and
transition fitting are untouched. It is an exploratory method-development
change followed by a separate-seed synthetic confirmation, not external proof.

Every new report distinguishes raw Macro-F1 from `test.runtime_decisions`,
which counts rejected attack windows as missed alerts and includes an abstain
column in the state confusion matrix. P1 can fail the risk/coverage contract;
in that case deployed recall is zero, regardless of its raw recall.

## Corporate observations

`eve_telemetry_ingest.py --windows-output <windows.jsonl>` converts real sensor
logs to the observation-only runtime contract. Use `--identity-context` for
time-bounded, server-verified identity bindings and `--trusted-proxy` only for
known proxy addresses. Unresolved NAT sources remain ambiguous.

```powershell
..\..\.venv\Scripts\python.exe evaluator_runtime.py --models <models.joblib> --input <windows.jsonl> --enterprise-profile config/enterprise_profile_r07.json --output <predictions.json>
```

The profile is an evidence-policy example, not a validated company-specific
detector. It rejects unresolved identity and insufficient modality/latency
evidence. The output exposes accepted adjacent state transitions for Lab03;
it does not select a mutation or assert a confirmed compromise transition.

When the base decision accepts an attack and unresolved identity is the sole
failed evidence requirement, `alert_decision=candidate_unattributed` preserves
the signal for review. It keeps `predicted_state=null` and
`attack_detected=false`; it is not a confirmed state estimate. Missing required
sources, stale telemetry or a rejected base decision produce no such candidate.

`state_estimate` includes the accepted q, confidence, margin, the SHA256 of the
loaded model file, sources, evidence requirements and timing metadata. Windows
from the importer declare a run-relative clock and their boundaries. Observation
age remains null unless `--evaluation-time-s` and
`--evaluation-clock-domain run_relative` are supplied in that same clock.
Reported event-delivery lag comes from the input timestamps; an offline replay
does not establish the collection latency of a live system.
