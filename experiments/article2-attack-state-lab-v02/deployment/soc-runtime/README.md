# Existing r07 runtime on SOC

The first SOC node completed deployment verification on 2026-11-04 using
Ubuntu Python **3.12.3** and the existing six-package lock. The Windows-trained
frozen `independent_candidate` artifact loaded on Linux without retraining.
Its SHA256 is
`a22e7400497ee8bff7ba4b5c634ea5fd7cacdb06dea8dcc28f0d7d2297a3a2f5`.

The selected artifact path is fixed in `stage_runtime.py`; selection did not use
enterprise test results. It contains P1/P2/P3 models. The runtime source supports
explicit `--variant P1`, `P2` or `P3`, with P3 as the unchanged default. Each tier
uses its frozen feature schema, model and decision thresholds; only P3 applies
the causal state filter. The same admission and corporate evidence gates apply
to all three. This is a synthetic-trained candidate, with no
new accuracy or enterprise-transferability result established by deployment.

The [verification record](validation/soc-runtime-20261104.json) reports actual
package versions, source artifact hash, SOC clock/NTP and measured offsets
against Windows. Its sole inference fixture contains **no observations** and
checks that missing evidence produces `abstain`, `q=null` and no confirmed
alert. It is a deployment safety check, not enterprise traffic or a benchmark.
The recorded SSH trust was first-use correlation with the operator's actual
EVE MAC/native DHCP inventory, then host-key pinning; it was not an independent
out-of-band identity check.

The updated ingestion and native-admission source was deployed separately on
2026-11-04 as `r07-12f939c70fce0d41`, with the same frozen model and dependency
venv. Its [verification receipt](validation/soc-native-runtime-20261104.json)
records the actual static management address, missing-evidence abstention and
clock measurements. This is still a deployment check with zero enterprise
observations processed, not an accuracy result. The previous release remains
available.

## Deployment boundary

`stage_runtime.py` copies an explicit allowlist of 15 runtime/import modules,
two configuration files, the existing lock and selected model. It verifies the
model against its frozen manifest before connecting. A reduced provenance
record preserves the original manifest hash without copying split/family IDs,
raw observations, labels, prediction CSVs, credentials or private keys.

An explicitly pinned SSH connection uploads a content-addressed release under
`/opt/lab02/estimator/releases/`. Installation uses a separate lock-addressed
venv under `/opt/lab02/estimator/venvs/`; system Python packages are unchanged.
`pip check`, both CLI help commands and the load/missing-evidence verification
must succeed before the `current` and `current-venv` pointers are updated.
Files from an incomplete or differing release are retained rather than silently
overwritten. No model fitting or threshold calibration is performed.

The allowlist includes `eve_telemetry_ingest.py`, so the SOC can normalize the
explicitly supported raw sensor formats before constructing windows. Unknown
JSONL formats and operator management logs are not inferred to be observations.
Installing this module does not enroll a sensor or authorize native-outcome
evidence; those checks remain separate in the corporate runtime profile.

To stage the same trusted artifact from the repository's Lab02 directory, use
an environment containing Paramiko and supply paths to the operator's existing
private key and pinned host-key file. The arguments identify files; they never
contain key contents or passwords:

```powershell
python deployment/soc-runtime/stage_runtime.py `
  --host 192.168.125.20 `
  --key C:/Users/prizrak/.ssh/lab02-eve-management `
  --known-hosts F:/Recherche/EVE-NG/bootstrap/lab02-known-hosts `
  --manifest-out F:/Recherche/EVE-NG/bootstrap/soc-runtime-staging.json
```

The static management address `.20` was verified after the separate migration.
The earlier `.130` record is retained as historical bootstrap evidence.
The remote account is `lab02`; privileged initialization is restricted to the
dedicated estimator directory. Its existing sudo authorization is required.

## Observation-file entry points

On SOC, the current release is ready for explicitly supplied observation files:

```bash
cd /opt/lab02/estimator/current
/opt/lab02/estimator/current-venv/bin/python enterprise_context.py \
  --events /path/to/actual-observations.jsonl \
  --identity-context /path/to/verified-enrichment.json \
  --output /path/to/new-windows.jsonl
/opt/lab02/estimator/current-venv/bin/python evaluator_runtime.py \
  --models models/models.joblib \
  --enterprise-profile config/enterprise_profile_r07.json \
  --input /path/to/new-windows.jsonl \
  --output /path/to/new-estimates.json
```

These are entry-point examples, not executed captures. The caller must verify
log producers and enrichment provenance. Scenario names, ground-truth state,
attack labels and orchestration identifiers must not enter the observations.
Missing entity/source evidence remains an abstention, never a benign label.
The supplied enterprise profile is a configurable evidence-policy example;
its requirements still need validation against actual sensor coverage.

Each invocation must include the relevant ordered entity/window history for
the sequential filter. A live collector must define state retention, event
deduplication, clock domains, source freshness and authenticated ingestion
before processing a continuous stream. No listener or systemd input service
was started by this deployment. Repeat clock alignment before each real run;
`NTPSynchronized=yes` alone does not align the Windows ground-truth clock.
