# Changelog

## 2026-11-03 — Article 3 / lab03 r03
- Published the third article's unique experiment folder with exact frozen lab03 source, pinned lab02 model and method, and 63-test suite.
- Added immutable 60-episode pilot, 24 cadence sensitivity episodes and 12 r03 transfer-gate episodes as 12 content-addressed evidence pieces; the reconstruction verifies SHA-256 before extraction and never overwrites differing raw files.
- Added independent method replay and local reproduction instructions; unchanged original lab03 files retain published SHA-256 values.
- Published article3 v0.3 DOCX/PDF and lab03 r03 protocol DOCX.
- Limitations: PI and Prule are equivalent on the present dependency catalog; validation of transferred attack-state accuracy, phase-conditioned ranking and defensive superiority remains pending.


## Article v0.7
- Added a consolidated "Основные обозначения и сокращения" section before the main article text.
- Added separate reference tables for mathematical notation, telemetry-vector features, experimental metrics/parameters, and technical abbreviations.
- Resolved notation conflicts: attack goal `g` vs infrastructure graph `G_t`; transition matrix `T_q` vs agent `A`; configuration parameters `Γ_t` vs operational constraints `C_t`; normalization coefficient `ξ_t` vs telemetry features `η_*`.
- Explicitly defined `T_adapt`, `T_recovery`, `N_fail`, and `N_recon`.
- Added `articles/notation_v0.7.md` as a GitHub-readable copy of the article notation tables.

## Article v0.6
- Added a repeated experimental series with 90 runs: 30 cached-agent, 30 adaptive-agent, and 30 legitimate-client runs.
- Added synchronized `mutation_start` / `mutation_complete` analysis and separation of pre-mutation, transition, and stable post-mutation intervals.
- Added repeated-run statistics, run-level 95% intervals, recovery/adaptation timing, affected-failure counts, reconnaissance counts, and successful-request p95 latency.
- Documented the repeated-series configuration: `TRIALS=60`, `SLEEP=0.5 s`, `MUTATE_AFTER=5 s`.
- Added explicit interpretation of configuration-dependent timing: the 0.8 s client timeout and 0.5 s inter-action delay influence recovery time.
- Added repeated-series screenshots and figures to the article draft.
- Clarified that legitimate-client measurements were collected in a separate workload series rather than concurrently with the attacking agent.

## Article v0.5
- Expanded the practical section into a step-by-step experimental narrative.
- Documented the initial deterministic network configuration and A→B mutation procedure.
- Added separate descriptions for cached-knowledge and adaptive-agent runs.
- Added a direct comparison of post-mutation behavior, recovery, and reconnaissance cost.
- Clarified pilot limitations, including manual mutation timing and timeout-controlled failure latency.

## Article v0.4
- Added the first pilot experimental results from the Docker-based adaptive MTD lab.
- Added cached-vs-adaptive agent traces and measured post-mutation outcomes.
- Added pilot figures and initial interpretation of infrastructure-knowledge staleness.

## Article v0.3
- Defined observable telemetry/features for attack-state estimation.
- Added a probabilistic sequential-state estimation baseline.
- Expanded the risk model with adaptive-continuation behaviour.
- Formalized the first experiment and evaluation metrics.

## Article v0.2
- Formalized the autonomous attacking-agent model.
- Separated attack state from defense mode.
- Added probabilistic state belief and risk estimation.
- Added hysteresis for stable protection-mode switching.
- Clarified that mutation is not a substitute for containment/recovery after compromise.

## Article v0.1
- Initial conference-paper draft.
- Introduced proactive + adaptive infrastructure mutation.
- Added the closed-loop control concept and initial protection modes.
- Proposed first comparison against static and non-adaptive MTD.

## Experiment v0.1
- Small Docker-based MVP for validating knowledge staleness after mutation.
- Includes cached and adaptive synthetic agents.
- Includes legitimate workload for SLA/error/latency observation.
- Records CSV/JSONL results for later analysis.
