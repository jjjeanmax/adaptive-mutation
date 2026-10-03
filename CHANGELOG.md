# Changelog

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
