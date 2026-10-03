# Repeated experiment — 2026-10-03

This directory contains the curated summary used for article v0.6.

## Configuration

- Scenarios: `cached`, `adaptive`, `legit`
- Runs per scenario: 30
- Total runs: 90
- Attempts per run: `TRIALS=60`
- Inter-action delay: `SLEEP=0.5 s`
- Mutation request delay: `MUTATE_AFTER=5 s`
- Analysis filter: `MUTATE_AFTER_FILTER=5`
- Expected attempts filter: `EXPECTED_TRIALS=60`
- Network mutation: `target` changes from `172.28.100.11` (`internal_a`) to `172.28.100.12` (`internal_b`)

The analyzer aligns each trace with `mutation_start` and `mutation_complete` from `mutations.csv`, distinguishes pre-mutation, transition, and stable post-mutation intervals, and counts a recovery only when an actual failed request was observed.

## Aggregate results

| Metric | Cached | Adaptive | Legitimate |
|---|---:|---:|---:|
| Runs | 30 | 30 | 30 |
| Mean post-mutation success rate | 0.0000% | 98.3333% | 100.0000% |
| Run-level 95% interval | [0.0000; 0.0000]% | [98.0621; 98.6046]% | [100.0000; 100.0000]% |
| Mean affected failures / run | 50.0 | 1.0 | 0.0 |
| Mean recon actions / run | 0.0 | 1.0 | 0.0 |
| Runs with observed recovery | 0 | 30 | 0 |
| Mean recovery from `mutation_complete` | — | 1316.378 ms | — |
| Recovery 95% interval | — | [1310.778; 1321.977] ms | — |
| Mean post-failure adaptation | — | 501.913 ms | — |
| Adaptation 95% interval | — | [501.727; 502.098] ms | — |
| Mean p95 latency of successful requests | 4.645 ms | 2.193 ms | 5.066 ms |

## Interpretation

### Cached agent

The cached agent resolves `target` once and continues using the original IP. After mutation, the previous mapping becomes stale. Across all 30 runs, the stable post-mutation success rate was 0%, with a mean of 50 affected failures per run and no observed recovery.

This result should be interpreted narrowly: the experiment demonstrates invalidation of one item of infrastructure knowledge (the target address). It does not imply that all attacker knowledge is invalidated or that an attacker is permanently removed from the system.

### Adaptive agent

The adaptive agent uses failure as negative feedback. After one failed request, it resolves `target` again, learns the new address, and continues. Across 30 runs, it produced one affected failure and one additional reconnaissance/re-resolution action per run, and recovery was observed in every run.

The mean post-mutation success rate was 98.3333%.

The timing values are configuration-dependent. The agent has a request timeout of 0.8 s and an inter-action delay of 0.5 s. Therefore the observed mean recovery time of 1316.378 ms and post-failure adaptation time of 501.913 ms must not be interpreted as universal adaptation times for autonomous agents. `N_fail` and `N_recon` are more structural measures for this stand.

### Legitimate client

The legitimate-client scenario retained 100% post-mutation request success in all 30 runs, with no observed affected failures and a mean run-level p95 successful-request latency of 5.066 ms.

The legitimate workload was executed as a separate scenario, not concurrently with the attacking-agent workload. Therefore these measurements support service continuity in this controlled configuration but do not yet demonstrate SLA preservation under simultaneous legitimate and adversarial load.

## Data provenance and limits

`summary_scenarios.csv` is the exact aggregate output reported by the repeated-run analyzer after filtering for the 30-run batch (`MUTATE_AFTER_FILTER=5`, `EXPECTED_TRIALS=60`).

The per-run traces (`agent_cached_*.csv`, `agent_adaptive_*.csv`, `legit_*.csv`), `summary_runs.csv`, `mutations.csv`, `run_manifest.csv`, and console logs were generated on the experiment host. They are intentionally not reconstructed here from aggregate values. If raw-run publication is desired, those original files should be committed directly from the experiment host rather than regenerated from the summary.
