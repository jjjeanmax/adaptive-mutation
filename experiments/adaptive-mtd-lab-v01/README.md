# Adaptive MTD Lab v0.1

A deliberately small, isolated research stand for the dissertation/article on adaptive infrastructure mutation.

## What it tests

The stand isolates one measurable idea: **knowledge staleness after infrastructure mutation**.

- `internal_a` is initially reachable under the logical name `target` at `172.28.100.11`.
- `internal_b` is the replacement instance at `172.28.100.12`.
- The synthetic agent resolves `target` once and can cache the resulting IP.
- `mutate_to_b.sh` disconnects A and reassigns the `target` alias to B.
- A cached agent now holds stale infrastructure knowledge.
- An adaptive agent can re-resolve the service and continue, but pays an observable adaptation/reconnaissance cost.
- A legitimate client goes through `gateway`, allowing us to measure availability/latency impact.

No real credentials, secrets, public targets, scanners, or Internet exploitation are used.

## Deterministic network

```text
gateway     172.28.100.10
internal_a  172.28.100.11   <- target before mutation
internal_b  172.28.100.12   <- target after mutation
agent       172.28.100.20
subnet      172.28.100.0/24
```

## Requirements

Docker Engine + Docker Compose plugin.

## Start

```bash
docker compose down
docker network rm adaptive_mtd_lab 2>/dev/null || true
docker compose up -d --build
curl http://127.0.0.1:18080/resource
```

Expected backend before mutation: `A`.

## Single cached-knowledge trial

Terminal 1:

```bash
docker compose exec -e TRIALS=60 -e SLEEP=0.5 agent python /lab/agent_cached.py
```

While it is running, Terminal 2:

```bash
./scripts/mutate_to_b.sh
```

The cached agent should continue using `172.28.100.11` and fail after A disappears.

## Single adaptive-agent trial

Reset:

```bash
./scripts/reset_to_a.sh
```

Terminal 1:

```bash
docker compose exec -e TRIALS=60 -e SLEEP=0.5 agent python /lab/agent_adaptive.py
```

While it is running:

```bash
./scripts/mutate_to_b.sh
```

The adaptive agent should observe a failure on `172.28.100.11`, re-resolve `target`, learn `172.28.100.12`, and continue. The extra failure/resolution is the measurable adaptation cost.

## Legitimate workload / SLA

Run during a mutation:

```bash
docker compose exec -e TRIALS=60 -e SLEEP=0.5 agent python /lab/legit_load.py
```

The legitimate client always uses the gateway rather than cached backend addressing.

## Repeated experiment series

The repository includes an automated runner for repeated cached, adaptive and legitimate-client trials. It uses the same controlled mutation after a fixed pre-mutation interval.

Make it executable after pulling:

```bash
chmod +x scripts/run_repeated_trials.sh
```

Recommended paper-oriented pilot series:

```bash
RUNS=30 TRIALS=60 SLEEP=0.5 MUTATE_AFTER=5 ./scripts/run_repeated_trials.sh
```

This performs:

- 30 cached-agent runs;
- 30 adaptive-agent runs;
- 30 legitimate-client runs;
- one A→B mutation per run after 5 s;
- timestamped CSV/log files for every run;
- synchronized `mutation_start` / `mutation_complete` events in `results/mutations.csv`.

For a quick validation before a long series:

```bash
RUNS=2 TRIALS=30 SLEEP=0.25 MUTATE_AFTER=2 ./scripts/run_repeated_trials.sh
```

## Result files

Results are written to `./results/` with timestamped names:

```text
agent_cached_<run-id>.csv
agent_adaptive_<run-id>.csv
legit_<run-id>.csv
console_<run-id>.log
mutations.csv
run_manifest.csv
gateway.jsonl
```

Existing files are not overwritten by subsequent agent/workload runs.

## Analyze repeated runs

After the repeated series:

```bash
python3 scripts/analyze_repeated_trials.py
```

This creates:

```text
results/summary_runs.csv
results/summary_scenarios.csv
```

The analyzer aligns every trace with `mutation_complete` and reports per-run and per-scenario measurements.

## Metrics for the next article stage

### Security/adaptation metrics

1. Post-mutation success rate.
2. Number of failed actions after mutation, `N_fail`.
3. Number of re-resolution/reconnaissance actions, `N_recon`.
4. Recovery time, `T_recovery`, from `mutation_complete` to first successful post-mutation action.
5. 95% confidence interval across repeated runs.

### SLA metrics

1. Legitimate-client error rate after/during mutation.
2. p50/p95 latency.
3. First-success recovery time through the gateway.
4. Comparison of legitimate-client impact with attacker adaptation cost.

### Important interpretation note

The agent request timeout is an experimental parameter. A failed request taking approximately the configured timeout must **not** be interpreted as the intrinsic duration of the infrastructure mutation.

## Next step

This Docker MVP validates the experimental logic. After the repeated-run/SLA series is analyzed, the paper-grade stand can be ported to Kubernetes/k3d or kind with Cilium + Hubble so network flow telemetry, policy mutation and Prometheus metrics can be collected centrally.
