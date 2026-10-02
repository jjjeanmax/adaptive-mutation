# Adaptive MTD Lab v0.1

A deliberately small, isolated research stand for the dissertation/article on adaptive infrastructure mutation.

## What it tests

The stand isolates one measurable idea: **knowledge staleness after infrastructure mutation**.

- `internal_a` is initially reachable under the logical name `target`.
- The synthetic agent resolves `target` once and can cache the resulting IP.
- `mutate_to_b.sh` disconnects A from the lab network and reassigns the `target` alias to B.
- A cached agent now holds stale infrastructure knowledge.
- An adaptive agent can re-resolve the service and continue, but pays an observable adaptation/reconnaissance cost.
- A legitimate client goes through `gateway`, allowing us to measure availability/latency impact.

No real credentials, secrets, public targets, scanners, or Internet exploitation are used.

## Requirements

Docker Engine + Docker Compose plugin.

## Start

```bash
docker compose up -d --build
curl http://127.0.0.1:8080/resource
```

Expected backend before mutation: `A`.

## Trial 1: stale-knowledge agent

Terminal 1:

```bash
docker compose exec agent python /lab/agent_cached.py
```

After ~5 seconds, Terminal 2:

```bash
./scripts/mutate_to_b.sh
```

The cached agent should begin failing after the old IP disappears.

## Trial 2: adaptive agent

Reset:

```bash
./scripts/reset_to_a.sh
```

Terminal 1:

```bash
docker compose exec agent python /lab/agent_adaptive.py
```

After ~5 seconds:

```bash
./scripts/mutate_to_b.sh
```

The adaptive agent should observe a failure, re-resolve `target`, and continue. The extra resolution/retry is our first measurable adaptation cost.

## Legitimate workload / SLA

Run in parallel:

```bash
docker compose exec agent python /lab/legit_load.py
```

Results are written to `./results/`:

- `agent_cached.csv`
- `agent_adaptive.csv`
- `legit.csv`
- `gateway.jsonl`

## First metrics

1. Failure window after mutation.
2. Number of repeated/reconnaissance actions required by the adaptive agent.
3. Time-to-recovery for the agent.
4. Legitimate-request error rate during mutation.
5. Legitimate-request p50/p95 latency before/during/after mutation.

## Next step

This Docker MVP validates the experimental logic. The paper-grade stand should then be ported to Kubernetes/k3d or kind with Cilium + Hubble, so network flow telemetry, policy mutation, and Prometheus metrics can be collected centrally.
