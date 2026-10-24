# Article 2: attack-state laboratory v0.2

An isolated research successor to **Article 2 v0.1**, built alongside (not over) the
Article 1 lab. Python standard library only. Provides real HTTP measurements and
independent controller-labelled stages, **not exploitation**.

## Included scenarios

| Scenario | Controller states |
|---|---|
| S0 | q0: background traffic |
| S1 | q0 → q1: lab-only reconnaissance → q0 |
| S2 | q0 → q1 → q2: mock access attempts → q0 |
| S3 | q0 → q1 → q2 → q3: mock internal discovery → q0 |
| S4 | q0 → q1 → q2 → q3 → q4: mock peer transition → q0 |
| S5 | q0 → q1 → q2 → q3 → q4 → q5: synthetic goal → q0 |

Runs in `static` and `mutated` conditions. A controlled **A → B** backend
switch occurs at the start of q2 (S2) or q3 (S3–S5). The legitimate client
runs throughout every stage. The gateway records metadata, HTTP status and
latency without request bodies, real passwords, real exploits or real lateral
movement. `/lab/peer`, `/lab/goal`, `/lab/access` are **safe synthetic markers**.

## Docker (Kali)

```bash
cd experiments/article2-attack-state-lab-v02
docker compose up -d
docker compose exec agent python /lab/lab.py pilot \
  --gateway-url http://gateway:8080 \
  --state-file /state/active_backend.txt \
  --results-dir /results \
  --repeat 3 --phase-seconds 1.0 --window-seconds 0.2
docker compose down
```

Gateway is bound to `127.0.0.1:18083`. Docker run is **not verified** until
executed on Kali; manifest records `docker_verified: false` until then.

## Local loopback smoke-test (without Docker)

```bash
python3 lab.py local --results-dir ./results --repeat 1 --phase-seconds 0.9 --window-seconds 0.2
python3 -m unittest discover -s tests -v
```

For each run the controller records exact q0–q5 truth intervals separately from
gateway-observed metadata. Cross-stage windows are excluded. Features never use
`actor`, `run_id`, `scenario`, `mode`, `q_true` or `phase_index` as model input.
`mutation_active` is controller context, not a label. Files:

- `results/events.jsonl`: real HTTP metadata, isolated by `run_id`.
- `results/truth_intervals.jsonl`: independent controller truth.
- `results/mutations.jsonl`: real lab A→B events with timestamps.
- `results/legit.jsonl`: measured concurrent legitimate traffic.
- `results/windows.csv`: stage-labelled feature windows; **exclude q_true and
  all metadata/context columns from feature matrix**.
- `results/pilot_summary.json`: descriptive metrics and a **trivial B0 smoke
  baseline**; not a scientific P0/P1 comparison.
- `results/manifest.json`: run configuration/limitations.

### Research limitations

1. Stages q3–q5 are benign simulated markers; they do **not** prove ability to
   detect genuine discovery, lateral movement or compromise.
2. The B0 rules can recognize explicit marker paths; **100% smoke accuracy
   would demonstrate nothing about real-world generalization**.
3. No trained P0/P1, HMM or cross-validation in this version. Next phase must
   compare B0/B1/B2/P0/P1/P1-noκ with held-out independent runs and missing
   telemetry, plus statistical uncertainty per run.
4. A→B changes the backend used for lab HTTP resources; the model does not
   yet choose mutation times. No claim about actual real-world SLA is warranted.
5. Explicit ethical scope: 127.0.0.1/Compose network only, no real scanning,
   credentials, vulnerabilities, exfiltration, or public hosts.

## Link to Article 2 manuscript

Article 2 v0.4 documents this laboratory as **preliminary reproducibility
infrastructure**, with actual local pilot measurements kept separate from planned
scientific hypothesis testing. No claim of P1 superiority is made.
