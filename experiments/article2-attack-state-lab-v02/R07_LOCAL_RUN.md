# lab02 r07 integrated benchmark

This release integrates M0-M9 into a reproducible P1/P2/P3 training and evaluation pipeline.

## Kali local verification

```bash
cd ~/Desktop/adaptive-mutation
git status --short
git switch main
git pull --ff-only origin main
cd experiments/article2-attack-state-lab-v02
bash run_r07.sh
```

The script installs pinned requirements, runs r07 tests, generates labeled synthetic telemetry scenarios, trains P1/P2/P3, selects attack thresholds on validation (FPR <= 5%), evaluates held-out families, computes detection delay and paired family bootstrap intervals, and writes logs/manifests/SHA256 archive under results/.

**Interpretation:** this is a controlled synthetic benchmark for checking the complete pipeline. It is not empirical proof of detection in a real corporate network. A subsequent lab capture with real HTTP/WAF/auth/flow telemetry is required before claiming real-world effectiveness. Existing r05/r06 results remain unchanged.
