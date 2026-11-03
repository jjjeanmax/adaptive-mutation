# r07 local verification

Run from the existing Kali checkout:

```bash
cd ~/Desktop/adaptive-mutation
git status --short
git switch main
git pull --ff-only origin main
cd experiments/article2-attack-state-lab-v02
bash run_r07_fixture.sh
```

This command installs pinned requirements, runs the r07 module tests, generates a deterministic **synthetic** JSONL fixture and exercises the training/evaluation pipeline. It checks software integration only. Its scores must not be described as empirical attack-detection performance and must not be inserted into the results section as real experiments.

The real r07 experiment requires independently generated and reviewed benign/attack traces with actual telemetry from the isolated testbed, a frozen train/validation/test split by family, and a separately frozen protocol. Do not use synthetic fixture metrics as the scientific result.
