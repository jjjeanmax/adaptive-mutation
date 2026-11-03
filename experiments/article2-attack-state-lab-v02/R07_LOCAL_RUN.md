# lab02 r07 integrated P1/P2/P3 benchmark

## Kali run

```bash
cd ~/Desktop/adaptive-mutation
git status --short
git switch main
git pull --ff-only origin main
cd experiments/article2-attack-state-lab-v02
bash run_r07.sh
```

The script installs pinned dependencies, runs r07 tests, generates 23 labeled benign/attack scenarios, extracts M0-M3 features, fits the M4 robust normal profile on benign TRAIN data, trains P1/P2/P3 and the M5 ATT&CK multi-label classifier, uses M6 supervised state estimation and M7 uncertainty gating, performs M8 family-stratified train/validation/test separation, and reports M9 metrics with family-level bootstrap intervals.

P1 is an r06-style aggregate baseline retrained on the r07 train split; it is not the frozen historical r06 model. P2 adds behavior/session/anomaly features. P3 adds causal sequence features and a transition filter.

**Evidence boundary:** the included scenario generator creates synthetic telemetry. This validates the integrated pipeline and controlled scenario separability; it is not proof of performance against real corporate traffic or WAF-evasive attacks. The run writes JSON/CSV, logs, SHA-256 manifests and a tar.gz archive under results/.
