# lab02 r07 integrated P1/P2/P3 benchmark with Source Trust Context

## Kali run

```bash
cd ~/Desktop/adaptive-mutation
git status --short
git switch main
git pull --ff-only origin main
cd experiments/article2-attack-state-lab-v02
bash run_r07.sh
```

M2 now includes Source Trust Context. An approved test source is considered authorized only when identity is verified, the source uses an allowlisted IP or managed corporate VPN, an approval ticket is active, the target is in scope and the test window is valid. Allowlisting/VPN alone never makes every action legitimate. Unknown external sources are not automatically attacks. In a real deployment, source_context must be enriched by trusted firewall/WAF, VPN, identity and approval-ticket systems; never accept these flags from client-controlled HTTP headers. The IP is used as a policy lookup key, not as a raw model feature.

The generated fixture includes hard negatives: anonymous public client, normal/high-load customers, approved infrastructure monitoring, approved web and vulnerability scans, QA fuzzing, API automation and user authentication retries. Attack cases include reconnaissance, brute force/password spraying, enumeration, fuzzing, mixed low-rate attack and a deliberately out-of-scope activity from an otherwise approved source.

P1/P2/P3 are trained and evaluated on disjoint scenario families. Thresholds are selected on validation to maximize recall under overall FPR <= 5% and FPR <= 5% in each benign source-context subgroup. Test reports include Macro-F1, FPR, Recall, Brier scores, detection delay, paired family bootstrap for P2/P1, P3/P1 and P3/P2, per-source-context subgroup metrics, and SHA-256 manifests for the dataset, code, protocol, taxonomy and trained models.

**Evidence boundary:** scenario data are synthetic. This is a complete software/pipeline check and controlled benchmark, not field evidence for a real enterprise. Use actual lab captures before claiming operational efficacy.
