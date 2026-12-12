# Independent TEST of the fixed FD2 source profile

The replication collects groups 32–51 on the same Linux guest and boot. It uses the original FD2 workload, source sampler and protocol bytes. A new random 256-bit seed, run UUID, session UUIDs and fixture directory generate a fresh schedule and fresh operating-system observations. Each group contains the same eight assignment cells and 21 decision times per session as the original test. This is a new sample within the existing configuration. Cross-platform or new-boot generalization requires a different experiment.

The original admission reader requires a registration for all 52 groups. The new public registration references the 32 development groups of the original run under their original session UUIDs. It records their origin under `replication.parent_registration_sha256` and reserves 20 new test groups. It contains no data for fitting, calibration or policy selection. The private roster and seed contain only new assignments and stay on the guest until source-only predictions have been sealed. The group manifests contain digests of the sealed ground truth.

Stage `registration.py` beside the exact copies of `workflow_fd_v2/collect_fd.py`, `positions.py` and `protocol.json` in a private working directory on the ordinary test fixture host. The separately supplied original public registration must match the pinned SHA-256 inside the program.

```text
python3 -B registration.py register /absolute/new/data parent-registration.json
```

Independent analysis selects a decision policy from existing development data and supplies the public decision seal in `data/decision-seal.json`. Its fields `test_registration_sha256`, `policy_sha256`, `model_sha256` and `analysis_sha256` identify the test registration, the frozen policy, the fitted artifact and the analysis implementation. The collector verifies the digest of the supplied seal and its binding to this registration. The independent analysis custodian verifies the policy, model and implementation bytes against the seal.

```text
python3 -B registration.py group /absolute/new/data 32 --seal-sha256 SHA256_OF_DECISION_SEAL
```

Run groups 32–51 once and in order. Preserve a partial group if collection fails. Transfer only `manifest.json` and `source.json` from each group for blind prediction. After freezing the complete prediction file and recording its SHA-256, restore `truth.json` and all per-session lifecycle files beside the source files, then release the private roster and schedule seed to the custody auditor. The original `workflow_fd_v2.admission.load_partition` reads this layout. A separate replication analysis must bind the development model and policy to the new registration because the original run's policy seal identifies its own registration.
