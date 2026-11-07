# Prospective native V4c comparison adapter

`native_development_collection_v4c.py` prepares a new transport comparison
using the exact frozen V4b acquisition engine in an isolated function scope.
Only its source-query transport callback changes. The original module globals,
source reader, clock wire, native proof receiver and historical captures stay
unchanged. This package is software-tested preparation; no live V4c capture or
latency result is asserted.

Freeze `native_development_collection_policy_v4c.json` and the adapter,
persistent-worker and clock hashes before a qualification. Root supplies the
actual source receipt, already authenticated enrolled connections, a prepared
owned client controller and the common precise reference clock with its actual
host boot identity. No activation, credentials, shell command hooks, source
rotation, model fitting or formal collection are implemented here.

The adapter opens and attests both persistent root workers before the comparison
engine establishes its source origin. Each query still executes the unchanged
protected `root_snapshot`, including both complete interpreter reads and all
source/context/audit checks. Configuration, import pins and worker preparation
precede the origin. Genuine audit baselines and the frozen client's runtime
security checks remain at their original points; their time is included in the
actual setup budget, rather than being hidden or retimed.

The outer V4c profile, policy, result and sealed inventory identify the new
transport. The `comparison-engine` subdirectory identifies exactly which frozen
B code and schedule produced its accounting; its B status names are comparison
artifacts and do not relabel this run as an original B attempt. Per-query framed
success never substitutes for an actual SSH worker exit.

## Fixed acquisition and measured margins

Both sources retain 12 polls at offsets 0,4,...,44 seconds, two independent
pre-clock samples and one post-sample per poll: 13 clock capsules each. The
native source limit remains 60 seconds and the receiver maximum remains 32
capsules. Workers have a separate fixed 90-second external lifetime.

The new prospective guards reserve real slack:

| Budget | Guard |
| --- | --- |
| Actual source setup before first query | At most 10 seconds. |
| Source schedule and final read/clock | 44 seconds plus at most 3.5 seconds for the final poll and clock. |
| Source tail margin | At least 2.5 seconds remain below the unchanged 60-second limit. |
| Worker age at source origin | At most 15 seconds. |
| Worker exit | Two serial closes, at most 5 seconds each, leaving at least 5 seconds below the 90-second lifetime. |
| READY capture horizon | At least 35 seconds: 25-second client wall, 5-second launch allowance and 5-second extra margin. |
| Actual client barrier | At least 6 seconds remain: 5-second launch allowance plus 1-second extra margin. |

The first-query, pre-release, final-source and worker-close measurements are
retained as original metadata. These are refusal guards, not predictions that
the host will meet the budgets. A millisecond of nominal spare time does not
release the client. A final-poll overrun is checked even though no following
cadence slot exists. Failure preserves the attempted profile and its originals.

## Completion and verification

`collect_native_development_v4c(...)` returns a sealed outer outcome, never a
full admitted batch. `verify_native_development_collection_v4c(...)` requires
independently pinned outer, transport-profile, comparison, native-admission,
native-profile and policy inventories. It requires both actual clean worker
SSH exits and the measured source margins before returning the unchanged
genuine `VerifiedNativeV3Series` through the comparison verifier.

Initial live empty-prefix verification before READY remains the frozen genuine
source guard. It does not authorize a full completed V4c series while workers
are running. Constructor failures without a valid worker identity remain
unresolved; any unresolved owned client or root worker prohibits source
rotation. There is no automatic retry, reconnect or replacement of a failed
historical attempt.

The [transport README](README-native-persistent-root-V4c.md) separates event
time, first raw receipt, proof availability, actual admission, estimate as-of
time and downstream decision time. Four-second acquisition and two-second
decisions do not demonstrate 0.2-second evidence freshness. The genuine native
admission class remains offline replay only; this adapter does not activate a
live durable checkpoint or measure estimator accuracy.

## Software verification

```powershell
& '.\.venv\Scripts\python.exe' -B -m unittest discover -s 'experiments\article2-attack-state-lab-v02\tests' -p 'test_native_*v4c.py' -v
```

All 19 tests passed together: 12 transport tests and 7 adapter tests. They
include genuine signed-PKI fixture replay, unchanged B module scope, missing
worker exits blocking full admission, excessive setup preventing source queries
and client release, millisecond READY slack rejection, final-tail enforcement
and sealed-artifact mutation rejection. They contain no real guest evidence.

A root-reviewed engineering qualification is still required after the original
DEV exit audit. It must use a new prospective V4c profile, preserve all previous
HOLDs, avoid concurrent source/client controllers and remain excluded from
independent component or model-training counts when it reuses an actor.
