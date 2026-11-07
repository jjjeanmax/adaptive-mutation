# Prospective native V4d phase-timer adapter

V4d prepares a separate client-timing qualification. It preserves the V4c
transport, source checks and acquisition schedule. It has not performed a live
qualification, approved ground truth or fitted an estimator.

The retained [V4c qualification](validation/native-development-V4c-qualification-HOLD-20261107.json)
stopped before START: the measured launch-to-release check took 6.026 seconds,
leaving only 3.974 seconds of the original ten-second lower-bound barrier when
six seconds were required. The source setup and capture-horizon checks passed.
Simply extending that barrier would still consume the old 25-second timeout
that began at process spawn. This motivates a new explicit phase contract;
neither the old qualification nor the original DEV attempts are replaced.

## Enforced client contract

`native_development_client_v4d.py` embeds the same `PHASE_RUNTIME_SOURCE` used
by its timer tests into the actual USERS wrapper:

| Phase or guard | Origin and bound |
| --- | --- |
| Preparation | Eight seconds from the first guarded instruction after minimum standard-library bootstrap, enforced by SIGALRM/ITIMER_REAL. |
| Waiting barrier | A new twenty-second timer after successful preparation, before READY and while waiting for the matching START nonce. |
| Activity | A new twenty-five-second timer after the exact START nonce is accepted; waiting time does not consume this budget. |
| Parent watchdog | GNU timeout sends TERM after 55 seconds from spawn, then KILL after two more seconds. The physical owned bound is 57 seconds. |
| Planned reserve | The arithmetic8+20+25+2=55 includes two planned seconds for bootstrap/cleanup; this reserve is not a separate enforced phase or a guarantee of successful cleanup. |

Bootstrap before the preparation timer is covered by the parent watchdog.
Actual phase timestamps and deadlines are recorded. Successful execution still
requires the original seven operation outcomes and an empty owned process
group. A completed-looking footer cannot be claimed as activity success unless
this controller sent START. Credentials and private keys remain inside USERS.

The root barrier bracket uses launch as a conservative lower bound and the
first attested READY receipt as its upper bound. Release uses the smaller of
wall-clock and local monotonic remaining time, with six seconds required before
the lifecycle check and a final check before sending START. A backward wall
step cannot extend the deadline. An expired lower deadline sends no ABORT token
to a potentially idle terminal.

The original four-sample private client clock support still rejects spans over
60 seconds. A 57-second process bound does not guarantee a 60-second clock span
once footer draining and post-clock queries are included.

## Collector changes from V4c

`native_development_collection_v4d.py` is an additive fork of the pinned V4c
adapter. Its policy and closed transport profile additionally bind the new
client module and the exact phase-timer contract. It validates the actual start
receipt against that contract and the conservative barrier bracket. The frozen
B comparison engine remains isolated and its globals are not patched.

Native timing and evidence limits remain unchanged: 12 polls four seconds
apart, 13 capsules per source, a 60-second source epoch and the receiver's
32-capsule ceiling. The same V4c persistent root worker executes all protected
checks, including both complete interpreter reads on every query. Both actual
worker exits remain mandatory before full genuine series verification. Setup,
final-poll and worker-lifetime margins remain those of V4c.

V4d also closes the pre-START cleanup gap. After a resolved release callback,
it drains an already ABORTed owned client exactly once and requires its actual
empty-group proof. It never sends a second ABORT or races an unresolved
callback. A previously verified preparation-failure outcome is reused without
calling finish twice. Missing accounting or an uncertain start remains unknown
and prevents source rotation. ABORTed activity stays incomplete and the capture
remains on HOLD.

Timer contracts, controller receipts and case identifiers are provenance, not
estimator features, state labels or evidence of malicious intent. A later state
estimate does not refresh old source evidence. Four-second acquisition still
does not demonstrate 0.2-second evidence freshness for Lab03.

## Software validation

```powershell
& '.\.venv\Scripts\python.exe' -B -m unittest discover -s 'experiments\article2-attack-state-lab-v02\tests' -p 'test_native_*v4d.py' -v
```

On Windows, 29 tests passed and four real POSIX signal tests were skipped.
Those four tests exercise actual preparation, barrier and activity interruption
and a real six-second wait on Linux CI/native POSIX. They have not been executed
on Windows. The collector test separately executes the actual shared timer
source with explicit clock/signal fixtures, verifies six seconds of waiting
followed by a fresh 25-second activity deadline, and completes genuine signed
native-series fixture verification. These are software fixtures, not real
corporate traffic or a live timer measurement.

Exact pins and limitations are in
`validation/native-development-V4d-software-validation-20261107.json`.
A new root-reviewed prospective qualification is required before live use.
All previous raw captures, contexts and HOLD results remain intact.
