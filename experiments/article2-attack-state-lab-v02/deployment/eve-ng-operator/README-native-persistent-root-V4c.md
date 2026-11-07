# Native persistent-root acquisition prototype V4c

`native_persistent_root_transport_v4c.py` reuses one bounded root worker for
several read-only native queries. Each query calls the unchanged protected
`capture_v3.root_snapshot`, including both complete Python executable reads and
all source, context, registry, listener, audit and custody checks. It caches no
validation results. Existing V4 and V4b collectors and policies remain separate.

This is an offline-tested transport prototype. It has not been integrated into
a prospectively frozen V4c collector or measured on EVE-NG. The software report
in `validation/native-persistent-root-V4c-software-validation-20261107.json`
contains the exact module, test, worker and exit-probe hashes and limitations.

The caller supplies an already authenticated connection with its enrolled host
key, actual source boot, reference clock and a new metadata directory. Importing
the module opens no connection and starts nothing. It has no arbitrary shell
command or service-control hook.

The new explicit TCB consists of the root worker and its framed transport. A
fresh nonce, source pins, actual root PID/start/boot and exact invocation hash
bind the worker before any source query. The worker PID is distinct from the
protected listener PID. Requests have monotonically increasing IDs, one request
may be outstanding per guest, and the worker is limited to 32 requests and an
external 90-second timeout. Native source epochs still have their existing
60-second and 32-clock-capsule admission limits.

Every response retains the unchanged native JSON body and genuine first
acquisition receipt. Framing metadata is separate from source input. Original
bytes and receipt become durable before footer or native-body interpretation.
For coalesced frames, the body receipt retains its actual channel-read time;
header parsing or fsync cannot move that time. Per-query success is an explicit
new framed outcome, never an invented standalone SSH exit status. Actual worker
SSH exit is checked only when the persistent worker closes.

Partial replies, malformed frames, source failures, timeouts, concurrent request
attempts and persistence errors keep the original attempt on HOLD. There is no
automatic retry or reconnect. A failed close prohibits source rotation until a
separate pinned read-only observation proves the original worker PID exited.
That observation never signals a process or changes a source. A constructor
failure without a valid worker identity stays unresolved; its intent and ready
originals cannot substitute for an actual exit proof.

## Time fields and the Lab02 to Lab03 boundary

These times have different meanings and must remain separate:

| Field | Meaning |
| --- | --- |
| `occurred_interval_*` | Source event time mapped by independent clock evidence. |
| `raw_receipt_epoch` | Actual reference time the captured body bytes became readable to the collector. |
| `proof_complete_epoch` | First availability of all genuine source, kernel and clock prerequisites. |
| `admitted_at_epoch` | Actual verifier admission call, or explicitly identified offline replay time. |
| `estimated_state_asof` | Declared time of the estimate; prediction does not refresh its evidence watermark. |
| Decision time | Actual downstream controller decision, carrying evidence age separately. |

The current genuine native admission class permits offline replay only. This
prototype does not create a live durable admission checkpoint. A replay's proof
availability must not be reported as an actual historical live callback.

Removing process startup alone cannot demonstrate 0.2-second freshness with
four-second acquisition and two-second decision periods. The two full executable
reads and all protected checks still run; storage and scheduler tails may remain.
Before live use, freeze a new V4c profile and policy with worker pins, measure
actual acquisition, first proof, admission and downstream ages, and retain every
failed V4b attempt. No formal data, model fitting or accuracy claim follows from
the software tests.

## Software verification

From the repository root:

```powershell
& '.\.venv\Scripts\python.exe' -B -m unittest discover -s 'experiments\article2-attack-state-lab-v02\tests' -p 'test_native_persistent_root_transport_v4c.py' -v
```

All 12 tests passed, including fragmented/coalesced transport, honest first
receipts, partial-body preservation, persistence failures, worker-exit gates
and a constructed signed-PKI fixture through the unchanged genuine typed
native series verifier. They are software fixtures, not live host evidence.
