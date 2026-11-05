# Continuous raw monitor: r08a software foundation

This separate source implements the `monitor_scope` of the prospectively frozen
amendment `enterprise_research_r08a.json`, UTF8/LF SHA256
`18b7bb6865c366f1235010d191b0528ccd60e0cd4d7b555e51bfb5acdb81bb30`.
The parent r08 protocol, historical 208-source experiment, old capsules, models
and evidence gates remain unchanged. There is no classifier, phase oracle or
positive behavioural-coverage adapter here. These modules do not generate keys.

On 2026-11-05, operator review enrolled one dedicated INTERNAL source and ran
two bounded management validation pilots. The first exposed an empty-journal
startup bug. The corrected second began with an actually empty selection and
delivered its single marker exactly once in 15 signed frames. Both attempts
remain preserved. This checks raw collection, not attack-state accuracy.

## Data and trust boundaries

`cmr08_producer.py` is a bounded Linux root journal/audit reader. libsystemd
uses exact `seek → next → test_cursor`, never nearest-entry/time fallback.
Original journal fields, duplicates and binary values remain base64 field
bytes. Journal reception realtime/monotonic and boot identity remain separate
from any application timestamp in `MESSAGE`. Source checkpoints advance only
after a complete poll succeeds; a terminal fault cannot skip buffered records.

Audit data retain actual device/inode/offset spans. Observed rotation retains
old descriptors and late old-inode appends; the handoff remains **unsealed**.
Copytruncate, missing cursors, capacities and I/O faults produce explicit
refusal/terminal diagnostics. Sampled health includes actual auditd identity,
rules/configuration pins, loss/backlog; missing queries remain null. Source
wall/monotonic jumps are checked both inside and between frames.

Frames use a dedicated enrolled Ed25519 source key through OpenSSL. The source
does not provision, export or copy it. The new key must never reuse a CA,
context issuer, native client or management key. Signatures authenticate the
enrolled source key under operator custody assumptions; claimed root/code
metadata and hashes are **not** remote code attestation or protection against
guest-root compromise. Source runtime paths, UID, cgroup and code pins are
checked independently by the root launcher/provisioning boundary.

`cmr08_collector.py` accepts binary `SocketTransport` (socket or isolated pinned
SSH channel with real `settimeout/recv`), `PosixPipeTransport` (pipe/socket plus
`select/os.read`), or an explicit nonblocking memory fixture. Arbitrary blocking
`readline` is refused. The CLI stdin path requires a POSIX pipe/socket; Windows
operators use the timed-channel API, not a PowerShell text pipeline. Deadlines
bound transport waits; they do not promise to interrupt a wedged kernel/disk.

The collector persists each exact chunk to `wire.bin` and fsyncs it, then
appends/fsyncs its actual wall/performance-counter receipt in
`receipt-journal.jsonl` **before** verifying or acknowledging any frame in it.
The journal also records durable verification verdicts and terminal transport
events. All frames whose LF arrived in the same chunk retain the same original
receipt; verification delay cannot retime them. Actual verification time is
recorded separately. No successful full-stream close is inferred from EOF.

Artifacts are exactly `enrollment.json`, `source.pub`, `session.json`,
`wire.bin`, `receipt-journal.jsonl` and the final `capture.json` (schema 2).
Receipts are not buffered until EOF. If interrupted before sealing,
`seal_capture(root, recovered=True)` publishes a new manifest without changing
the durable journal or inventing the crash time. Raw bytes without a committed
receipt remain explicitly unreceipted; received bytes without a committed
verification remain unprocessed. Recovery never promotes them into past
accepted frames. An existing manifest is never overwritten.

The capture-manifest, enrollment, source public key and collector-code pins
must come from **external operator custody**. The journal chain does not prove
its own clock. `cmr08_admission.py` verifies exact reserved files, signatures,
source/stream identity, cursors, physical byte positions, journal ordering,
chunk-to-final-LF receipt binding and original verdicts. Receipt parsing is
streaming and uses the same capacity constants as the producer/collector.

## APIs and causal interpretation

```python
result = collect_stream(timed_binary_transport, new_private_absolute_output,
    enrollment_raw=public_enrollment_bytes,
    enrollment_sha256=independent_enrollment_pin,
    verifier=enrolled_source_verifier, read_deadline_s=10)

admitted = admit_capture(capture_root, independent_manifest_pin,
    enrollment_sha256=independent_enrollment_pin,
    public_key_sha256=independent_source_public_key_pin,
    collector_source_sha256=independent_collector_code_pin,
    openssl=trusted_operator_executable)

view = admitted.at_receipt(original_collector_perf_counter_cutoff_ns)
```

The cutoff belongs to the **same collector session**, not to a source clock.
Views retain original receipt anchors and separate original verification
times; they are offline received-prefix replay, not a claim that inference
completed at reception. A timeout, clock fault or other terminal observation
appears only after its actual `known_at` counter. Earlier views are not
backfilled with later faults. Publication/recovery time is not event time.

Every current view remains `coverage="unobserved"`,
`healthy_idle_proved=False`, `state_path_admitted=False`. Signed heartbeats,
empty payload, contiguous frames and sampled zero loss do not prove absence
of activity or q0. Physical source positions are not complete behaviour-time
watermarks: `source_time_complete_through` must remain null. Positive native
outcomes still require the existing independent kernel/session/source gates.

## Exact enrollment and audit custody

The public enrollment schema is version 2, with the amendment pin,
source/asset ID (DMZ or INTERNAL), raw-public-PEM SHA, exact two monitor-module
byte pins, 1..8 enrolled journal `.service` units, and actual raw `auditctl -l`
and protected `auditd.conf` pins. `audit_custody` additionally records:

- exactly `/var/log`, root UID0, syslog GID102, mode0775, group name `syslog`;
- the independently reviewed complete syslog membership snapshot
  (`name`, `uid`, `primary_gid`) and attacked UID list;
- protected `/etc/group`, `/etc/passwd`, `/etc/nsswitch.conf` byte pins.

Generic protected-file custody for code/enrollment/keys is **not relaxed**.
Only the dedicated audit opener admits the exact enrolled Ubuntu logging
parent exception. It traverses root/var/log/audit with directory fds and
`O_NOFOLLOW/openat`, requires audit directory root:adm0750 and active log
root:adm0640, then binds the opened inode to an actual stable root
`/usr/sbin/auditd` PID/startticks and writable kernel fd. Membership or identity
configuration drift, an attacked UID entering logging/privileged groups,
symlinks, another writable ancestor, or an unmatched writer refuses. No chmod
of system directories is performed or required.

## Limits and remaining validation

Frames: 256KiB; raw journal: 64KiB/128 records per poll, 32KiB per record;
audit: 64KiB per poll; transport chunk: 64KiB; stream: 86400 frames; raw capture:
1GiB. Receipt entries are at most 1024 bytes; shared journal byte capacity is
`(2*MAX_FRAMES+32)*1024`, including envelopes and reserved terminal space.
Pathological tiny chunks hit an explicit capacity rather than quietly dropping
receipts. Four retired audit fds, eight inode identities and one million
retained cursor IDs are bounded. Restart requires a new explicit stream.

Portable tests use temporary fixture keys, real local byte/fd reads and socket
timeouts, plus explicit libsystemd/OS metadata fixtures. They test mechanisms,
not corporate accuracy or actual live exposure. Before the two pilots, root
reviewed exact provisioning/launch and public enrollment pins after real Ubuntu
read-only opener/API preflight. One new source key stayed on INTERNAL; the
correction reused it unchanged. Only owned transient monitor/marker units ran;
existing services, audit and network configuration were checked unchanged.
Management markers are excluded from future classifier features and ground
truth. Raw artifacts were durably captured on C, then copied with exact hashes
to F. See `deployment/corporate-cohort/validation/continuous-monitor-pilots-20261105.json`.

All views remain `unobserved`. Natural live rotation, behavioural completeness,
canonical/native feature admission and independent TRAIN state paths are still
unverified or unavailable. Successful delivery does not prove healthy idle or
corporate attack detection. These source files themselves authorize no private
key export, installation or service activation.
