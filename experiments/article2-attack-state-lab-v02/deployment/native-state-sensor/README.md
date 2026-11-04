# Bounded native command observations for the existing Lab02

Status at the [activation receipt](validation/native-audit-start-20261104T175144Z.json):
**both owned listeners running on their data IP9443, units disabled, one additive
UID62020 audit rule per target; no traffic/probes sent in activation**. Separate
[read-only preflight and installation receipts](validation/README.md) confirm
both targets and the dedicated locked UID/GID62020. The old v4
enterprise profile, frozen models, datasets, results and current network policies
are unchanged. This component supplies actual controlled command-session
observations to evaluate an assessor; it does not make the frozen synthetic
classifier accurate on corporate traffic. An independent train/validation/test
experiment with legitimate administration, QA, scanning and credential misuse
still has to measure that accuracy. Observationally identical legitimate and
compromised authenticated activity remains ambiguous.

The initial foothold is explicitly granted by a pinned client certificate. No
exploit, arbitrary shell, privilege escalation, persistence or external traffic
is involved. The only remote command destination is DMZ `10.10.10.10` to INTERNAL
`10.10.30.10:9443`. Guest forwarding stays disabled. Existing HTTPS443,
mTLS8443, IAM/DB/DNS and management services keep their separate purpose.

## Interface and process lifecycle

`lab02-data-agent.service` runs root-owned source as the dedicated locked
nonroot `lab02data` UID. It binds only that asset's data IP TCP9443. There is one
worker at a time, created by a real `execve` of the reviewed system Python and
`service.py worker --fd N`. The accepted TCP fd is inherited; the worker itself
performs mutual TLS and owns the authenticated session. It exits on EOF or at
the bounded lifetime. The parent kills a worker exceeding 22 seconds. There is
no command pool, shell, arbitrary executable, caller-supplied environment or
user-supplied argument/path/target. Eight requests including session opening,
256 request bytes and 8192 response bytes are hard bounds. Socket I/O timeout is
three seconds; session lifetime is twenty seconds.

Requests are newline-terminated JSON objects with **exactly** one field:

| Operation | Actual action | Bound |
| --- | --- | --- |
| `open_session` | First request after successful native mTLS; grants the controlled worker context | Exactly once |
| `inventory` | Worker calls the kernel `uname` syscall and returns its observed values | No caller arguments |
| `remote_inventory` | DMZ worker binds its data IP, connects to fixed INTERNAL9443, authenticates with a separate client leaf, opens a new real target worker and requests `inventory` | DMZ only, one fixed target |
| `read_fixture` | Opens the fixed root-owned read-only nonproduction fixture with `O_NOFOLLOW`, verifies inode/type/length/SHA and reads it | At most4096bytes, no caller path |

The bounded stimulus CLI is `client.py --source-ip <198.18.0.10|10.10.20.10>
--credentials <own-client-directory> inventory remote_inventory read_fixture`.
It always opens the session first. Its receipts are operator observations and
never native proof or learner labels. Client-1 is bound to EXT and client-2 to
USERS; client-3 belongs only to DMZ's outgoing native command service. Certificate
identity is authentication evidence, not a declaration of benign activity.

## Facts, independent evidence and clocks

Workers send JSON directly to the native journald socket. The capture retains
trusted `__CURSOR`, `__REALTIME_TIMESTAMP`, `_BOOT_ID`, `_PID`, `_UID` and
`_SYSTEMD_UNIT`. Parent stdout forwarding is deliberately avoided because it
would attribute the worker's events to the parent PID. Raw producer records
contain actual `/proc` boot/PID/startticks, monotonic and realtime timestamps,
socket endpoints and action outcomes. No scenario, attacker role, requested
state, controller event ID, or ground-truth state is included.

`collector.py capture` runs separately as root, reads only the fixed native
unit's journal and `/var/log/audit/audit.log`, and pins the raw artifacts in a
SHA256 manifest. It does not request an action or use controller logs as native
proof. Capture must start **before** any worker or action: wait for its
`capture_ready` stdout receipt. Its first/last audit counters must show no lost
or pending records; rotation/truncation, clock steps and oversized captures
abort the successful manifest. A capture refusing proof is an unavailable
measurement, never a q0 or successful result. Keep raw partial artifacts and
diagnose; do not reset audit loss counters to make a run pass.

`evidence.py` converts only corroborated records:

* `execution_context`: the exact successful audited worker EXECVE, actual UID,
  executable/argv, boot/PID and `/proc` startticks must agree. A root-owned worker
  reads its actual startticks; trusted journald binds that claim to its real
  sender PID. The kernel EXECVE time and native monotonic age independently
  constrain that process start; this is not a controller-supplied process ID.
* `discovery_action`: same worker/session plus an independently successful
  kernel `uname` syscall in that action's raw timestamp interval.
* `remote_connection`: actual outgoing DMZ worker socket tuple plus an
  independently successful kernel `connect` to INTERNAL9443.
* `remote_authentication` and `remote_session_open`: target's actual mTLS
  certificate/IP pin, same real receiver worker boot/PID/startticks/session,
  actual accepted tuple and independently audited parent `accept/accept4`.
  The connection ID hashes the actual client/server socket tuple; the auth
  session ID is minted by the target and returned over the authenticated
  connection. It is never accepted from a controller request body.

Raw journal cursor, audit serial IDs/raw hashes and clock-calibration hash are
retained in `provenance.jsonl`, separately from the exact canonical native
schema. Ordinary `lab02-api.service`, Apache, SSH, HTTPS443 or mTLS8443 are never
accepted as this service's command-session proof. A successful generic proxy
request cannot supply q4 evidence. Missing/ambiguous EXECVE, discovery syscall,
accepted socket, sender credentials or clock bounds refuses conversion.

Producer clocks can differ. For EACH producer/boot supply a measured calibration
with `method: reference-bracketed-native-clock`, at least two samples with
`reference_before_epoch`, `native_epoch`, `reference_after_epoch`, and explicit
`valid_raw_start_epoch` / `valid_raw_end_epoch`. The native clock is queried
between the reference timestamps; measurements bracket the entire capture.
Keep the actual query receipts with the experiment. An interval's offset is
`[reference_before-native, reference_after-native]`. Intersect the measured
intervals; a reversed/over250ms query, nonintersecting offsets, changed boot,
capture longer than300s or an unbracketed run is rejected. Conversion uses the
intersection midpoint and retains its uncertainty and all raw times. There is
no default zero offset and no alignment to collector receipt/window boundaries.
Uncertainty crossing a causal/window boundary remains a measurement limitation;
do not tune offsets to obtain a preferred state. Keep clock synchronization and
measurement overhead outside the attack evidence/learner features.

`fixture_read` needs independent audit of the fixed file open and the actual
byte-returning `read` on that fd. Default conversion retains it only as separate
provenance. Explicit collector `--include-collection` emits the canonical
`collection_action` for a separately reviewed local-collection profile; its
proof claim is `collection_only_no_remote_completion`. This can support q5
COLLECTION with the same worker's real execution context, not exfiltration
completion. `response_queued` always remains metadata only. Neither a local
read nor a queued TLS/application response proves TCP ACK or target application
receipt. A completed remote-transfer gate needs its own independent receipt
contract; HTTP200, `sendall` and native queue success are insufficient.

The fixed UID audit rule observes Python startup reads too. Keep captures short
and check loss/backlog counters. The parser is explicitly Linux x86_64 and
requires successful unambiguous native syscall records. It never flushes audit,
deletes unrelated rules or changes audit mode. Root/service-code compromise and
tampering with the privileged collector are outside this source-trust boundary;
a SHA pin preserves an independently obtained capture, not authenticity by
itself. Preserve raw capture ownership and operator acquisition provenance.

## Actual pilot and retained negative evidence

The first actual native pilot completed its fixed client requests and independent
14-second captures, but strict conversion refused both producers. Its seven DMZ
and four INTERNAL native journal records lacked `MESSAGE`: the emitter omitted
the final field's trailing LF. The [native Journal protocol](https://systemd.io/JOURNAL_NATIVE_PROTOCOL/)
requires that delimiter. The same trace independently showed DMZ's actual
INTERNAL9443 `connect` return `EINPROGRESS` (-115), which is not kernel completion.
[Python timeout mode](https://docs.python.org/3.12/library/socket.html#notes-on-socket-timeouts)
uses a nonblocking socket internally. These failed captures remain immutable;
client success was not substituted for native proof.

Only the owned `service.py` was then atomically updated, with root-private old
source backup and a separate version record. The old installation manifests and
CA/role credentials were preserved. The fixes add the native Journal field LF
and use blocking kernel connect under a three-second `SO_SNDTIMEO`, followed by
Python's three-second TLS/I/O timeout only after connect succeeds. Only the two
native units were restarted; existing business processes and boundaries stayed
unchanged. Their startup remains disabled.

The second actual pilot retained valid Journal messages, independently audited
successful connect0, measured per-boot clocks and actual operator acquisition
receipts. Its initial offline conversion exposed two additional timestamp
assumptions and refused again. Linux6.8 audit stores coarse realtime at syscall
**entry**, then emits a syscall record on exit; see the
[kernel context](https://raw.githubusercontent.com/torvalds/linux/v6.8/kernel/audit.h)
and [entry/exit implementation](https://raw.githubusercontent.com/torvalds/linux/v6.8/kernel/auditsc.c).
A blocking listener's accept entry preceded its eventual return by65seconds.
The worker's uname audit stamp also preceded Python's measured call by1.03ms.

The corrected offline mapper preserves every raw/audit/native timestamp. For
short actions it checks intersection with the one-sided `[audit-entry,
audit-entry+11ms]` bucket: a worst-case10ms prior tick at supported HZ>=100 plus
one millisecond serialization. This bound comes from
[kernel clock semantics](https://docs.kernel.org/core-api/timekeeping.html),
not the observed class or a preferred result. Both actual guest kernels were
independently confirmed HZ1000; the conservative supported bound still applies.
Multiple matches refuse. A completed accept instead requires a successful
return record inside the independently pinned root log slice, exact parent
PID/executable/UID and peer, returned fd equal to the child's audited inherited
fd, and both serial and physical byte order before the child EXECVE. Its old
entry epoch remains in provenance; it is never called its return timestamp.

Reconversion of the untouched second trace passed with four DMZ facts
(execution, discovery, remote connection, local collection) and four INTERNAL
facts (authentication, remote session, execution, discovery). This is native
observation/provenance proof, not classifier accuracy, attack intent, autonomous
agent effectiveness, completed exfiltration or production portability.
[Public diagnostics](validation/README.md) link both failed and successful
steps. All raw journals/audit, clocks and operator/control receipts stay outside
Git on F:. Actual first metadata/per-file/complete acquisition timestamps and
QPC durations are recorded independently of capture-end and controller responses;
the first pilot was not retrofitted with a fabricated receipt.

The next operator plan pins the actual four-file producer/capture matrix from
the exact reviewed initial-install and service-only-update receipts. Only the
approved service4373…→d8c1… transition is allowed; the live capture collector and
unused capture-side mapper remain their installed versions. Current offline
converter source hashes are recorded separately. Unknown live hashes refuse
before any clock/capture/stimulus. Approval pins normalize only repository
receipt CRLF/LF spelling; raw capture/fact/clock bytes are never normalized.
The [old source retention check](validation/native-old-source-retention-check-20261104.json)
confirms the original4373… public service source survives in both private
pre-update backups and original role stages, plus the actual actor-stage/history
pin. No old source body, private key or credential was exported for that check.

## Reviewed deployment sequence (no automatic apply)

1. Render `plan_deployment.py --asset DMZ --uid <reviewed-dedicated-UID>` and
   the INTERNAL equivalent. This tool only prints JSON; there is no apply
   mode. Verify actual system Python realpath, x86_64, UID/name exclusivity,
   existing audit rules/status and the enabled guest boundary verifier. Install
   auditd using the existing reviewed package path if absent; do not change a
   locked kernel audit configuration or silently reuse another account.
2. On the **EVE operator host only**, after source review, run
   `prepare_credentials.py --output /root/lab02-native-private-<unique-time>
   --uid <UID> --python-executable <verified-/usr/bin/python3.x>`. It loads the
   existing operator-only CA at
   `/root/lab02-corporate-private-20261104T142610Z/operator-only`, checks its
   enrolled public PEM SHA256, and signs distinct native leaves. It does not
   create another CA, deploy or print keys. Never run it on Windows/a guest.
   No CA private key is an output artifact. Keep the new private bundle outside
   Git; deploy only each asset's own leaf(s) and public CA. Do not reuse operator
   SSH, MGMT, Web-proxy, root-password or other role credentials.
3. Copy only the four runtime source modules from the plan into root-owned
   `/opt/lab02/native-state-sensor`; install config/certificate files at the
   fixed role paths, keys root:`lab02data`0640, and the fixed fixture root0444.
   Install the reviewed unit. No account has a login shell or writable source.
   The client source needs `client.py`, `service.py`, `contract.py` and only its
   own native client leaf/public CA. Preserve the existing controlled operator
   management boundary when placing these files.
   The concrete root-guest `install_guest.py` defaults to a validated plan and
   accepts only the exact selected-role staging tree and operator-reviewed
   `install-manifest.json` SHA from the signer receipt. Required arguments are
   `--asset`, `--stage`, `--manifest-sha256`, `--expected-boot-id` and
   `--expected-machine-id-sha256`. Its explicit `--apply` rechecks the current
   account/boot/machine/audit/port state, verifies root-owned staging source
   hashes and native certificate name/IP/EKU/key pairs, creates only fixed
   nonlogin UID/GID62020, installs new files with exact modes and reloads the
   systemd unit definitions. It never overwrites files, starts or enables a
   service. Preserve any partial failure for review; it does not remove accounts
   or unrelated files automatically.
4. Create a **new explicit reviewed** EDGE/DMZ/INTERNAL network profile for
   EXT/USERS→DMZ9443 and DMZdata→INTERNALdata9443, with exact reverse return
   tuples. No MGMT→native commands, new route/default/NAT, forwarding on DMZ or
   INTERNAL, broad established accept, firewall flush or additional external
   connectivity. Current persistence hash pins must be re-enrolled for that
   reviewed policy; never bypass an old verifier or edit its approved batch in
   place. Other services and Kali remain untouched.
5. Add only the owned dedicated-UID audit rule printed by the plan to its own
   rules file and kernel rules after review. Never `-D`, flush, reset counters,
   alter audit mode, or bulk-load unrelated rules. Verify exact rule and loss
   counters. Use the matching `-d` rule only for an explicit owned rollback.
   `install_guest.py --apply-audit` is a separate explicit stage: it requires
   exact already-installed file bytes and the enrolled account, audit mode1
   with zero loss/backlog, no native UID/rule-path conflict, and adds only that
   owned UID rule. It verifies that previous rules remain unchanged. It never
   starts a listener, flushes rules, changes audit mode or resets counters.
6. Verify the unit with systemd, root ownership/permissions/source/certificate
   hashes and exact native port/process/UID. Start it only after the new
   persistence profile verifies. Enable it only after packet and persistence
   checks pass. Native TLS success and denial tests must prove that server
   cert/client pin/IP mismatches and port8443 cannot open a command session.
7. Capture DMZ and INTERNAL independently before bounded stimulus; measure
   reference/native clocks before and after. Use `collector.py capture
   --output <new-root-private-directory> --seconds 30`. After the ready receipt,
   run the fixed client from its actual data-only source. Stop stimulus before
   capture ends; retain both raw manifests, raw journals/audit and independent
   operator GT separately. No all-seeing controller-generated native event file.
8. Run offline `collector.py convert --manifest <raw-capture.json> --calibration
   <measured-clock.json> --output <new-private-directory> --run-start-epoch
   <shared-reference-origin>`. Output is per-sensor native JSONL, exact core
   `collector.json`, and separate provenance/conversion artifacts. Merge the
   producer manifests only by copying their uniquely named pinned sensor files
   into one root-controlled acquisition bundle with the same reference origin;
   preserve each raw/clock/provenance manifest. Keep real first receipts in the
   telemetry ingest ledger; never replay snapshots with newly stamped receipts.
9. Apply the **separate** `native-policy-proposal.json` to a NEW reviewed profile
   so auth explicitly admits only `lab02-data-agent.service`. Do not overwrite
   v4. Run source admission/outcome gates with the canonical snapshot. Gates
   support model candidates, never force states. Existing q3/q4 require causal
   received history; do not borrow future snapshot facts or duplicate an old
   event to make a current window pass.
10. Only a measured real run establishes deployment success. Compare paired
    authorized-administration/credential-misuse observations, independent source
    and family/session held-out splits, calibrated confidence/abstention,
    confusion/FPR/state-transition errors and coverage before updating Article2.
    Do not describe a controlled EVE trace as production corporate validation.

The plan and signer are separate deliberately: inspect the complete concrete
account/files/audit/network/persistence changes before root applies anything.
Root source review authorized EVE-only signing and bounded account/file
installation. The existing CA private key stayed on EVE; only each target's own
native leaves were copied. After the separate native network/persistence
migration passed, explicit additive audit enrollment and owned-unit start passed
independent before/after pinned checks. Units remain disabled, no reboot or
activation probes were sent, and existing business PIDs/boundaries were unchanged.
An actual captured command/action pilot remains separate from this startup proof.

## Offline verification

From the lab root:

```powershell
..\..\.venv\Scripts\python.exe -m unittest discover -s tests -p test_native_state_sensor*.py -v
```

Tests cover fixed commands/session order/byte limits, dual pin/IP admission,
rejection of ordinary API units and false process claims, missing independent
EXECVE/discovery/connect/accept/read evidence, wrong clocks/capture digests,
replayed journal cursors, q5 noncompletion and the review-only installer. They
do not bind a socket, generate credentials, contact EVE or retrain a model.
