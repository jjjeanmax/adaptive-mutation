# Bounded operator path for USERS

Status: source, failure-boundary fixtures and a reviewed provisioning plan.
Read-only inspection of the existing EVE 7.4 host found that running nodes1–5
use VNC with no explicit serial device. Their native VNC sockets bind wildcard
IPv4/IPv6; the wrapper's native Telnet listener also binds a wildcard IPv6
address. This is not the loopback serial transport required below. Nodes6/7
were stopped during that inspection; their proposed serial path still needs
actual boot verification. Preparing the plan changed no EVE configuration.

The actor nodes keep **one data NIC and no guest SSH**. The controller connects
to the pinned EVE host over SSH, discovers the actual running node6/7 QEMU
process and its serial listener, and opens an SSH `direct-tcpip` channel to that
**existing loopback listener**. It creates no listening socket or port forward
visible to the network. It validates the exact lab UUID, node, MAC, executable,
runtime root/cwd, start ticks and owned listening socket. It never calculates
ports from node IDs. Wildcard listeners, missing serial data, extra NICs,
duplicate processes and changed process identity cause refusal. If EVE binds
the console to `0.0.0.0`, stop and review its native console binding first;
connecting to that port via localhost does not turn it into a loopback listener.

## Explicit serial provisioning plan

[`operator-serial-plan.json`](operator-serial-plan.json) freezes the reviewed
append-only options for the existing stopped USERS6 and ATTACKER7. Keep their
EVE Console setting `vnc`, preserve the existing QEMU machine/CPU/boot/display
options, and append exactly one corresponding line through the authorized UI:

```text
USERS6:
-chardev socket,id=lab02opusers,host=127.0.0.1,port=43123,server=on,wait=off,telnet=on -serial chardev:lab02opusers

ATTACKER7:
-chardev socket,id=lab02opattacker,host=127.0.0.1,port=43137,server=on,wait=off,telnet=on -serial chardev:lab02opattacker
```

These ports are explicit new operator assignments, not calculated or inferred
ports of existing VMs. Before editing and boot, verify that both ports have no
listening owner in either TCP family and that the existing options contain no
serial/chardev arguments. Do not duplicate these options or replace the existing
prefix. The loopback listener is provisioned by QEMU during a separately
authorized boot; running the operator helper creates no listener.

After boot, verify actual argv, runtime, MAC, PID/start ticks, shared host netns
and the QEMU-owned socket. The existing guard must still discover and validate
exactly one serial device and one `127.0.0.1` listener. The plan file is not read
as a substitute for this discovery. Wildcard/missing/duplicate serial devices
remain refused. No new guest NIC, SSH service or permissive guard is needed.

This plan applies no host firewall change and does not contain native wildcard
VNC exposure. That requires a separate audit of the real HTML/guacd proxy path;
do not install a broad non-loopback DROP rule that might break that path. The
native wildcard Telnet wrapper is not selected as the operator transport.

`inventory` performs read-only discovery. `health` performs a fixed hostname,
unprivileged account, MAC and IPv4 check. `normal` is allowed only on USERS6
and invokes precisely the existing three-request HTTPS client, with a 30-second
guest timeout. There is no arbitrary command, URL, repeat count or attack action.
The shell must be exclusively idle and already auto-logged-in as `lab02`;
the controller sends no username/password or Ctrl-C and does not displace an
HTML console client. Close that client before using the operator helper.

Use the EVE host's newly verified address and its existing pinned host-key file.
The two enrolled addresses are `.10` (selected static address) and `.129`
(previous observed DHCP address); neither is assumed currently reachable.
For example, from a Python environment already containing Paramiko:

```powershell
python operator_console.py inventory --node 6 --host 192.168.125.10 `
  --known-hosts F:/Recherche/EVE-NG/bootstrap/known_hosts
python operator_console.py health --node 6 --host 192.168.125.10 `
  --known-hosts F:/Recherche/EVE-NG/bootstrap/known_hosts
python operator_console.py normal --node 6 --username alice `
  --known-hosts F:/Recherche/EVE-NG/bootstrap/known_hosts
```

SSH authentication uses an interactive hidden prompt, an explicitly selected
operator key file, or the scoped `LAB02_EVE_OPERATOR_PASSWORD` environment
variable via `--password-env LAB02_EVE_OPERATOR_PASSWORD`. No password is an
argument or console command. Host trust uses `RejectPolicy`, never automatic
host-key acceptance. Raw terminal output and transport exception text are not
printed or published. Output is a sanitized **operator/control receipt**;
retain it in the private operator journal, outside observations and model input.
Only actual target service logs are observations.

## Graceful actor maintenance

The fixed `poweroff` action uses the same process/socket and guest identity
checks as `health`, then schedules exactly one guest-local poweroff after three
seconds. It accepts no command, unit, delay, destination or root filesystem
argument. The receipt confirms the request only; verify absence of the same
QEMU process/open COW users separately before offline staging. It neither stops
another EVE node nor reports successful shutdown merely from the request.
The short delay lets the bounded console receipt complete before shutdown.

## Offline normal-client staging

`stage_users_offline.py` runs locally as root on EVE. It requires an actual
first-booted, subsequently stopped **node6 mutable runtime COW** at the fixed
lab path. It never creates the EVE runtime or edits a sealed/shared source.
Review/discover the directory and current COW SHA before invoking it. First
boot is needed so the native `lab02` account and hostname exist; if the runtime
has not been created by EVE, the helper refuses rather than guessing it.

It rechecks absence of QEMU/open-file users, the exact four-layer qcow2 chain
and enrolled source hashes; verifies a private COW backup; then customizes only
that COW with networking disabled. Standard image locking remains enabled.
Keep the node stopped throughout this explicit maintenance operation. On any
failure, retain the private backup/logs and do not restart or silently retry.
There is no automatic restore, overwrite, deletion, rebase or node start.

The only credential deployed is the selected `alice` **or** `bob` entry from
the SHA-verified private bundle. The public CA and exact reviewed normal-client
revision are staged; CA keys, the other user's password, models, labels and GT
are excluded. The credential file is owned by native `lab02`, mode0600. No
secret content enters argv, console commands, stdout or the source repository.

An explicit optional `--configure-lab-dns` stages one owned resolved drop-in to
the authoritative INTERNAL DNS `10.10.30.10` for `lab.test`, with no fallback
resolver. It changes no NIC, route, firewall or SSH setting. Check effective
DNS and real routed UDP/TCP53 delivery after boot; configuration alone is not
a DNS measurement. Existing owned destinations cause refusal.

```bash
sudo python3 stage_users_offline.py \
  --runtime /opt/unetlab/tmp/0/94871580-6c4a-417b-bd0b-ef8751df3ce3/6 \
  --expected-runtime-sha256 ACTUAL_REVIEWED_COW_SHA256 \
  --operator-bundle /root/lab02-corporate-private-20261104T142610Z \
  --normal-client /root/reviewed-deployment/corporate-services/normal_client.py \
  --username alice --configure-lab-dns
```

These are deployment examples, not executed operations. Guest identity is an
operator targeting guard, never a Source Trust or attack-state assertion.

## Bounded HTTPS development exercises

`operator_console.py exercise --node 6 --mode MODE` adds four fixed development
sequences for the existing USERS guest and its own private Alice credential:

| Mode | Requests | Required HTTP outcomes |
| --- | --- | --- |
| `normal` | 3 | session 200, login 200, own items 200 |
| `normal_retry` | 4 | session 200, one invalid login 401, valid own login 200, own items 200 |
| `route_probe` | 9 | session 200, eight fixed unmatched GET routes 404 |
| `credential_probe` | 9 | session 200, eight fixed invalid own-account logins 401 |

An unexpected outcome fails the exercise; it is not declared an attack or a
successful experiment. The client keeps CA verification, disables environment
proxies and redirects, and emits only method/route/status/elapsed summaries.
Passwords, response bodies/headers, cookies and exception text are excluded.
The guest client has a 28-second alarm and the fixed shell command a 30-second
timeout. No arbitrary target, URL, path, shell command or extra request count
is accepted. Existing process/MAC/namespace/owned-loopback and guest identity
guards run before the sequence. Node7 and Bob are refused for this action.

The source is SHA-pinned in `operator_contract.py`, compressed and encoded into
one allowlisted console command. Its nonce frame stays below the canonical
TTY line limit. No guest file or sealed image is overwritten; the enrolled
`normal_client.py` and its hash remain unchanged.

The four live modes ran once each on 2026-11-04 in a declared development pilot.
The frozen operator plan, baseline and four subsequent snapshots are retained
outside Git. Independent target journal increments confirmed 25 HTTP requests
and 11 IAM attempts with the predeclared statuses. The first-receipt polling
adapter produced 36 events in six windows; see
[`four-modes-polling-20261104T181723Z.json`](../corporate-services/validation/four-modes-polling-20261104T181723Z.json)
and the separate source-count and frozen-model replay receipts beside it.
This pilot supplies no independent per-window state ground truth, model fitting,
calibration, accuracy or statistical superiority result.

Before another run, freeze the intended development capture plan and take its
baseline. Keep mode
names and operator receipts outside collector input. A route sequence can be
authorized QA or unauthorized activity: the mode is not an intent label,
identity binding, Source Trust assertion, q-state or proof of autonomy. Future
ground truth requires separate action outcomes and independent target audit.
