# Native-v2 staged rollout receipts

The [2026-11-04 source-stage receipt](native-v2-public-source-stage-20261104T192528Z.json)
records explicit approved source staging through pinned Windows→SOC→DMZ/INTERNAL
SSH, with the management key loaded only in memory and no agent forwarding.

Each new `/opt/lab02/native-state-sensor-v2` is canonical root-owned0755 and
contains exactly seven public source modules, root0644, including the byte-exact
shared `authz_context.py`. There are no symlinks, cache files or unreserved extras.
All modules passed AST parsing. Runtime-only modules imported under `-B` without
loading context; offline teacher modules were AST-checked only on the guests.
The installed v1 contract/service source pins were independently confirmed.

The unit, source pins and manifest are staged only under the new root-private
`/root/native-v2-source-stage-20261104T192528Z`. Unit syntax verification passed.
No `/etc` file, context registry, TLS credential, installed unit, daemon reload,
start/stop/restart/enable, audit or network operation was performed.

SSH/network/audit/native-v1 and applicable DB/DNS/WAF process identities were
unchanged before/after. INTERNAL API and LDAP were deliberately excluded from
that comparison because root was independently recovering those two services;
this source-only operation did not access or control either service.

The later [context/unit installation receipt](native-v2-context-install-20261104T194030Z.json)
records the separately authorized PLAN then APPLY on both guests. New protected
context files and the v2 unit were installed and systemd reloaded. Only DMZ
received its own `dmz_svc_tr` client key, relayed in memory; INTERNAL received no
client key. No QA, CA or authorization-issuer private key was exported. All
business services, including the recovered INTERNAL LDAP/API, retained their
PID/InvocationID, audit loss remained zero and the native boundary fingerprint
was unchanged. V1 files remain untouched. No service activation or traffic was
performed; `tr-01` was an installation-time registry, not a valid future run.

The [offline reader version record](native-v2-offline-empty-reader-version-20261104.json)
distinguishes the original staged teacher source from the later offline fix for
an idle sibling's SHA-pinned empty raw Journal/audit streams. All other files
remain nonempty, and an entirely empty episode is refused before publication.
Single inventory/read with empty INTERNAL teacher replay passed, as did all
66 native source regression tests. This did not change live runtime/capture
source or reinterpret an older pilot.

The [19:43 development activation receipt](native-v2-development-activation-20261104T194329Z.json)
records a later explicitly authorized switch of only the two owned native units:
v1 stopped, v2 started, both disabled for automatic boot. The original EVE
`tr-11` signed registry replaced the installation-time `tr-01` atomically, with
the old bytes preserved in new root-private backups. Each role has exactly one
data-IP9443 listener in its v2 cgroup, running under UID62020. Business process
identities, private key bytes, legacy transport, audit state and network policy
were unchanged. The activation did not capture data or send a client operation.
This development slot is separate from the later independent main cohort run.
