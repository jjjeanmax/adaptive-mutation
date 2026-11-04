# Native-v2 public-source staging only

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
