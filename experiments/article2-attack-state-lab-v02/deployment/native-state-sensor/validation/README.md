# Native preflight, 2026-11-04

The pinned Windows operator key authenticated in memory through SOC to DMZ and
INTERNAL. No key/agent forwarding, guest writes, service actions, firewall/audit
mutations, VM/UNL/API/Kali changes or raw audit-body reads were performed.

The sanitized [receipt](read-only-native-preflight-20261104T173053Z.json) confirms
on both nodes:

* `lab02data` name/group and UID/GID62020 are unused; choose62020 for the new
  fixed nonlogin account. Installer must repeat the account check before apply.
* Native target source/config/fixture/unit/rule paths are absent; TCP9443 has
  no listener. Expected data/MGMT addresses are present.
* Python realpath `/usr/bin/python3.12`, x86_64, CLK_TCK100, systemd255.
* auditd package3.1.2 is active/enabled; kernel AUDIT/AUDITSYSCALL enabled,
  kernel audit mode1, lost0, backlog0, zero loaded syscall rules. The unsupported
  `auditd -v` probe returned2; package version is the successful version source.
* `/var/log/audit/audit.log` is root-owned0640; audit rule directory root0750.
  Logging is ENRICHED; parser regression preserves complete GS-enriched raw
  records while matching original kernel fields only.

Clock queries are preflight diagnostics, not run calibration. DMZ and INTERNAL
offsets differ; collect per-boot reference-bracketed samples before and after a
real run. Machine identity hashes and public SSH fingerprints are in the receipt.
Existing EVE CA metadata was not freshly read in this guest preflight; preparation
must still verify the pinned existing public CA on the operator host.

Subsequent reviewed [source installation](native-source-install-20261104T174421Z.json)
and independent [postcheck](native-source-postcheck-20261104T174759Z.json) confirm:

* Existing public CA pin verified on EVE, new distinct native leaves signed only
  there; no CA private key or operator private SSH key exported. Only the exact
  selected-role manifest tree was relayed in memory to its own target.
* Both fixed62020 accounts are locked with nologin/nonexistent home; source,
  fixture, config, public cert and own-role private-key metadata match reviewed
  ownership/modes. Private key bodies/hashes are absent from these public receipts.
* Both units are loaded but inactive/disabled, no9443 listener, no new audit
  rules, audit lost/backlog remain0. This is an installation check, not an
  estimator accuracy result or a native q3/q4/q5 action experiment.

The initial DMZ installer PLAN imported its contract and created a Python cache,
so the strict second stage scan refused before account/file installation. The
exact owned cache and old installer were preserved in separate root-private
backups after containment/content checks. Scoped bytecode suppression and a
regression fixed the installer; fresh PLAN/APPLY then succeeded on both assets
using the same role certificates/manifests. No whitelist was loosened.

After the independent native network/persistence migration passed, the
[audit/start receipt](native-audit-start-20261104T175144Z.json) records explicit
additive UID62020 audit enrollment and start on both targets. Fresh pinned
connections verified exactly one owned audit rule per node, zero lost/backlog,
real UID quartet62020/executable/cgroup/PID and exactly one data-IP9443 listener.
Both units remain disabled. The new native boundary helper/profile/actual nft
fingerprint, boot/machine and all SSH/network/audit/WAF/API/DB/LDAP/DNS business
PIDs/invocation IDs/start times remained unchanged. No traffic, TLS probe,
enable, reboot, CA operation, VM/Kali operation or attack-state claim belongs to
that activation step. Native action captures and classifier results are separate.

Actual native pilot receipts, kept separate from classifier metrics:

* [First raw/clock acquisition](native-pilot-20261104T180119Z.json) and
  [strict conversion refusal](native-pilot-first-conversion-20261104.json):
  fixed controller responses completed, but native Journal MESSAGE missing and
  kernel remote connect returned-115. Raw traces and failed attempts retained.
* [Owned service-only source update](native-service-two-fix-update-20261104T180822Z.json):
  native Journal terminal LF and bounded blocking kernel connect fixed, with
  private old-source backup/new version record, original manifests preserved,
  native-only restart, unchanged business/network/boundaries and no CA rotation.
* [Second raw/clock/actual-receipt acquisition](native-pilot-20261104T180927Z.json)
  and [initial mapper refusal](native-pilot-second-conversion-20261104.json):
  MESSAGE present and kernel connect0; syscall-entry/coarse-clock assumptions
  were then diagnosed from independent raw evidence.
* [Kernel clock applicability](native-kernel-audit-clock-preflight-20261104.json)
  confirms both running6.8 guest kernels have AUDIT/AUDITSYSCALL and HZ1000.
* [Strict reconversion with correct audit semantics](native-pilot-second-conversion-correct-audit-semantics-20261104.json)
  passed four canonical facts per producer. Audit entry epochs and root slice
  fd/parent/serial/byte-order proof remain in separate provenance. No raw/native
  event time was changed and no additional traffic was required for conversion.

These receipts assert measured source/acquisition/projection behavior only. They
contain no state labels, classifier metrics or declaration of enterprise accuracy.

[Old source retention](native-old-source-retention-check-20261104.json) independently
read-verifies the original public service4373… source SHA in both root-private
pre-update backups and original per-role stages. The staged actor source pin and
successful second pilot's frozen helper-source assertion retain the old actor
code lineage without opening the USERS console again or exporting source bodies.
Future operator plans separately pin the exact approved live producer/capture
matrix and current offline converter source. An unknown live hash is covered by
a regression proving refusal before clocks, capture or a traffic-helper call.
