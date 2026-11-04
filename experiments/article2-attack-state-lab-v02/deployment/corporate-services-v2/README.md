# Corporate API authorization context V2

This is source for a separate measured producer and admission path, not a deployed service, a corporate cohort, or a performance result. It preserves `corporate-services/corporate_api.py` and its V1 journals. The immutable base SHA256 is `f197c2dd5fed016d59e913ff447e1076738be0d23abeb331b759dbbdb7f71cca`.

`corporate_api_v2.py` wraps the real base PostgreSQL session store and LDAP authenticator per request. A successful LDAP bind must commit a new server-generated session ID. Later requests revalidate that session in PostgreSQL. A failed credential attempt retains any existing authenticated source session; the attempted account remains an object. Thus one actual QA login followed by eight failed credential checks retains the QA source principal. The wrapper rejects extra login fields through the unchanged base. Client headers never supply identity, tickets, roles, modes, authorization flags, or attack labels.

The source records one ordered private `requests.jsonl` with actual before/after session IDs, authentication outcomes and authentication evidence references, plus the base application's canonical route. Arbitrary paths are hashed using the unchanged normalization exposed as `api_contract.canonical_route()`. An issuer must scope those exact canonical routes and methods on asset `DMZ.API`; an authentication action is `/api/login`, `POST`. Raw paths, queries, passwords, bearer cookies and response item contents are not logged. Actual failed target credentials are distinct from the source principal. The mTLS certificate here authenticates the DMZ transport, not the end user, and is not substituted for their LDAP identity.

Each case starts a new process and producer UUID under `/var/lib/lab02-api-v2/<case UUID>/<producer UUID>`. The separate systemd `StateDirectory` has mode 0700 below protected `/var/lib`; the V1 `/var/log` paths remain unchanged. A registry is verified once before listening and held fixed for that process. Cookies outside that process's server-side ownership ledger establish a fresh anonymous session, including V1 cookies. No previous-case authenticated identity is silently inherited. Original V1 DB session rows and logs are not rewritten. The complete V2 prefix, including the successful login, is required to admit later authenticated requests. Unknown but successful LDAP principals remain raw authentication truth; absent registry identity, their correlation remains an anonymous server session and Source Trust remains unavailable.

`capture_observations_v2.py` is an explicit read-only acquisition path. On the Windows operator it uses the pinned SOC→INTERNAL SSH route, the existing Windows management key without forwarding, and no first-use trust. On INTERNAL its installed root-owned source verifies the active unit, actual PID/argv/executable/boot/network namespace, source digests and exact private log owner/mode. It checks the registry is unchanged and replays the complete journal. Current process attribution is limited to this new V2 prefix. Hashes and SSH custody do not prove an uncompromised producer.

`prepare_windows.py` independently verifies registry signatures and issuer/key pins, replays session transitions and recomputes every HTTP/auth assessment from the actual source principal, canonical action and raw server time. Serialized flags must agree; they are never the authority. Authenticated bindings use actual issuer/SID plus canonical registry principal and real LDAP evidence reference. Anonymous sessions remain identity-false. Derived bindings and windows are rebuilt and compared on every load before features. The loader returns the shared typed `ContextAdmission`, not a caller-supplied admission boolean.

## Source interface

`prepare(input_index, input_index_sha256, output, window_seconds=1.0)` creates a new private directory outside Git. The externally pinned input JSON has exactly these fields:

```json
{
  "schema_version": 2,
  "kind": "independently_pinned_api_authorization_preparation_inputs_v2",
  "profile": "ABSOLUTE_PRIVATE_PROFILE.json",
  "profile_sha256": "SHA256",
  "issuer_id": "independent-issuer",
  "public_key_sha256": "PINNED_ED25519_SPKI_PEM_SHA256",
  "reference_epoch": 0.0,
  "source_pins": {
    "producer_sources": {"base": "SHA256", "wrapper": "SHA256", "contract": "SHA256", "authz": "SHA256"},
    "capture_source_sha256": "SHA256"
  },
  "captures": [{"directory": "ABSOLUTE_PRIVATE_CAPTURE", "manifest_sha256": "SHA256"}]
}
```

The profile must explicitly enroll `native_authorization_contract` with schema version 1, the shared `authz_context.DUAL_USE_MODE`, issuer ID and public key hash. This contract name is shared with native context admission even for an HTTP-only capsule. `reference_epoch` is the independently selected common Windows reference used by both API and native producers, not a case boundary derived from a truth label. Every occurrence is mapped from its original target epoch with the actual minimum-RTT clock measurement; original first-complete operator receipt is retained. Negative/impossible ordering is rejected, never clamped or retimed. Clock uncertainty and unknown absolute UTC accuracy remain in the captured evidence.

`load_prepared(root, manifest_sha256, expected_inventory=None, expected_windows_sha256=None)` returns `(windows, profile, None, manifest, ContextAdmission)`. Kind is `measured_api_authorization_snapshot_first_receipts_v2`. The exact manifest payload inventory includes copied profile, complete unchanged captures with signed registries/public keys and protected rows, plus recomputable events/bindings/windows. Training must reserve every payload path/digest from independent cohort-index metadata before opening any held-out bodies, and call this loader for mandatory re-admission. Labels and operator truth remain separate inputs. These polling snapshots do not claim continuous sensor delivery or online decision latency.

## Rollout protocol (not executed)

1. Review source and tests. Create a separate root-owned `/opt/lab02-services-v2/release-v2` with `corporate_api_v2.py`, `api_contract.py`, `capture_observations_v2.py`, shared unchanged `authz_context.py`, and the verified V1 source copied as `corporate_api_base.py`, mode 0644. Enroll all five relevant source digests independently. Do not edit or replace the V1 release.
2. Install an independently signed Ed25519 registry and public PEM under root-owned protected `/etc/lab02-api-v2`, with no writable ancestors. Create a protected case environment containing a fresh opaque case UUID, issuer and pinned public-key digest. The issuer signing key stays with its independent issuer; it is not a target-service file. Registry scopes describe authorized work, never state labels or split membership.
3. Review/install `lab02-api-v2.service`. The template requires the existing guest-boundary verification, PostgreSQL and loopback LDAP services. It conflicts with V1 on the same listener. Activation is a separate coordinated step: preserve V1's service/logs and deliberately stop it before starting V2. Keep the established `10.10.30.10:8443` listener, server certificate/mTLS CA, Unix PostgreSQL socket, loopback LDAP, DNS and DMZ Apache WAF unchanged. Do not enable/start this source unit as part of preparation.
4. For each case, fix registry bytes first, start a new process/UUID, verify private metadata and current PID/source custody, perform actual authentication and activity, then capture the complete prefix with explicit source pins. Finish acquisition before changing that registry or producer. A restart or case change requires a new capture series. No raw log is relabeled under a new source revision.
5. Prepare a private self-contained capsule with the common reference epoch and pinned profile. Only admitted observations become model features. Independent labels/cohort splitting/calibration/scoring follow separately; this change neither fits a model nor upgrades existing results.

`stage_release.py --output NEW_ABSOLUTE_PRIVATE_DIRECTORY` creates this exact release/unit bundle and `source-pins.json` without guest access, registry generation, credentials or activation. It refuses an existing destination. Transfer/install remain separate reviewed operator steps. After installation use `capture_observations_v2.py --collect --case-id ACTUAL_CASE_UUID --producer-id ACTUAL_PRODUCER_UUID --pins PRIVATE_SOURCE_PINS --output NEW_PRIVATE_CAPTURE`; case/producer IDs must come from the actual protected producer metadata, not a guessed process or old V1 journal.

Run the source fixture suite from the repository root:

```text
.venv/Scripts/python.exe -m unittest discover -s experiments/article2-attack-state-lab-v02/deployment/corporate-services-v2/tests -p test_api_v2.py -v
```
