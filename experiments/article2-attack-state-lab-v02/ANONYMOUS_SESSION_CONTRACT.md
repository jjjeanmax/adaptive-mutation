# Anonymous sessions in enterprise observation correlation

An authenticated identity and a reliably linked set of observations are separate
facts. The enterprise context builder can correlate an anonymous server session
without declaring the source authenticated, trusted or authorized to test.

Only a trusted collector may supply the following binding, after checking the
application or proxy's actual server-side records. Identifiers shown here are
schema examples, not captured evidence.

```json
{
  "verified": true,
  "authority": "application",
  "entity_kind": "server_session",
  "namespace": "organization-a",
  "issuer_sensor_id": "api-edge-1",
  "server_session_id": "opaque-server-session-reference",
  "selector": {
    "sensor_id": "api-edge-1",
    "session_id": "opaque-server-session-reference"
  },
  "valid_from_epoch": 1700000000,
  "valid_until_epoch": 1700000060,
  "source_context": {
    "identity_verified": false,
    "principal_type": "unknown"
  }
}
```

`application` and `trusted_proxy` are the supported authorities for this entity
kind. Namespace, issuer sensor and server session identifier are mandatory and
form the entity key. A selector must include `sensor_id` and an event, request or
session key. Bounds are finite and their upper end is exclusive; the existing
explicit run-relative bounds are also supported. A binding cannot simultaneously
declare this anonymous entity kind and a principal, device or VPN identity.

The caller authenticates the log producer and verifies identifier provenance.
This module does not do that authentication. Client-provided cookies, request
headers, source addresses, role names and scenario ground truth cannot substitute
for the server-side record. Merely adding these fields to an event cannot create
a verified binding. A collector can explicitly bind a second sensor's event to
the same issuer/session when real server records prove that join; identifier
equality at a different sensor does not establish it automatically.

Successful output has `correlation.entity_verified=true`,
`basis=verified_server_session` and `entity_scope=session`. For compatibility,
`correlation.identity_verified` remains an alias for verified entity correlation.
That alias does **not** mean `events[].source_context.identity_verified`.
Anonymous session context always has the latter flag false and principal type
unknown, even when an input context claims otherwise. Correlation adds no source
identity trust bonus and cannot authorize QA/scanning/fuzzing. Independently
observed allowlist or other context flags retain their existing meaning.

Existing verified principal, VPN and endpoint bindings continue to work. Their
absent Source Trust identity flag retains the legacy identity-proof behavior,
while any explicit false flag wins when matching authorities agree on the entity.

The corporate profile uses `require_verified_entity`; the old
`require_verified_identity` profile setting remains a fallback. Old windows without
`entity_verified` also use the legacy correlation alias. Explicit new values take
precedence, including false. The existing applicability rejection reason is
retained for runtime compatibility. All source modality, delivery freshness and
model confidence requirements still apply.

An accepted state for this entity describes the observed session, not a verified
autonomous agent across unrelated sessions. A firewall flow or NAT record alone
does not establish one attacker behind multiple connections. Correlating those
connections requires additional actual NAT, DHCP, VPN, endpoint or other trusted
records. Unresolved observations still abstain rather than becoming benign, and
state transitions never bridge an abstention or missing window. This extension
does not establish accuracy on captured enterprise traffic; that needs a separate
experiment with independent ground truth and no ground-truth identity enrichment.
