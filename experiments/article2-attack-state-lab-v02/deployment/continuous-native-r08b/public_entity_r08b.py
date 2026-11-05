"""Public observable-session identities, never private actor/case identities.

An authenticated server session can be bound to an audited SERVER process.
That does not identify a physical client agent or prove benign intent. Native
mTLS and HTTP LDAP namespaces stay distinct without independent linkage.
"""
from __future__ import annotations

import hashlib
import json

from authorization_evidence import ContextAdmission


def binding(*, namespace, principal, certificate, issuer, session, scope, boot=None,
            process=None, evidence_refs=(), resolved=True):
    authenticated = resolved and bool((principal or certificate) and issuer and session)
    anonymous = resolved and not principal and not certificate and bool(issuer and session)
    quality = ("verified_session_process_lineage" if authenticated and boot and process else
               "verified_authenticated_session" if authenticated else
               "anonymous_session" if anonymous else "unresolved_aggregate")
    selector = {"namespace": namespace, "issuer_sensor_id": issuer, "server_session_id": session,
                "principal_id": principal, "actor_certificate_sha256": certificate}
    identifier = ("entity-r08b-"+hashlib.sha256(json.dumps(selector, sort_keys=True,
        separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")).hexdigest()
        if authenticated or anonymous else None)
    return {"schema_version": 1, "public_entity_id": identifier, "namespace": namespace,
        "quality_tier": quality, "principal_id": principal if authenticated else None,
        "actor_certificate_sha256": certificate if authenticated else None,
        "issuer_sensor_id": issuer if resolved else None, "server_session_id": session if resolved else None,
        "target_scope_id": scope, "server_boot_id": boot, "server_process_ref": process,
        "actor_multiplicity": "one_authenticated_session" if authenticated else "unresolved",
        "physical_client_agent_proved": False, "cross_channel_join_proved": False,
        "evidence_refs": sorted(set(ref for ref in evidence_refs if isinstance(ref, str) and ref))}


def native_binding(fact, provenance):
    # Registry registration/approval is separate from actual mTLS session
    # identity. A verified peer certificate can identify this observed session
    # even when authorization context is unavailable.
    known = provenance.get("origin_authentication_ref") is not None and provenance.get("original_actor_certificate_sha256") is not None
    return binding(namespace="native_mtls_session_r08b", principal=provenance["assessment"]["principal_id"],
        certificate=provenance["original_actor_certificate_sha256"], issuer=provenance["origin_authentication_issuer"],
        session=provenance["origin_server_session_id"], scope=fact["asset_id"], boot=fact["boot_id"],
        process=fact["process_ref"], resolved=known,
        evidence_refs=[provenance.get("origin_authentication_ref"), provenance.get("actual_transport_authentication_ref"),
                       *provenance["complete_native_chain_event_ids"], fact["event_id"]])


def get_public_entity_binding(authorization, event_id):
    """Read only from independently admitted, immutable source provenance."""
    if not isinstance(authorization, ContextAdmission):
        raise ValueError("public entity binding requires protected typed source admission")
    value = authorization.provenance.get("public_entity_bindings", {}).get(event_id)
    if not isinstance(value, dict):raise ValueError("public observable entity binding unavailable")
    return value
