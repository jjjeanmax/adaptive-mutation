"""M2 Source Trust Context: authorization is contextual, time-bounded and scope-bound.

An IP allowlist or corporate VPN is evidence of source context, not proof that
all activity from that source is legitimate. Unknown public sources are not
automatically attackers. A test source is authorized only when identity,
approved channel, active ticket, scope and time window all agree.
"""
from __future__ import annotations

KNOWN_PRINCIPALS={"customer","employee","service","tester","monitor"}
CONTEXT_FLAGS=("identity_verified","allowlisted","corporate_vpn","managed_device",
               "approved_ticket_active","scope_match","window_valid")

def assess_source_context(context, *, context_present=None):
    c=context if isinstance(context,dict) else {}
    # Strings such as "false" and numeric 1 must never confer authorization.
    # The telemetry adapter applies the same contract before feature extraction.
    if any(key in c and not isinstance(c[key],bool) for key in CONTEXT_FLAGS):
        raise ValueError("source context flags must be booleans")
    if context_present is not None and not isinstance(context_present,bool):
        raise ValueError("source context presence must be a boolean")
    identity=bool(c.get("identity_verified",False))
    allowlisted=bool(c.get("allowlisted",False))
    vpn=bool(c.get("corporate_vpn",False))
    managed=bool(c.get("managed_device",False))
    ticket=bool(c.get("approved_ticket_active",False))
    scope=bool(c.get("scope_match",False))
    window=bool(c.get("window_valid",False))
    principal=str(c.get("principal_type","unknown")).lower()
    known=identity and principal in KNOWN_PRINCIPALS
    approved_test=identity and (allowlisted or vpn) and ticket and scope and window
    score=(.25*identity + .15*allowlisted + .15*vpn + .10*managed +
           .10*ticket + .10*scope + .05*window + .10*known)
    return {
      "source_trust_score":float(score),
      "source_identity_verified":int(identity),
      "source_allowlisted":int(allowlisted),
      "source_corporate_vpn":int(vpn),
      "source_managed_device":int(managed),
      "source_ticket_active":int(ticket),
      "source_scope_match":int(scope),
      "source_window_valid":int(window),
      "source_authorized_test":int(approved_test),
      "source_known_principal":int(known),
      "source_untrusted_external":int(not identity and not allowlisted and not vpn),
      "source_out_of_scope":int(ticket and (not scope or not window)),
      "source_context_missing":int(not (bool(c) if context_present is None else context_present))
    }

def aggregate_source_context(events):
    rows=[assess_source_context(e.get("source_context",{}), context_present=e.get("source_context_present", bool(e.get("source_context")))) for e in events]
    if not rows:
        return {k:0.0 for k in (
          "source_trust_score_mean","source_trust_score_min","source_identity_verified_fraction",
          "source_allowlisted_fraction","source_corporate_vpn_fraction","source_managed_device_fraction",
          "source_ticket_active_fraction","source_scope_match_fraction","source_window_valid_fraction",
          "source_authorized_test_fraction","source_known_principal_fraction",
          "source_untrusted_external_fraction","source_out_of_scope_fraction","source_context_missing_fraction")}
    keys=("source_identity_verified","source_allowlisted","source_corporate_vpn","source_managed_device",
          "source_ticket_active","source_scope_match","source_window_valid","source_authorized_test",
          "source_known_principal","source_untrusted_external",
          "source_out_of_scope","source_context_missing")
    result={"source_trust_score_mean":sum(x["source_trust_score"] for x in rows)/len(rows),
            "source_trust_score_min":min(x["source_trust_score"] for x in rows)}
    for key in keys:
        result[key+"_fraction"]=sum(x[key] for x in rows)/len(rows)
    return result
