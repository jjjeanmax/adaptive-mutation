"""M2: context-aware session summaries; no identity is inferred from IP alone."""
from collections import defaultdict
from source_trust import aggregate_source_context

def analyze_sessions(events, profiles=None):
    profiles = profiles or {}; grouped = defaultdict(list)
    for event in events:
        grouped[(event.get("subject_id","unknown"),event.get("session_id","unknown"))].append(event)
    results=[]
    for (subject,session),rows in sorted(grouped.items()):
        rows.sort(key=lambda e:(e.get("occurred_s",0),e.get("received_s",0)))
        profile=profiles.get(subject,{})
        routes={e.get("route","unknown") for e in rows if e.get("route","unknown")!="unknown"}
        roles={e.get("role","unknown") for e in rows}
        known=set(profile.get("known_routes",[])); allowed=set(profile.get("allowed_routes",[]))
        results.append({"subject_id":subject,"session_id":session,"event_count":len(rows),
          "route_count":len(routes),"new_routes":sorted(routes-known) if known else [],
          "routes_outside_declared_scope":sorted(routes-allowed) if allowed else [],
          "role_values":sorted(roles),"source_trust":aggregate_source_context(rows),"profile_available":bool(profile),
          "profile_sample_count":int(profile.get("sample_count",0)),
          "profile_applicable":bool(profile) and int(profile.get("sample_count",0))>=int(profile.get("minimum_samples",5)),
          "interpretation":"context_deviation_requires_review" if (known and routes-known) or (allowed and routes-allowed) else "no_context_deviation_observed"})
    return results
