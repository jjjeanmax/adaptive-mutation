"""Feature assembly for the integrated r07 pipeline. Ground truth never enters this module."""
from collections import defaultdict
import numpy as np
from telemetry_adapter import normalize_events
from behavior_features import extract_behavior_features
from session_analysis import analyze_sessions
from sequence_model import extract_sequence_features
from source_trust import aggregate_source_context

P1=("event_count","http_event_count","auth_attempts","auth_failures","status_4xx_fraction","post_fraction","target_diversity","rate_per_s")
P2_BASE=P1+("route_diversity","new_route_fraction","method_entropy_bits","route_entropy_bits","status_entropy_bits","object_diversity","new_object_count","operation_entropy","session_route_diversity","flow_event_count","flow_host_diversity","flow_port_diversity","flow_ports_per_host","flow_hosts_per_port","flow_port_entropy_bits","endpoint_event_count","endpoint_target_diversity","endpoint_object_diversity","endpoint_external_target_fraction")
SOURCE_TRUST_FEATURES=("source_trust_score_mean","source_trust_score_min",
 "source_identity_verified_fraction","source_allowlisted_fraction","source_corporate_vpn_fraction",
 "source_managed_device_fraction","source_ticket_active_fraction","source_scope_match_fraction",
 "source_window_valid_fraction","source_authorized_test_fraction","source_known_principal_fraction",
 "source_untrusted_external_fraction","source_out_of_scope_fraction","source_context_missing_fraction")
P2_BASE=P2_BASE+SOURCE_TRUST_FEATURES
P2=P2_BASE+("anomaly_score",)
P3=P2+("previous_route_growth","previous_target_growth","previous_operation_change","rolling_route_diversity","rolling_target_diversity","transition_diversity","repeat_transition_fraction","inter_event_gap_mean_s","inter_event_gap_cv","operation_switches")

# Separate opt-in schema. The legacy tuples above remain the feature contract
# of every frozen bundle; extra dictionary keys never enter their X matrices.
CORPORATE_FEATURE_SCHEMA_ID="corporate-native-counts-v1"
CORPORATE_NATIVE_COUNT_FEATURES=("endpoint_execution_context_count",
 "endpoint_discovery_action_count","endpoint_remote_connection_count",
 "auth_remote_session_open_count","endpoint_collection_read_count")
CORPORATE_FEATURE_SETS={"P1":P1,"P2":P2+CORPORATE_NATIVE_COUNT_FEATURES,
 "P3":P3+CORPORATE_NATIVE_COUNT_FEATURES}
CORPORATE_P2_BASE=P2_BASE+CORPORATE_NATIVE_COUNT_FEATURES

def _corporate_counts(events):
 # Count typed observations only. Native admission/source verification belongs
 # BEFORE vectorization; these counts do not establish a state or an outcome.
 pairs=(("endpoint","execution_context"),("endpoint","discovery_action"),
        ("endpoint","remote_connection"),("auth","remote_session_open"),
        ("endpoint","collection_action"))
 return {name:sum(e["source"]==source and e["operation"]==operation for e in events)
         for name,(source,operation) in zip(CORPORATE_NATIVE_COUNT_FEATURES,pairs)}
def _entropy(xs):
 from collections import Counter
 from math import log2
 c=Counter(xs);n=sum(c.values())
 return -sum(v/n*log2(v/n) for v in c.values()) if n else 0.0
def vectorize_records(records):
 histories=defaultdict(lambda:{"routes":set(),"targets":set(),"last_op":None})
 result=[]
 for r in sorted(records,key=lambda x:(x["family_id"],x["window_index"])):
  norm=normalize_events(r["events"])
  ev=norm["events"]; b=extract_behavior_features(ev); s=extract_sequence_features(ev); sessions=analyze_sessions(ev)
  http=[e for e in ev if e["source"] in ("http","waf","api")]
  ops=[e["operation"] for e in ev];routes={e["route"] for e in http};targets={e["target"] for e in ev}
  gaps=np.diff(sorted(e["occurred_s"] for e in ev))
  h=histories[r["family_id"]]
  f={**b,**aggregate_source_context(ev),**_corporate_counts(ev),"operation_entropy":_entropy(ops),"session_count":len(sessions),
     "session_route_diversity":sum(x["route_count"] for x in sessions),
     "previous_route_growth":len(routes-h["routes"]),
     "previous_target_growth":len(targets-h["targets"]),
     "previous_operation_change":float(h["last_op"] is not None and bool(ops) and h["last_op"]!=ops[0]),
     "rolling_route_diversity":len(routes|h["routes"]),
     "rolling_target_diversity":len(targets|h["targets"]),
     "transition_diversity":s["unique_transition_count"],
     "repeat_transition_fraction":s["repeated_transition_fraction"],
     "inter_event_gap_mean_s":float(np.mean(gaps)) if len(gaps) else 0.0,
     "inter_event_gap_cv":float(np.std(gaps)/(np.mean(gaps)+1e-9)) if len(gaps)>1 else 0.0,
     "operation_switches":sum(a!=b for a,b in zip(ops,ops[1:]))}
  h["routes"]|=routes;h["targets"]|=targets;h["last_op"]=ops[-1] if ops else h["last_op"]
  result.append((r,f))
 return result
