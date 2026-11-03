"""r07 feature pipeline; classifier fitting is explicit and separate from inference."""
from telemetry_adapter import normalize_events
from behavior_features import extract_behavior_features
from session_analysis import analyze_sessions
from sequence_model import extract_sequence_features
from state_estimator import estimate_state
from uncertainty import assess_uncertainty
def build_observation(raw_events,profiles=None,available_sources=None):
    n=normalize_events(raw_events,available_sources=available_sources); e=n["events"]
    return {"events":e,"source_mask":n["source_mask"],"normalization":n["counts"],"behavior_features":extract_behavior_features(e),"sessions":analyze_sessions(e,profiles),"sequence_features":extract_sequence_features(e)}
def combine_estimates(technique_scores,anomaly_score,source_mask):
    s=estimate_state(technique_scores,anomaly_score)
    u=assess_uncertainty(s["distribution"],source_mask) if s["status"]=="estimated" else {"accepted":False,"reason":"state_estimator_uncertain"}
    if not u["accepted"]: s["predicted_state"]=None
    return {"state":s,"uncertainty":u}
