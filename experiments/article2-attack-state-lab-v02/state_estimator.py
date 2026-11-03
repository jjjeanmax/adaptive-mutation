"""M6: map evidence to article-2 q0-q5; ATT&CK tactics are not linear phases."""
import numpy as np
BEHAVIOR_TO_STATE={"active_network_scanning":(1,),"network_service_discovery":(1,3),"brute_force":(2,),"password_spraying":(2,),"web_wordlist_scanning":(1,),"vulnerability_scanning":(1,2),"exploit_public_facing_application":(2,),"account_discovery":(1,3),"remote_system_discovery":(3,),"remote_services":(3,4),"data_from_local_system":(5,),"exfiltration_over_c2_channel":(5,),"api_enumeration":(1,3),"idor_object_enumeration":(2,3),"application_fuzzing":(1,2)}
def estimate_state(technique_scores, anomaly_score=0.0, min_evidence=.35):
    evidence=np.zeros(6,float); matched=[]
    for item in technique_scores:
        b=item["behavior"]; s=float(item["score"])
        if b in BEHAVIOR_TO_STATE and 0<=s<=1:
            matched.append(b)
            for q in BEHAVIOR_TO_STATE[b]: evidence[q]+=s/len(BEHAVIOR_TO_STATE[b])
    evidence[0]=max(0.0,1.0-min(1.0,max(0.0,float(anomaly_score))/max(min_evidence,1e-9)))
    if evidence.sum()<=0: return {"distribution":[0.0]*6,"predicted_state":None,"evidence_behaviors":matched,"status":"insufficient_evidence"}
    p=evidence/evidence.sum(); order=np.sort(p); best=int(np.argmax(p))
    return {"distribution":p.tolist(),"predicted_state":best if order[-1]>=min_evidence else None,"evidence_behaviors":matched,"status":"estimated" if order[-1]>=min_evidence else "uncertain","top_margin":float(order[-1]-order[-2])}
