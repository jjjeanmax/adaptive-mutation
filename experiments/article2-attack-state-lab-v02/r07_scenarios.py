"""Deterministic labeled r07 telemetry scenarios with source trust context.

Synthetic fixture only. ATT&CK is the scenario taxonomy; event traces are generated
telemetry fixtures, not imported from ATT&CK or captured enterprise traffic.
"""
import json,random
from pathlib import Path

ATTACKS={
 "active_network_scanning":("T1595",1),
 "network_service_discovery":("T1046",1),
 "brute_force":("T1110",2),
 "password_spraying":("T1110.003",2),
 "web_wordlist_scanning":("T1595.003",1),
 "account_discovery":("T1087",1),
 "remote_system_discovery":("T1018",3),
 "remote_services":("T1021",4),
 "data_from_local_system":("T1005",5),
 "exfiltration_over_c2_channel":("T1041",5),
 "vulnerability_scanning":("T1595.002",1),
 "api_enumeration":(None,1),
 "idor_object_enumeration":(None,2),
 "application_fuzzing":(None,1),
 "exploit_public_facing_application":("T1190",2)
}
MIXED_SCENARIO=("mixed_low_rate_attack",None,2)
OFFSCOPE_SCENARIO=("approved_source_offscope_activity","T1595",1)
BENIGN=("ordinary_user","anonymous_public_client","high_legitimate_load",
 "approved_monitoring","approved_scanner","approved_vulnerability_scanning",
 "qa_fuzzing","api_automation","auth_retries")

def source_context_for(scenario):
    if scenario=="approved_source_offscope_activity":
        return {"allowlisted":True,"corporate_vpn":True,"identity_verified":True,
          "managed_device":True,"approved_ticket_active":True,"scope_match":False,
          "window_valid":False,"principal_type":"tester"}
    if scenario in {"approved_monitoring","approved_scanner","approved_vulnerability_scanning"}:
        return {"allowlisted":True,"corporate_vpn":False,"identity_verified":True,
          "managed_device":True,"approved_ticket_active":True,"scope_match":True,
          "window_valid":True,"principal_type":"monitor" if scenario=="approved_monitoring" else "tester"}
    if scenario=="qa_fuzzing":
        return {"allowlisted":False,"corporate_vpn":True,"identity_verified":True,
          "managed_device":True,"approved_ticket_active":True,"scope_match":True,
          "window_valid":True,"principal_type":"tester"}
    if scenario=="api_automation":
        return {"allowlisted":False,"corporate_vpn":True,"identity_verified":True,
          "managed_device":True,"approved_ticket_active":False,"scope_match":True,
          "window_valid":True,"principal_type":"service"}
    if scenario in {"ordinary_user","high_legitimate_load","auth_retries"}:
        return {"allowlisted":False,"corporate_vpn":False,"identity_verified":True,
          "managed_device":False,"approved_ticket_active":False,"scope_match":True,
          "window_valid":True,"principal_type":"customer"}
    if scenario=="anonymous_public_client":
        return {"allowlisted":False,"corporate_vpn":False,"identity_verified":False,
          "managed_device":False,"approved_ticket_active":False,"scope_match":False,
          "window_valid":True,"principal_type":"unknown"}
    return {"allowlisted":False,"corporate_vpn":False,"identity_verified":False,
      "managed_device":False,"approved_ticket_active":False,"scope_match":False,
      "window_valid":False,"principal_type":"unknown"}

def _event(fam,wi,n,source,op,result="success",route="unknown",method="NA",status=0,
           target="app",obj="unknown",role="user",subject="user",params=0,source_context=None):
    return {"event_id":f"{fam}-{wi}-{n}","source":source,
      "occurred_s":wi+n*.01,"received_s":wi+n*.01+.001,
      "operation":op,"result":result,"route":route,"method":method,"status":status,
      "target":target,"object_id":obj,"role":role,"subject_id":subject,"session_id":fam,
      "parameter_count":params,"bytes":300,"latency_ms":20.0,
      "source_context":dict(source_context or {})}

def make_events(rng,scenario,fam,wi,active):
    ev=[];ctx=source_context_for(scenario)
    def add(*args,**kwargs):
        kwargs.setdefault("source_context",ctx)
        ev.append(_event(fam,wi,len(ev),*args,**kwargs))
    normal=24 if scenario=="high_legitimate_load" else 7
    if scenario in {"ordinary_user","anonymous_public_client","high_legitimate_load","api_automation","mixed_low_rate_attack"}:
        for k in range(normal):
            add("http","read","success",["/profile","/orders","/order/detail","/search"][k%4],
                "GET",200,"web",str(k%5),"service" if scenario=="api_automation" else "user",
                "api-client" if scenario=="api_automation" else "employee",1)
    if scenario=="approved_monitoring":
        for k in range(10):add("flow","monitor_connect","success",target=f"host-{k%4}",role="monitor",subject="monitor")
    elif scenario=="approved_scanner":
        for k in range(10):add("http","approved_probe","expected",f"/known-check-{k%3}","GET",200,"web",role="scanner",subject="approved-scanner")
    elif scenario=="approved_vulnerability_scanning":
        for k in range(12):add("http","approved_vulnerability_check","expected",f"/approved-check/{k%4}","GET",200 if k%3 else 404,"web",role="scanner",subject="approved-vuln-scanner")
    elif scenario=="qa_fuzzing":
        for k in range(10):add("http","qa_input","expected","/qa/search","POST",422 if k%3==0 else 200,"qa",role="qa",subject="qa-runner",params=3)
    elif scenario=="auth_retries":
        for k in range(5):add("auth","login","failure" if k<2 else "success",status=401 if k<2 else 200,target="identity",obj=f"acct-{k%2}",role="user",subject="employee")
    if active:
        if scenario in {"active_network_scanning","network_service_discovery","remote_system_discovery","approved_source_offscope_activity"}:
            for k in range(9):add("flow","probe","attempt",target=f"host-{k%7}:port-{20+k%9}",role="unknown",subject="agent")
        elif scenario=="remote_services":
            for k in range(6):add("flow","remote_session","attempt",target=f"internal-{k}:service-{k%3}",role="unknown",subject="agent")
        elif scenario in {"data_from_local_system","exfiltration_over_c2_channel"}:
            for k in range(6):add("endpoint","file_read" if scenario=="data_from_local_system" else "outbound_transfer",
                "success",target="host-local" if scenario=="data_from_local_system" else "external-destination",
                obj=f"artifact-{k}",role="unknown",subject="agent")
        elif scenario=="brute_force":
            for k in range(9):add("auth","login","failure",status=401,target="identity",obj="acct-fixed",role="unknown",subject="agent")
        elif scenario=="password_spraying":
            for k in range(9):add("auth","login","failure",status=401,target="identity",obj=f"acct-{k%7}",role="unknown",subject="agent")
        elif scenario in {"web_wordlist_scanning","vulnerability_scanning","account_discovery","api_enumeration","idor_object_enumeration","application_fuzzing","exploit_public_facing_application"}:
            for k in range(10):
                if scenario=="web_wordlist_scanning":route=f"/candidate-{wi}-{k}";op="enumerate";status=404
                elif scenario=="vulnerability_scanning":route="/api/search";op="probe";status=400 if k%3==0 else 200
                elif scenario=="account_discovery":route="/login";op="account_probe";status=401 if k%2 else 200
                elif scenario=="api_enumeration":route=f"/api/v{k%7}/resource";op="discover";status=200
                elif scenario=="idor_object_enumeration":route=f"/api/object/{1000+wi*10+k}";op="object_access";status=403 if k%3 else 200
                elif scenario=="application_fuzzing":route="/api/search";op="mutate_input";status=422 if k%3 else 200
                else:route="/api/item";op="security_probe";status=500 if k%2 else 403
                add("http",op,"denied" if status>=400 else "success",route,
                    "POST" if scenario=="application_fuzzing" else "GET",status,"web",
                    str(k) if scenario=="idor_object_enumeration" else "unknown","unknown","agent",
                    4 if scenario=="application_fuzzing" else 1)
        elif scenario=="mixed_low_rate_attack":
            for k in range(3):
                add("http","object_enumeration","success",f"/api/object/{wi*3+k}","GET",200,"web",str(wi*3+k),"unknown","agent")
                add("auth","login","failure",status=401,target="identity",obj="acct-x",role="unknown",subject="agent")
    return ev

def generate(output,seed=20261107,families=24,windows=8):
    rng=random.Random(seed);rows=[]
    scenarios=[(x,None,0) for x in BENIGN]+[(k,v[0],v[1]) for k,v in ATTACKS.items()]+[MIXED_SCENARIO,OFFSCOPE_SCENARIO]
    for scenario,attack_id,q in scenarios:
        for fi in range(families):
            family=f"{scenario}-{fi:04d}"
            for wi in range(windows):
                active=wi>=2 and q>0
                events=make_events(rng,scenario,family,wi,active)
                if scenario=="approved_source_offscope_activity":
                    behavior_labels=["active_network_scanning"] if active else []
                elif scenario=="mixed_low_rate_attack":
                    behavior_labels=["brute_force","idor_object_enumeration"] if active else []
                else:
                    behavior_labels=[scenario] if active and scenario in ATTACKS else []
                rows.append({"family_id":family,"scenario":scenario,"window_index":wi,"time_s":wi,
                  "state_label":q if active else 0,"attack_binary":int(active),
                  "behavior_label":behavior_labels[0] if len(behavior_labels)==1 else None,
                  "behavior_labels":behavior_labels,"attack_id":attack_id if active else None,"events":events})
    p=Path(output);p.parent.mkdir(parents=True,exist_ok=True)
    if p.exists():raise FileExistsError(p)
    with p.open("x") as f:
        for row in rows:f.write(json.dumps(row,separators=(",",":"))+"\n")
    return {"records":len(rows),"families":families*len(scenarios),"scenarios":len(scenarios),"seed":seed}
if __name__=="__main__":
    import argparse
    ap=argparse.ArgumentParser();ap.add_argument("--output",required=True);ap.add_argument("--seed",type=int,default=20261107);ap.add_argument("--families",type=int,default=24);a=ap.parse_args()
    print(json.dumps(generate(a.output,a.seed,a.families),indent=2))
