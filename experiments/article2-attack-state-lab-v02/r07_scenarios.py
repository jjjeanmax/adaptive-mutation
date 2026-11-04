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
    normal=rng.randint(20,32) if scenario=="high_legitimate_load" else rng.randint(5,10)
    if scenario in {"ordinary_user","anonymous_public_client","high_legitimate_load","api_automation","mixed_low_rate_attack"}:
        for k in range(normal):
            add("http","http_request","success",rng.choice(["/profile","/orders","/order/detail","/search","/notifications","/settings"]),
                "GET",200,"web",str(k%5),"service" if scenario=="api_automation" else "user",
                "api-client" if scenario=="api_automation" else "employee",1)
    if scenario in {"ordinary_user","high_legitimate_load","api_automation"}:
        # Benign endpoint/file and outbound activity prevents source-modality shortcuts.
        for k in range(rng.randint(2,5)):
            add("endpoint","endpoint_activity","success",target="host-local",obj=f"document-{rng.randint(1,20)}",role="user",subject="employee")
            add("flow","connection","success",target=rng.choice(["service-mail","service-storage","external-destination"]),role="user",subject="employee")
    if scenario=="approved_monitoring":
        for k in range(rng.randint(7,13)):add("flow","connection","success",target=f"host-{rng.randint(1,8)}",role="monitor",subject="monitor")
    elif scenario=="approved_scanner":
        for k in range(rng.randint(8,14)):add("http","http_request","expected",f"/known-check-{rng.randint(1,7)}","GET",200,"web",role="scanner",subject="approved-scanner")
    elif scenario=="approved_vulnerability_scanning":
        for k in range(rng.randint(8,15)):add("http","http_request","expected",f"/approved-check/{rng.randint(1,8)}","GET",200 if k%3 else 404,"web",role="scanner",subject="approved-vuln-scanner")
    elif scenario=="qa_fuzzing":
        for k in range(rng.randint(7,14)):add("http","http_request","expected",rng.choice(["/qa/search","/qa/filter","/qa/items"]),"POST",rng.choice([200,200,400,422]),"qa",role="qa",subject="qa-runner",params=rng.randint(1,7))
    elif scenario=="auth_retries":
        for k in range(rng.randint(3,7)):add("auth","auth_attempt","failure" if k<3 else "success",status=401 if k<3 else 200,target="identity",obj=f"acct-{k%3}",role="user",subject="employee")
    if active:
        if scenario=="network_service_discovery":
            # Vertical discovery: a small host set, many distinct service ports.
            hosts=[f"host-{rng.randint(1,3)}" for _ in range(rng.randint(1,2))]
            ports=[22,53,80,443,445,8080,8443,3306,5432,6379]
            rng.shuffle(ports)
            for port in ports[:rng.randint(6,10)]:
                add("flow","connection","attempt",target=f"{rng.choice(hosts)}:port-{port}",role="unknown",subject="agent")
        elif scenario=="remote_system_discovery":
            # Horizontal discovery: many hosts, a narrow and repeated service set.
            port=rng.choice([445,3389,22])
            hosts=list(range(1,rng.randint(10,19)))
            rng.shuffle(hosts)
            for host in hosts[:rng.randint(8,14)]:
                add("flow","connection","attempt",target=f"host-{host}:port-{port}",role="unknown",subject="agent")
        elif scenario in {"active_network_scanning","approved_source_offscope_activity"}:
            # Broad host and service coverage, unlike vertical or horizontal discovery.
            for k in range(rng.randint(8,16)):
                add("flow","connection","attempt",target=f"host-{rng.randint(1,18)}:port-{rng.choice([22,53,80,443,445,8080,8443])}",role="unknown",subject="agent")
        elif scenario=="remote_services":
            for k in range(rng.randint(3,9)):add("flow","connection","attempt",target=f"internal-{rng.randint(1,16)}:service-{rng.choice([22,3389,445,5985,5986])}",role="unknown",subject="agent")
        elif scenario=="data_from_local_system":
            for k in range(rng.randint(3,9)):
                add("endpoint","endpoint_activity","success",target="host-local",
                    obj=f"artifact-{k}",role="unknown",subject="agent")
        elif scenario=="exfiltration_over_c2_channel":
            for k in range(rng.randint(3,9)):
                add("endpoint","endpoint_activity","success",target="external-destination",
                    obj=f"artifact-{k}",role="unknown",subject="agent")
                add("flow","connection","attempt",target="external-destination:port-443",
                    role="unknown",subject="agent")
        elif scenario=="brute_force":
            for k in range(rng.randint(5,13)):add("auth","auth_attempt","failure",status=401,target="identity",obj=rng.choice(["acct-fixed","acct-admin","acct-service"]),role="unknown",subject="agent")
        elif scenario=="password_spraying":
            for k in range(rng.randint(5,13)):add("auth","auth_attempt","failure",status=401,target="identity",obj=f"acct-{rng.randint(1,12)}",role="unknown",subject="agent")
        elif scenario in {"web_wordlist_scanning","vulnerability_scanning","account_discovery","api_enumeration","idor_object_enumeration","application_fuzzing","exploit_public_facing_application"}:
            for k in range(rng.randint(6,14)):
                if scenario=="web_wordlist_scanning":route=f"/candidate-{rng.randint(100,9999)}";op="http_request";status=rng.choice([403,404,404,200])
                elif scenario=="vulnerability_scanning":route=rng.choice(["/api/search","/api/login","/api/items"]);op="http_request";status=rng.choice([200,400,403,404,422])
                elif scenario=="account_discovery":route="/login";op="http_request";status=rng.choice([200,200,401,404])
                elif scenario=="api_enumeration":route=f"/api/v{rng.randint(1,12)}/{rng.choice(['resource','users','items','orders'])}";op="http_request";status=rng.choice([200,200,403,404])
                elif scenario=="idor_object_enumeration":route=f"/api/object/{rng.randint(1000,99999)}";op="http_request";status=rng.choice([200,403,403,404])
                elif scenario=="application_fuzzing":route=rng.choice(["/api/search","/api/filter","/api/items"]);op="http_request";status=rng.choice([200,200,400,422,500])
                else:route="/api/item";op="http_request";status=500 if k%2 else 403
                add("http",op,"denied" if status>=400 else "success",route,
                    "POST" if scenario=="application_fuzzing" else "GET",status,"web",
                    str(k) if scenario=="idor_object_enumeration" else "unknown","unknown","agent",
                    4 if scenario=="application_fuzzing" else 1)
        elif scenario=="mixed_low_rate_attack":
            for k in range(rng.randint(1,4)):
                add("http","http_request","success",f"/api/object/{rng.randint(1000,99999)}","GET",200,"web",str(wi*3+k),"unknown","agent")
                add("auth","auth_attempt","failure",status=401,target="identity",obj="acct-x",role="unknown",subject="agent")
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
                attack_ids=[attack_id] if active and attack_id else []
                mapping_status="mapped" if attack_ids else "no_direct_attack_mapping"
                if scenario=="mixed_low_rate_attack" and active:
                    attack_ids=["T1110"]
                    mapping_status="partial_composite_mapping"
                if scenario=="approved_source_offscope_activity" and active:
                    mapping_status="mapped_behavior_plus_policy_violation"
                rows.append({"family_id":family,"scenario":scenario,"window_index":wi,"time_s":wi,
                  "state_label":q if active else 0,"attack_binary":int(active),
                  "behavior_label":behavior_labels[0] if len(behavior_labels)==1 else None,
                  "behavior_labels":behavior_labels,"attack_ids":attack_ids,
                  "attack_mapping_status":mapping_status,"events":events})
    p=Path(output);p.parent.mkdir(parents=True,exist_ok=True)
    if p.exists():raise FileExistsError(p)
    with p.open("x") as f:
        for row in rows:f.write(json.dumps(row,separators=(",",":"))+"\n")
    return {"records":len(rows),"families":families*len(scenarios),"scenarios":len(scenarios),"seed":seed}
if __name__=="__main__":
    import argparse
    ap=argparse.ArgumentParser();ap.add_argument("--output",required=True);ap.add_argument("--seed",type=int,default=20261107);ap.add_argument("--families",type=int,default=24);a=ap.parse_args()
    print(json.dumps(generate(a.output,a.seed,a.families),indent=2))
