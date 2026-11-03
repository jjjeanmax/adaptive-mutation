"""Generate deterministic controlled JSONL traces for r07 plumbing tests.

These are synthetic fixture traces, not captured enterprise traffic and not
evidence of detection performance. Labels are scenario ground truth and are
kept outside event objects consumed by feature extraction.
"""
import argparse,json,random
from pathlib import Path
from technique_classifier import TechniqueClassifier
TAXONOMY=Path(__file__).parent/"config/behavior_taxonomy_r07.json"
def build(seed=20261107,families_per_label=24):
    rng=random.Random(seed); taxonomy=json.loads(TAXONOMY.read_text()); labels=[x["behavior"] for x in taxonomy["mappings"]]
    rows=[]; counter=0
    benign=[
      ("ordinary_user",["/profile","/orders","/order/12"],["GET","GET","GET"],["read"]*3),
      ("high_load",["/catalog","/catalog","/orders","/profile"],["GET"]*4,["read"]*4),
      ("approved_monitoring",["/health","/metrics","/health"],["GET"]*3,["monitor"]*3),
      ("qa_fuzz",["/api/search","/api/search","/api/search"],["GET","POST","POST"],["test","test","test"]),
      ("approved_scanner",["/admin","/login","/robots.txt"],["GET"]*3,["scan"]*3)]
    def emit(family,state,behavior,events,attack):
      nonlocal counter
      vec=[int(behavior==x) for x in labels]
      rows.append({"family_id":family,"state_label":state,"attack_binary":attack,"behavior_labels":vec,"events":events})
    for j in range(families_per_label*5):
      name,paths,methods,ops=benign[j%len(benign)]; ev=[]
      for k,path in enumerate(paths):
       ev.append({"event_id":f"b{counter}-{k}","source":"http","occurred_s":k*.13,"received_s":k*.13,"subject_id":f"benign-{j%7}","session_id":f"bs{j}","route":path,"method":methods[k],"status":200,"operation":ops[k],"result":"success","object_id":str(10+k),"role":"user","target":"app"})
      if name=="approved_monitoring":
       ev += [{"event_id":f"b{counter}-f","source":"flow","occurred_s":.5,"received_s":.5,"subject_id":"monitor","session_id":f"bs{j}","target":"service","operation":"connect","result":"success"}]
      emit(f"benign-{j}",0,None,ev,0); counter+=1
    for li,label in enumerate(labels):
      for j in range(families_per_label):
       family=f"attack-{label}-{j}"; ev=[]; n=8+rng.randrange(8)
       for k in range(n):
        if label in ("active_network_scanning","network_service_discovery","remote_system_discovery"):
         source="flow"; route="unknown"; method="CONNECT"; target=f"host-{k%5}:{20+k%8}"; operation="connect"; status=0; result="attempt"
        elif label in ("brute_force","password_spraying"):
         source="auth"; route="unknown"; method="AUTH"; target=f"account-{k%5}" if label=="password_spraying" else "account-1"; operation="login"; status=401; result="failure"
        else:
         source="http"; route=("/.well-known/"+str(k) if label=="web_wordlist_scanning" else "/api/"+("v"+str(k%4) if label=="api_enumeration" else "search"))
         method=("POST" if label=="application_fuzzing" and k%2 else "GET")
         target="app"; operation=("mutate_input" if label=="application_fuzzing" else "read"); status=(404 if label=="web_wordlist_scanning" else 200); result=("not_found" if status==404 else "success")
        ev.append({"event_id":f"a{counter}-{k}","source":source,"occurred_s":k*.11,"received_s":k*.11,"subject_id":f"actor-{j%4}","session_id":family,"route":route,"method":method,"status":status,"operation":operation,"result":result,"object_id":str(k%6),"role":"test_actor","target":target})
       q=1 if label in ("active_network_scanning","web_wordlist_scanning","vulnerability_scanning","api_enumeration") else 2 if label in ("brute_force","password_spraying","exploit_public_facing_application","application_fuzzing") else 3 if label in ("network_service_discovery","account_discovery","remote_system_discovery","idor_object_enumeration") else 4 if label=="remote_services" else 5
       emit(family,q,label,ev,1); counter+=1
    return rows
def main():
 p=argparse.ArgumentParser(); p.add_argument("--output",default="results/r07_synthetic_fixture.jsonl"); p.add_argument("--seed",type=int,default=20261107); p.add_argument("--families-per-label",type=int,default=24); a=p.parse_args()
 path=Path(a.output); path.parent.mkdir(parents=True,exist_ok=True)
 if path.exists(): raise SystemExit(f"Refusing to overwrite {path}")
 rows=build(a.seed,a.families_per_label)
 with path.open("x") as f:
  for r in rows:f.write(json.dumps(r,separators=(",",":"))+"\n")
 print(f"Wrote {len(rows)} synthetic fixture records to {path}; NOT a scientific performance dataset.")
if __name__=="__main__":main()
