"""Audit timing and separate the role, actual use, retention and loss endpoints."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import verify323 as audit

PINS = {
    "design323.json": "51b90b3ebd41f7380439586f582a60c836c11eb4377936db5a991ea0fbc4cb3e",
    "records323.json": "cfb21ec1ca8c9ef8f54b7df7aa73d07685127e9c3bd01e82f8ca3c9c292cab85",
    "outcomes323.json": "4ce630f3dfc3576e763edf09601a0662b827bf3d6b8cf380b526167169304430",
    "evidence323.json": "df21f74f090b3656ff11e7e778af1c8a76e6f939750d0ee5d3b45c1ef5853a1c"
}
DEST = HERE/"scores323.json"


def check(ok):
    if not ok:
        raise ValueError("coverage, provenance or ordering")


def score():
    data = {}
    for name,pin in PINS.items():
        raw = (HERE/name).read_bytes().replace(b"\r\n",b"\n")
        check(sha256(raw).hexdigest()==pin)
        data[name[:-8]] = json.loads(raw)
    design = data["design"]
    records,outcomes,evidence = (audit.indexed(data[key]) for key in ("records","outcomes","evidence"))
    table = audit.validate(design,records,outcomes,evidence)
    block = {tuple(row[1:5]):row[0] for row in design}
    groups = defaultdict(Counter)
    pairs = defaultdict(list)
    for (v,f,c,p,s),row in table.items():
        base = table[v,f,c,0,s]
        key = (block[v,f,c,p],s)
        d,start,ready,sent,got,reg,left,right,w,m,broad,g,ver,worker = records[key]
        arrived,use,calc,commit,stop,used,saved = outcomes[key]
        phase = row["phase"]
        target = 1<<phase
        actual = set(used)-row["allowed"]
        expected = set() if w is None else set(w)-row["allowed"]
        known = p>0 and m!=63
        saved_extra = set(dict(saved))-row["allowed"]
        status = audit.efficacy(row,base)
        valid = p>0 and sent<got<=reg and reg-start<audit.LIMIT
        status.update(tied=bool(p and sent==got),eligible=valid,computed=len(used),
                      saved=len(saved),extra_used=len(actual),extra_saved=len(saved_extra),
                      before_read=valid and reg<left,
                      prevented_before_read=status["prevented"] and valid and reg<left,
                      prevented_before_use=status["prevented"] and valid and reg<use,
                      after_read_began=bool(p and reg>=left),
                      all_retained=bool(saved) and len(used)==len(saved),
                      routine_missing_rows=status["lost_rows"] if phase==0 else 0)
        if p:
            timing = audit.phase_metrics(row,base)
            timing.update(unknown_use=not known,exact_set=known and expected==actual,
                          fail_use=known and expected!=actual,
                          mismatch=bool(expected) and known,
                          baseline_correct=phase==0,baseline_excluded=phase!=0,
                          broad_unique=broad==target)
            outcome = audit.behavior(row)
            check(outcome.pop("n")==timing["n"]==1)
            check(outcome.pop("unknown")==timing["unknown"]==timing["unknown_use"])
            check(not set(outcome).intersection(timing))
            timing.update(outcome)
            timing.update(phase_start_both=valid and reg<left and reg<use and m==target
                          and reg-start<base["use"]-base["origin"][1]
                          and reg-start<base["read"]-base["origin"][1])
            for title in [f"phase/{p}/q{phase}",f"phase/{p}/all",f"case/{p}/{c}"]:
                groups[title].update(timing)
        for title in [f"policy/{p}",f"policy/{p}/case{c}",f"policy/{p}/version{v}"]:
            groups[title].update(status)
        if p==1:
            pairs[(v,f,s)].append((c,row,tuple(evidence[key][1][i][1]
                                     for i in range(len(evidence[key][1])))))
        if p==3:
            alt = table[v,f,c,4,s]
            groups["policy_comparison"].update(n=1,same_gate=g==alt["gate"],
                    same_calculation=row["used"]==alt["used"],same_stored=row["values"]==alt["values"])
    for entries in pairs.values():
        for k in (1,3):
            a,x = next((r,z) for c,r,z in entries if c==k)
            b,y = next((r,z) for c,r,z in entries if c==k+1)
            check(a["evidence"]==b["evidence"] and a["values"]==b["values"]
                  and a["phase"]!=b["phase"] and x==y)
            groups["mirrors"].update(n=1,same_output=1,
                        both_right=a["mask"]==1<<a["phase"] and b["mask"]==1<<b["phase"])
    check(len(pairs)==80 and groups["mirrors"]["n"]==160)
    # Even goals in these mirrored pairs must meet the phase-wise target.
    # This calculation grants perfect predictions everywhere outside them.
    n0 = groups["phase/1/q0"]["n"]
    allowance = n0//20
    affected = sum(groups[f"phase/1/q{q}"]["n"]//5 for q in (3,5))
    floor = max(0,groups["mirrors"]["n"]-affected-allowance)
    return dict(pins=PINS,groups=groups,
                bound=dict(q0_errors_allowed=allowance,allowed_nonhits_35=affected,
                           needed_separations=floor))


if __name__=="__main__":
    result = score()
    value = json.dumps(result,sort_keys=True,ensure_ascii=False,indent=2)+"\n"
    if sys.argv[1:]==["--write"]:
        with DEST.open("x",encoding="utf-8",newline="\n") as out:
            out.write(value)
    else:
        check(len(sys.argv)==1 and value==DEST.read_text(encoding="utf-8"))
    print(sha256(value.encode()).hexdigest(),result["bound"])
