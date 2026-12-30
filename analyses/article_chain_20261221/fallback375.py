"""375A post hoc rule. Reproduce the 374 seal, then combine the two archived estimates.

The choice of this combination followed inspection of the missing-status stratum.
This is development data, not a held-out test of the choice of combination.
"""
import json
from pathlib import Path
import sys
import math

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from status375 import fetch, valid, predict, measures, check, digest


def evaluate():
    data=json.loads((HERE/"status375.json").read_text("utf8"))
    x,y,meta=fetch()
    p,_=predict(x,y,meta)
    check(digest(p)==data["predictions"],"predictions changed")
    predictions=[{"F":row["M_class" if valid(r) else "M"]}
                 for row,r in zip(p,x,strict=True)]
    m=measures(x,y,predictions,"F")
    slices=[(data["full_crossfit"][s],name) for s,name in (
        ("valid_status","M_class"),("invalid_status","M"))]
    for category in ("positive","negative"):
        for key,value in m[category].items():
            check(value==sum(g["models"][a][category][key] for g,a in slices),"counts")
    check(math.isclose(m["brier"],sum(g["rows"]*g["models"][a]["brier"]
                    for g,a in slices)/len(x),rel_tol=1e-13),"Brier partition")
    # Paired analysis over the 23 held-out alert types, without writing their names.
    def delta(base):
        effects={}
        for r,actual,u,v in zip(x,y,p,predictions,strict=True):
            a,b=u[base]
            c,d=v["F"]
            effects.setdefault(r[4],[]).append((actual-a/b)**2-(actual-c/d)**2)
        means=[math.fsum(t)/len(t) for t in effects.values()]
        check(len(means)==23 and math.isclose(math.fsum(means)/len(means),
              data["full_crossfit"]["all"]["models"][base]["macro_brier"]-m["macro_brier"],
              abs_tol=1e-13),"per-type Brier")
        return dict(lower=sum(t>0 for t in means),higher=sum(t<0 for t in means),
                    equal=means.count(0),best=max(means),worst=min(means))
    return dict(used=digest(p),predictions=digest(predictions),metrics=m,
                types={k:delta(k) for k in ("M","R","M_class")})


if __name__=="__main__":
    result=evaluate()
    path=HERE/"fallback375.json"
    if sys.argv[1:]==["--verify"]:
        check(result==json.loads(path.read_text("utf8")),"scores changed")
    else:
        check(len(sys.argv)==1,"unknown flag")
        with path.open("x",encoding="utf8",newline="\n") as f:
            json.dump(result,f,indent=2,sort_keys=True,allow_nan=False)
            f.write("\n")
    print(result)
