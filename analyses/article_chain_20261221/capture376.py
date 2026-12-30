"""Archive-only. No labels passed to the observer. Aggregate output only."""
import json
from pathlib import Path
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture372 import confirmations, view, raw, candidates, commit, require, digest, ref
from phase_request_window376 import Trials, Window


def predict(events,loss):
    control=[Window(),Window()]
    stress=[Window(deform=True),Window(deform=True)]
    seq=[0,0]
    rows=[]
    for t,k,op,code in events:
        absent=loss and seq[k]%32<4
        seq[k]+=1
        status=None if absent else code
        u=control[k].reply(t,op,status)
        v=stress[k].reply(t,op,status)
        if u is not None:
            require(v is not None and u[:4]==v[:4])
            rows.append((t,k,*u,v.middle))
        else:
            require(v is None)
    require([(r[0],r[1]) for r in rows]==[(t,k) for t,k,d in candidates(events,loss)])
    return rows


def capture():
    rows=[]
    for row in raw("r06"):
        require(row["split"]=="held_out_test")
        events=list(confirmations(*view(row)))
        rows.append((digest(row["run_id"]),[predict(events,loss) for loss in (False,True)]))
    require(len(rows)==216)
    return rows


if __name__=="__main__":
    rows=capture()
    about=dict(archive=ref.ARCHIVES["r06"][1],arms=list(Trials._fields)+["deformed"])
    path=HERE/"results376.json"
    if sys.argv[1:]==["--verify"]:
        seal=json.loads((HERE/"seal376.json").read_text("utf8"))
        require(all(seal[k]==v for k,v in about.items()) and seal["observations"]==digest(rows))
    else:
        require(not path.exists() and len(sys.argv)==1)
        seal=commit(rows,about,"seal376.json")
    from score376 import evaluate
    out=dict(seal=seal,**evaluate(rows,raw("r06"),about["arms"]))
    if sys.argv[1:]:
        require(json.loads(path.read_text("utf8"))==out)
    else:
        with path.open("x",encoding="utf8",newline="\n") as f:
            json.dump(out,f,sort_keys=True,indent=2)
            f.write("\n")
    print(out["summary"]["full/1/all"]["middle"])
