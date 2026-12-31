"""Post-hoc sensitivity to internal handoffs. Never train on operator labels."""
import json
from pathlib import Path
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import score381b as prior
from score381b import (old, MODES, WINDOWS, SECOND, segment, independent, tally, NEW, SAME)
from phase_handoff_history381 import HandoffHistory, ChainResult, windows


def reference(data, train, mode):
    for key in train:
        if mode=="first_day" and key!=train[0]:
            continue
        stamp,rows = data[key]
        yield stamp, [(k,v) for k,v in rows if not mode.isdecimal() or int(old.sha(k),16)%8!=int(mode)]


def assess(data, train, test, mode, width, mask):
    model = HandoffHistory(reference(data,train,mode),width)
    withheld = windows((3257,400282,52863,7195),width) if mask else frozenset()
    outcomes, scores = {}, {}
    points = {}
    for key in test:
        stamp,items = data[key]
        groups = {k:k.split("-",1)[0] for k,_ in items}
        points[key] = independent(items)
        outputs = model.evaluate(stamp,items,groups,omitted=withheld)
        outcomes[key] = {rule:{k:getattr(r,rule) for k,r in outputs.items()}
                         for rule in ChainResult._fields}
        scores[key] = {rule:tally(d.values()) for rule,d in outcomes[key].items()}
    result = dict(views=scores,seal=old.digest(outcomes))
    if train==old.TRAIN:
        result["paired"] = [prior.match(outcomes,points,a,b)[0] for a,b in old.PAIRS]
    else:
        _,a,b,c = WINDOWS
        selected = {k for k,p in points[b].items() if segment(p)}
        tab,equal = prior.match(outcomes,points,b,a)
        before = {k for k,p in points[a].items() if segment(p)}
        moved = (selected & equal) - before
        confirmed, rest, prior_view, paired, changed = {},{},{},{},{}
        for rule,d in outcomes[b].items():
            confirmed[rule] = tally(d[k] for k in selected)
            rest[rule] = tally(d[k] for k in d.keys()-selected)
            prior_view[rule] = tally(outcomes[a][rule][k] for k in moved)
            paired[rule] = sum(d[k]==NEW and outcomes[a][rule][k]==SAME for k in moved)
            changed[rule] = tally(d[k] for k in moved)
        ref = model.evaluate(data[b][0],[("a",[49788,1299,140627]),
                       ("b",[49788,1299,3257,400282,52863,7195,140627])],
                       dict(a="1",b="1"),omitted=withheld)
        result.update(segment=confirmed,rest=rest,prior_view=prior_view,changed=changed,
                      correct_pair=paired,all_points=tab,example=ref)
    return result


def capture(tag):
    data = {}
    if tag=="first":
        train = old.TRAIN
        test = old.BEFORE+sum(old.PAIRS,())
        meta = json.loads((HERE/"results381.json").read_bytes())["metadata"]
        for t in train+test:
            data[t],m = old.read_state(t)
            old.check(m==meta[t],"first source changed")
    else:
        train,test = SECOND,WINDOWS
        meta = json.loads((HERE/"results381b_other.json").read_bytes())["hashes"]
        for t in train+test:
            data[t] = prior.get_upx(t)
            old.check(old.digest(sorted(data[t][1],key=repr))==meta[t],"second source changed")
    return {f"{width}/{mask}/{mode}":assess(data,train,test,mode,width,mask)
            for width in (2,3) for mask in ((0,1) if tag=="other" else (0,))
            for mode in MODES}


if __name__=="__main__":
    task,flags = sys.argv[1:]
    old.check(task in ("first","other") and flags in ("--capture","--verify"),"args")
    file = HERE/f"results381c_{task}.json"
    old.check(flags=="--verify" or not file.exists(),"preserve records")
    result = capture(task)
    if flags=="--capture":
        with file.open("x",encoding="utf-8",newline="\n") as f:
            for_line = {k:json.dumps(v,sort_keys=True) for k,v in result.items()}
            f.write("{\n"+",\n".join(f'  "{k}": {v}' for k,v in sorted(for_line.items()))+"\n}\n")
    else:
        old.check(old.digest(result)==old.digest(json.loads(file.read_bytes())), "different result")
    print(task, old.digest(result))
