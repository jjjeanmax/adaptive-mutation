"""Cross-check paired deliveries and score the fixed design of PLAN318B."""
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
import base64
import itertools
import json
import zlib

HERE = Path(__file__).resolve().parent
CASES = ("regular","incomplete","lost","foreign","changed","error","authorized")
RULES = ("fields","shared","scoped","cautious","open")
ARMS = set(itertools.product((0,3,5),(0,1),(False,True),(False,True)))


def need(cond):
    if not cond:
        raise ValueError("unverified observations")


def load(name):
    return json.loads(zlib.decompress(base64.b64decode((HERE/name).read_bytes().strip(), validate=True)))


def check():
    pred, truth = load("records318b.zb64"), load("outcomes318b.zb64")
    for name,pin in pred["pins"].items():
        folder = HERE if not name.startswith("phase_") else HERE.parents[1]/"experiments"/"article2-attack-state-lab-v02"
        need(sha256((folder/name).read_bytes().replace(b"\r\n",b"\n")).hexdigest()==pin)
    need(sha256((HERE/"records318b.zb64").read_bytes()).hexdigest()==truth["records"])
    table = {(s,v):times for s,v,*times in pred["rows"]}
    need(len(table)==len(pred["rows"])==len(truth["rows"])==4032)
    need(len(pred["order"])==14 and all(sorted(p)==[False,True] for p in pred["order"]))
    groups = defaultdict(list)
    design = defaultdict(set)
    prev, prev_bare, last_role, cohort = {}, {}, {}, {}
    for s,v,case,n,b,p,col,share,allow,pre0,start0,use0,end0,main,extra in truth["rows"]:
        pre,start,use,end,sent,got,reg,masks,flag = table.pop((s,v))
        need(1<=s<=14 and cohort.setdefault(s,(case,n))==(case,n) and 1<=v<=288 and b==(v-1)//24)
        need(prev.get(s,0)<pre<=start<=sent<=got<=reg<=use<end)
        need(prev_bare.get(s,0)<pre0<=start0<use0<end0)
        prev[s],prev_bare[s] = end,end0
        key = (case,n,b)
        design[key].add((p,col,share,allow))
        # The two observed byte sequences must agree with the column
        # definition, including the version-specific data, independently.
        output = (100000+3000*b+i if col==0 else 2+(b+13*i)%23 for i in range(n))
        expected = sha256(b"".join(k.to_bytes(4,"little") for k in output)).hexdigest()
        need(expected==main and extra in (None,expected))
        together = extra is not None
        need(together==(not share if case=="changed" else share))
        kind = (3,5)[col]
        incident = together and (case=="authorized" or (case!="error" and not allow))
        role = kind if incident else 0
        invalid = case in ("incomplete","lost","foreign")
        expected_flag = -1 if invalid else int(share and not allow)
        want = ([63]*5 if invalid else
                [1 if p==kind else 1<<kind, 1<<kind if share else 1,
                 1<<kind if expected_flag else 1, (1<<kind)|1 if share else 1, 63])
        need(masks==want and flag==expected_flag)
        timely = sent<got and reg<min(start+250000000,use)
        strict = timely and reg-start<use0-start0
        whole = strict and reg-pre<min(250000000,use0-pre0)
        transition = s in last_role and last_role[s]!=role
        last_role[s] = role
        groups[case,n].append(dict(block=b, p=p, kind=kind, share=share, allow=allow,
            role=role, flag=flag, violation=together and not allow, transition=transition,
            timely=timely, strict=strict, whole=whole, masks=masks, lead=use-reg,
            delay=reg-start, total=reg-pre, bare=use0-start0))
    need(not table and len(design)==14*12 and all(a==ARMS for a in design.values()))
    need(set(groups)==set(itertools.product(CASES,(40,2000))))
    return groups


def count(rows):
    methods = {}
    for i, method in enumerate(RULES):
        yes = [x for x in rows if x["masks"][i]==1<<x["role"]]
        lost = sum(not x["masks"][i] & (1<<x["role"]) for x in rows)
        methods[method] = {"correct":len(yes),"excluded":lost,"uncertain":len(rows)-len(yes)-lost}
        for c in ("timely","strict","whole"):
            val = methods[method][c] = sum(x[c] for x in yes)
            methods[method][c+"_ok"] = bool(rows and val*5>=len(rows)*4 and lost*20<=len(rows))
    return dict(n=len(rows),methods=methods)


def describe(rows):
    out = count(rows)
    out["by_role"] = {str(r):count([x for x in rows if x["role"]==r]) for r in (0,3,5)}
    out["changes"] = count([x for x in rows if x["transition"]])
    for key in ("lead","delay","total","bare"):
        vals = sorted(x[key] for x in rows)
        out[key+"_ns"] = [vals[0],vals[(len(vals)-1)//2],vals[(95*len(vals)-1)//100],vals[-1]]
    out["direct"] = dict(confirmed=sum(x["flag"]==x["violation"] for x in rows),
                         unknown=sum(x["flag"]==-1 for x in rows),
                         missed=sum(x["flag"]==0 and x["violation"] for x in rows),
                         false=sum(x["flag"]==1 and not x["violation"] for x in rows),
                         decisions_differ=sum((1 if x["flag"]==0 else 63 if x["flag"]<0
                                               else 1<<x["kind"])!=x["masks"][2] for x in rows))
    return out


def ceiling(rows):
    hist = defaultdict(Counter)
    for x in rows:
        hist[x["p"],x["kind"],x["share"],x["allow"]][x["role"]]+=1
    return dict(n=len(rows),correct=sum(max(c.values()) for c in hist.values()),
                ambiguous=sum(c.total() for c in hist.values() if len(c)>1))


def main():
    data = check()
    results = {case:{str(n):describe(data[case,n]) for n in (40,2000)} for case in CASES}
    results["bounds"] = {case:{str(n):ceiling(data["regular",n]+data[case,n]) for n in (40,2000)}
                         for case in ("error","authorized","changed")}
    results["sha256"] = {f.name:sha256(f.read_bytes()).hexdigest() for f in
                         (HERE/"records318b.zb64", HERE/"outcomes318b.zb64")}
    dst = HERE/"scores318b.json"
    values = json.dumps(results,separators=(",",":"),sort_keys=True)+"\n"
    if dst.exists():
        need(dst.read_text("utf8")==values)
    else:
        with dst.open("x",encoding="utf-8",newline="\n") as f:
            f.write(values)
    for case in CASES:
        for n,r in results[case].items():
            m = r["methods"]["scoped"]
            print(case,n,*[m[k] for k in ("correct","excluded","timely","strict","whole")],
                  r["delay_ns"][1],r["bare_ns"][1])


if __name__ == "__main__":
    main()
