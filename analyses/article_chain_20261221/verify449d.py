"""Cross-check local-history aggregates without the source archives."""
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from verify445 import load, check
from verify449 import passes


def row(t,n=None):
    k,h,e=t
    check((n is None or k==n) and k>0 and min(h,e)>=0 and h+e<=k,t)


def parts(table,key,keys):
    check(list(map(sum,zip(*(table[g] for g in keys),strict=True)))==table[key],key)


def verify(tag):
    data = load("results"+tag)
    s = data["seal"]
    check(s==load("seal"+tag) and s["blocks"]==(456 if tag=="449c" else 528),tag)
    truth = load("swap449b")["tables"]["observed"]
    methods = set(s["methods"])
    check(len(data["ordinary"])==9,tag)
    for tables in (data["tables"],data["ordinary"]):
        for t in tables.values():
            check(set(t)==methods,tag)
            for groups in t.values():
                for v in groups.values():
                    row(v)
    for m in methods:
        flags = []
        obs = data["tables"]["observed"][m]
        for name,tables in data["tables"].items():
            t = tables[m]
            for key,nums in t.items():
                row(nums,truth["paired/bound/"+key][0])
                if key.startswith("first") or key=="scenario":
                    check(nums==obs[key],m,key)
            for key,prefix in (("all","q"),("first","first_q")):
                parts(t,key,[prefix+str(i) for i in range(6)])
            parts(t,"all",["scenario","routine"])
        for i in range(6):
            if not passes(obs["first_q"+str(i)]):
                flags.append(i)
        pairs = data["matched"][m]
        for k,r in pairs.items():
            row(r)
        parts(pairs,"all",["q"+str(i) for i in range(1,6)])
        row(pairs["all"],3207)
        bad = []
        for tag0,tests in data["ordinary"].items():
            for kind,r in tests[m].items():
                row(r,{"other":288,"read":96,"first_open":24}.get(kind))
                if not passes(r):
                    bad.append(tag0+"/"+kind)
        if "retries" in data:
            t = data["retries"][m]
            row(t["changed"],1008)
            for g in ("read","opened"):
                row(t[g],72)
                keys = [g+"_"+str(k) for k in (1,2,3)]
                for k in keys:
                    row(t[k],24)
                    if not passes(t[k]):
                        bad.append(k)
                parts(t,g,keys)
        if not flags and not bad and passes(pairs["all"]):
            print(tag,m,"passed all local trial groups")
        if m=="strict":
            print(m,"failed phases",flags,"failed ordinary groups",bad)
    return data


if __name__=="__main__":
    a,b = verify("449c"),verify("449d")
    for section in ("tables","ordinary"):
        for tag,group in a[section].items():
            for m,row0 in group.items():
                check(row0==b[section][tag][m],section,m)
    for m,table in a["matched"].items():
        check(table==b["matched"][m],m)
    print("Local controls, counts and partitions OK")
