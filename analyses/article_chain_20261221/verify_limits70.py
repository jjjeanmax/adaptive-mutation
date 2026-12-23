"""Cross-check finite-sample scheduling and coverage bounds. Optional SciPy."""
from collections import Counter, defaultdict
from pathlib import Path
import json

from recount70 import HERE, load, require
from verify_limits68 import solve


def main():
    report=json.loads((HERE.parent/'recount70.json').read_bytes())['full']
    rows=[x for x in load("full") if x["selected"]]
    for name,cut in [('untimed',None),('due','due'),('before','commit')]:
        counts, credits = defaultdict(Counter), defaultdict(Counter)
        for row in rows:
            key,q = row['key'],int(row['truth'][1:])
            counts[key][q] += 1
            credits[key][q] += int(cut is None or row[cut])
        d,g = list(counts.values()), [credits[k] for k in counts]
        item=report["bounds"][name]
        require(len(d)==report['groups'])
        require(solve(d,g,False)==item['ceiling'])
        require(sum(max(row.values()) for row in g)==item['majority'])
        feasible=solve(d,g,True)
        require((feasible is not None)==item['feasible_in_sample'])
        for q in range(6):
            def swap(table):
                return [Counter({(0 if k==q else q if k==0 else k):n
                                 for k,n in row.items()}) for row in table]
            require(solve(swap(d),swap(g),False,routine=True)==item['phases']['q'+str(q)])
        print(name,len(d),item['ceiling'],feasible)


if __name__=="__main__":
    main()
