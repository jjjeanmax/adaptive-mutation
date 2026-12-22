"""Post-hoc sensitivity only. No controller calls to a service and no actual mutation."""
from collections import Counter
import json
import subprocess
import sys

from ambiguity import observation
from audit import AGE, BASE, INDEX, PHASES, archive, check, inspect, wire

CASES = {
    'observed': ((8,2,1),(4,1,2)),
    'observed_mtd': ((8,2,1),(5,1,1))
}
POLICIES = ('PI_phase','Pstate','PI_obs','Prule')


def proposals():
    """Evaluate every phase input for every independent policy fixture, without trial data."""
    inputs = [[q] for q in PHASES]+[['q0',q] for q in PHASES[1:]]+[list(PHASES)]
    script = """
import json,sys
from choice import FACTS,pick
policies,phases = json.load(sys.stdin)
print(json.dumps([[name,h,v,pick(name,v,h,0)]
                  for name in policies for h in FACTS for v in phases]))
"""
    cmd = [sys.executable,'-X','utf8','-B','-S','-c',script]
    out = subprocess.run(cmd,cwd=BASE.parent,input=wire([POLICIES,inputs]),check=True,stdout=subprocess.PIPE)
    table = {}
    for name,h,phases,choice in json.loads(out.stdout):
        table.setdefault((name,h),{})[tuple(phases)] = choice
    check(len(table)==28 and all(len(v)==12 for v in table.values()),'fixture coverage')
    return table


def replay(node):
    data,*tables = archive(node)
    seen = set()
    rows = []
    example = []
    for line,block in enumerate(data,1):
        for i,row in enumerate(inspect(*block,*tables,seen)):
            pos = (line,i//2+1,i%2+1)
            rows.append(row)
            if pos in CASES[node]:
                r = block[1][i//2]['rows'][i%2]
                example.append((pos,observation(r),row['answers']['mandate'],row['truth'],row['elapsed']))
    check(len(rows)==2400 and len(example)==2 and example[0][1]==example[1][1]
          and all(v==['q5'] and t<AGE for _,_,v,_,t in example)
          and {q for _,_,_,q,_ in example}=={'q0','q5'},'pair')
    return rows,example


def compare(rows,action,variant):
    """Reference gets the same time mask. No action has been executed."""
    counts = Counter()
    for r in rows:
        possible = tuple(r['answers'][variant])
        ref = (r['truth'],) if r['elapsed']<AGE else tuple(PHASES)
        observed,ideal = action[possible],action[ref]
        if observed==ideal:
            counts['equal']+=1
        elif ideal=='a0':
            counts['extra']+=1
        elif observed=='a0':
            counts['omitted']+=1
        else:
            counts['other']+=1
    return tuple(counts[k] for k in ('equal','extra','omitted','other'))


if __name__=='__main__':
    table = proposals()
    for node in INDEX:
        rows,example = replay(node)
        print(node,example)
        for (policy,h),actions in table.items():
            print(policy,h,*(compare(rows,actions,v) for v in ('open','dependency','mandate')))
