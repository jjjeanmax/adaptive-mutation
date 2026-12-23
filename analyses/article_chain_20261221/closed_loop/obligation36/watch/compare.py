"""Offline proposals on common hypothetical histories. Never issues an action."""
from collections import Counter
import json
import subprocess
import sys

from verify import AGE, check, HERE, load, METHODS, SEALS, wire
from watchdog import PHASES


def table():
    # Keep the estimator and the article 3 adapter in different interpreters.
    inputs = [[p] for p in PHASES]+[['q0',p] for p in PHASES[1:]]+[list(PHASES)]
    script = """
import json,sys
from choice import FACTS,pick
inputs=json.load(sys.stdin)
print(json.dumps([[name,h,v,pick(name,v,h,0)]
                  for name in ('PI_phase','PI_obs','Pstate','Prule')
                  for h in FACTS for v in inputs]))
"""
    cmd = [sys.executable,'-X','utf8','-B','-S','-c',script]
    out = subprocess.run(cmd,cwd=HERE.parents[1],input=wire(inputs),check=True,stdout=subprocess.PIPE)
    actions = {}
    for method,history,states,action in json.loads(out.stdout):
        actions.setdefault((method,history),{})[tuple(states)] = action
    check(len(actions)==28 and all(len(a)==12 for a in actions.values()), 'manual histories')
    return actions


def contrast(rows, actions, variant, step):
    counts = Counter()
    for r in rows:
        if r['age'] >= AGE:
            counts['late'] += 1
            continue
        oracle = actions[(r['labels'][step],)]
        actual = actions[tuple(r['answers'][variant])]
        if oracle == actual:
            counts['same'] += 1
        elif oracle == 'a0':
            counts['extra'] += 1
        elif actual == 'a0':
            counts['missed'] += 1
        else:
            counts['different'] += 1
    return tuple(counts[k] for k in ('same','extra','missed','different','late'))


def compare(rows, policies):
    for (policy,history),actions in policies.items():
        for variant in METHODS:
            for step in (0,1):
                yield (policy, history, variant, step), contrast(rows, actions, variant, step)


if __name__ == '__main__':
    policies = table()
    for node in SEALS:
        for index,result in compare(load(node), policies):
            print(node,*index,*result)
