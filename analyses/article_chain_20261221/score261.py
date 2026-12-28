"""Offline comparison of preregistered history updates. No delivery claim."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

import capture261 as live
from capture261 import a, check, HERE, verify_or_write, old
from score259 import groups, reference, tally, intervals, opportunities
from score260c import compare

LOCK = 'b923d9cbe23f4535ba634fbd4fc588f5e1e4813684d6cede74684ab5d5eb2592'
DEST = HERE/'score261.json'


def score(root):
    check(a.c.digest(live.DEST)==LOCK)
    saved = json.loads(live.DEST.read_bytes())
    original = json.loads(old.DEST.read_bytes())
    check(saved['pins']==live.pins() and saved['arms']==list(live.ARMS))
    calls = defaultdict(lambda:defaultdict(Counter))
    changes = defaultdict(lambda:defaultdict(Counter))
    transitions = defaultdict(Counter)
    per_run = defaultdict(list)
    for i,rec in enumerate(a.ARCH.m.source(root)):
        refs = reference(rec)
        pairs,first = groups(refs)
        spans = [s for s in intervals(rec,refs) if s[0]=='change']
        scratch = old.unpack(original['records'][f'{i}/clean'])
        clean = [r[0] for r in scratch]
        for mode in live.MODES:
            key = f'{i}/{mode}'
            rows = live.unpack(saved['records'].pop(key))
            control = [r[0] for r in rows]
            check(len(refs)==len(rows)==len(scratch))
            if mode in old.MODES:
                check(control==[r[0] for r in old.unpack(original['records'].pop(key))])
            for arm,masks in zip(live.ARMS,zip(*rows,strict=True),strict=True):
                name = mode+'/'+arm
                part = defaultdict(Counter)
                tally(part,refs,masks,control,scratch,pairs,first)
                for k,v in part.items():
                    if k in ('last','before_last') or k.startswith('pair_') and k!='pair_q3':
                        continue
                    calls[name][k].update(v)
                for k,v in compare(refs,clean,masks).items():
                    changes[name][k].update(v)
                per_run[name].append([[part[f'q{q}'][key] for key in ('n','correct','excluded')]
                                      for q in range(6)])
                for _,q,start,end,indices in spans:
                    transitions[name].update(opportunities(refs,masks,indices,q,start,end,False))
    check(not saved['records'] and not original['records'])
    passed = {}
    decision = {}
    for key,runs in per_run.items():
        full = [run for run in runs if all(n for n,_,_ in run)]
        cell = calls[key]
        check(len(full)==4 and cell['all']['n']==6088 and cell['first']['n']==93)
        check(cell['pairs']['n']==524 and cell['pair_q3']['n']==3)
        check(transitions[key]['n']==108 and transitions[key]['any_before']==90)
        passed[key] = sum(all(5*h>=4*n and n>=20*lost for n,h,lost in run) for run in full)
        if not key.startswith('clean/'):
            decision[key] = (passed[key]==4 and not changes[key]['all']['new_exclusion']
                             and not cell['first']['loss'] and not cell['pairs']['loss'])
    return dict(calls=calls,full_pass_without_time=passed,per_run_n_h_e=per_run,
                compared_to_clean=changes,qualifies_before_time=decision,changes=transitions,
                script=a.c.digest(Path(__file__)),seal=LOCK,primary_delivery=None,corporate=None)


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,score(Path(sys.argv[1])),len(sys.argv)==3))
