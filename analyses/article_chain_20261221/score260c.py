"""Score frozen decisions. Conditional robustness is distinct from delivery."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

import capture260c as live
from capture260c import a, check, HERE, verify_or_write, old
from score259 import groups, reference, tally

LOCK = 'd08f28aa3396f5586caa4327243a60e823a9c5221740148d952361e35a56ffe0'
DEST = HERE/'score260c.json'


def compare(refs,clean,masks):
    result = defaultdict(Counter)
    for r,base,new in zip(refs,clean,masks,strict=True):
        q = r[3]
        bit = 1<<q
        for tag in ('all',f'q{q}'):
            result[tag].update(n=1,omitted=int((new&base)!=base),
                               new_exclusion=int(bool(base&bit) and not new&bit),
                               rescue=int(not base&bit and bool(new&bit)),
                               lost_single=int(base==bit and new!=bit),
                               gained_single=int(new==bit and base!=bit))
    return result


def score(root):
    check(a.c.digest(live.DEST)==LOCK)
    saved = json.loads(live.DEST.read_bytes())
    original = json.loads(old.DEST.read_bytes())
    check(saved['pins']==live.pins() and saved['arms']==list(live.ARMS))
    calls = defaultdict(lambda:defaultdict(Counter))
    changes = defaultdict(lambda:defaultdict(Counter))
    per_run = defaultdict(list)
    for i,rec in enumerate(a.ARCH.m.source(root)):
        refs = reference(rec)
        pairs,first = groups(refs)
        clean = [r[0] for r in old.unpack(original['records'][f'{i}/clean'])]
        for mode in live.MODES:
            key = f'{i}/{mode}'
            rows = live.unpack(saved['records'].pop(key))
            scratch = old.unpack(original['records'].pop(key))
            control = [r[0] for r in scratch]
            check(control==[r[0] for r in rows] and len(rows)==len(refs))
            for arm,masks in zip(live.ARMS,zip(*rows,strict=True),strict=True):
                name = mode+'/'+arm
                part = defaultdict(Counter)
                tally(part,refs,masks,control,scratch,pairs,first)
                for k,v in part.items():
                    calls[name][k].update(v)
                for k,v in compare(refs,clean,masks).items():
                    changes[name][k].update(v)
                per_run[name].append([[part[f'q{q}'][key] for key in ('n','correct','excluded')]
                                      for q in range(6)])
    check(not saved['records'] and not original['records'])
    passed = {}
    decision = {}
    for key,runs in per_run.items():
        full = [run for run in runs if all(n for n,_,_ in run)]
        cell = calls[key]
        check(len(full)==4 and cell['all']['n']==6088 and cell['first']['n']==93)
        check(cell['pairs']['n']==524 and cell['pair_q3']['n']==3)
        passed[key] = sum(all(5*h>=4*n and n>=20*lost for n,h,lost in run) for run in full)
        if key.startswith('both_bursts/'):
            decision[key] = (passed[key]==4 and not changes[key]['all']['new_exclusion']
                             and not cell['first']['loss'] and not cell['pairs']['loss'])
    return dict(calls=calls,full_pass_without_time=passed,per_run_n_h_e=per_run,
                compared_to_clean=changes,qualifies_before_time=decision,
                script=a.c.digest(Path(__file__)),seal=LOCK,primary_delivery=None,corporate=None)


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,score(Path(sys.argv[1])),len(sys.argv)==3))
