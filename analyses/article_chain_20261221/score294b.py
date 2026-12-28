"""Count both recovered routine alternatives and lost correct singleton answers."""
from collections import Counter,defaultdict
from itertools import product
from pathlib import Path
import json
import sys
import capture294b as b
from capture294b import OUT, g, cap, s, unpack, a, HERE, check, verify_or_write

SCORES = HERE/'scores294b.json'
LOCK = '15f6830b46d62f30860a733f7e0d85ca3552560791512a4d3ddcea12ac303250'


def count(t,bit,answer,base):
    check(answer in (base,base|1))
    t.update(n=1,correct=int(bit==answer),excluded=int(not answer&bit),
             added=int(bool(base&bit) and not answer&bit),changed=int(answer!=base),
             lost=int(bit==base and bit!=answer),recovered=int(not base&bit and answer&bit!=0))


def normal(data):
    summary = defaultdict(Counter)
    details = {}
    for key,packet in data.items():
        table = defaultdict(Counter)
        for row in unpack(packet):
            for name,z in zip(g.MODES,row,strict=True):
                count(table[name],1,z,row[0])
        for name,c in table.items():
            summary[name].update(c)
        details[key] = {name:[c['correct'],c['excluded']] for name,c in table.items()}
    return dict(total=summary,correct_excluded=details)


def score(root):
    check(a.c.digest(OUT)==LOCK)
    data = json.loads(OUT.read_bytes())
    check(data['pins']==b.pins())
    earlier = json.loads(cap.DEST.read_bytes())
    for key in ('archive','normal','parallel'):
        check(data[key].keys()==earlier[key].keys())
        for label,seq in data[key].items():
            check(all(l[0]==r[0] for l,r in zip(unpack(seq),cap.unpack(earlier[key][label]),strict=True)))
    controls = {k:normal(data[k]) for k in ('normal','parallel')}
    inputs = list(s.metadata(root))
    result, totals = {}, defaultdict(Counter)
    for mode in cap.MODES:
        sequences = [list(unpack(data['archive'][f'{i}/{mode}'])) for i in range(len(inputs))]
        for view in s.PROTOCOL.VIEWS:
            table = defaultdict(Counter)
            for info,seq in zip(inputs,sequences,strict=True):
                refs,pairs,first,phases = info
                counts = {m:[Counter() for q in range(6)] for m in g.MODES}
                for j,(row,q) in enumerate(zip(seq,phases[view],strict=True)):
                    for name,ans in zip(g.MODES,row,strict=True):
                        count(counts[name][q],1<<q,ans,row[0])
                        if j in first:
                            table[name].update(first=1,first_correct=int(ans==1<<q))
                for col,name in enumerate(g.MODES):
                    six = counts[name]
                    if all(c['n'] for c in six):
                        table[name].update(full=1,passed=cap.prior.passes(six))
                    for q,c in enumerate(six):
                        table[name].update(c)
                        table[name].update({f'lost_q{q}':c['lost']})
                    for q,l,h,_ in pairs:
                        ok = int(seq[l][col]==1 and seq[h][col]==1<<q)
                        table[name].update(pairs=1,correct_pairs=ok,q3_correct=int(q==3)*ok)
            result[f'{mode}/{view}'] = table
            for name,t in table.items():
                check(t['n']==6088 and t['full']==4 and t['added']==0)
                totals[name+'/'+view].update(t)
    criteria = {}
    for name in g.MODES:
        routine = all(20*c['total'][name]['excluded']<=c['total'][name]['n']
                      for c in controls.values())
        archive = all(v[name]['passed']==4 and v[name]['lost']==0 and
                      v[name]['correct_pairs']>=v['base']['correct_pairs'] for v in result.values())
        criteria[name] = dict(routine=routine,archive=archive,usable=archive and routine)
    return dict(capture=LOCK,controls=controls,results=result,totals=totals,criteria=criteria,
                corporate=None,delivery=None)


if __name__ == '__main__':
    check(sys.argv[2:] in ([],['--write']))
    print(verify_or_write(SCORES,score(Path(sys.argv[1])),bool(sys.argv[2:])))
