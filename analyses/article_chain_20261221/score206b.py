"""Join the sealed length diagnostics with the known archive once."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import predict206b as b
from predict206b import c, HERE, check, digest, save, v
from score206 import prior, unpack

FROZEN = '5b4f1aefee16c334a00dcb8f6904626e0d9379dc17821c69b4b10fd935c29037'


def masks(encoded,n):
    return list(unpack({'masks':encoded},n))


def control(rows):
    out = {}
    for key,value in rows.items():
        veto,case,index = key.split('/')
        items = masks(value,512)
        stop = int(index)
        alerts = {i//4 for i,x in enumerate(items) if not x&1}
        check(all(x&1 for i,x in enumerate(items) if i%4<=stop))
        out[key] = dict(n=len(items),correct=items.count(1),
                        excluded=sum(1 for x in items if not x&1),tasks=len(alerts))
    check(len(out)==40)
    return out


def audit(root):
    check(digest(HERE/'sealed206b.json')==FROZEN)
    d = c.read('sealed206b')
    check(d['pins']==b.pins())
    earlier = c.read('sealed206')['jobs']
    scores = defaultdict(lambda:defaultdict(Counter))
    by_run = {}
    matched = 0
    for i,rec in enumerate(v.p.archives.m.source(root)):
        refs = prior.b.reference(rec)
        first = prior.b.firsts(rec,refs)
        pairs,_ = prior.b.groups(refs)
        for mode in v.MODES:
            previous = {k:masks(earlier[f'{mode}/{i}/{k}']['columns'][2],len(refs))
                        for k in ('pair','checked','no_bit','shared')}
            for missing in (0,1):
                baseline = previous['no_bit' if missing else 'pair']
                for veto in (0,1):
                    for case in (b.BITS if missing else b.CASES):
                        key = f'{mode}/{i}/{missing}/{veto}/{case}'
                        tag = f'{mode}/{missing}/{veto}/{case}'
                        column,stats = d['jobs'].pop(key)
                        vals = masks(column,len(refs))
                        if case=='clean':
                            check(vals==baseline)
                            matched += len(vals)
                        if case in ('hidden','novel'):
                            check(vals==previous['checked'])
                        if not veto and case in ('both','all'):
                            check(vals==previous['shared'])
                        table = scores[tag]
                        table['service'].update(stats)
                        for j,(x,old,ref) in enumerate(zip(vals,baseline,refs,strict=True)):
                            q = ref[3]
                            bit = 1<<q
                            for name in ('all',f'q{q}',*([f'first_q{q}'] if j in first else [])):
                                table[name].update(n=1,correct=int(x==bit),excluded=int(not x&bit),
                                                   ambiguous=int(x.bit_count()>1),changed=int(x!=old),
                                                   extra=int(bool(old&bit) and not x&bit),
                                                   lost=int(x!=bit and old==bit),
                                                   gained=int(x==bit and old!=bit))
                        for q,l,r,_ in pairs:
                            for name in ('pairs',f'pair_q{q}'):
                                table[name].update(n=1,correct=int(vals[l]==1 and vals[r]==1<<q))
                        by_run[key] = [sum(x==1<<ref[3] for x,ref in zip(vals,refs,strict=True)),
                                       sum(not x&(1<<ref[3]) for x,ref in zip(vals,refs,strict=True))]
    check(len(scores)==52 and not d['jobs'] and len(by_run)==624 and matched==6088*8)
    for t in scores.values():
        check(t['all']['n']==6088 and t['pairs']['n']==524 and t['first_q1']['n']==28)
        t['gates_before_time'] = [
            int(5*r['correct']>=4*r['n']>0 and 20*r['excluded']<=r['n'])
            for r in (t[f'q{k}'] for k in range(6))]
    return dict(frozen=FROZEN,counts=scores,by_run=by_run,matched_clean=matched,
                control=control(d['control']),timing=None,independent_incidents=None)


if __name__=='__main__':
    save('score206b',audit(Path(sys.argv[1])),sys.argv[2:])
