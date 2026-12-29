"""Audit one sealed complete-history measurement. Never recollect here."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import live326t as live
from live326t import cap, check, digest, FULL, MODES
import score325t as prior
from score321t import controls, stats, timing, load as previous, tc
from verify297 import MAXIMUM

DEST = HERE/'scores326t.json'
EARLIER = '526a7b344a6f7380892ae2a64213e67700543d4cdbde20227a1865ce140a33bf'


def run(root, pin):
    current = live.load(pin)
    frozen = json.loads(live.v.DEST.read_bytes())['records']
    old_masks, old = prior.base.sealed()
    last = prior.sealed(EARLIER)['python']
    truth, cuts = controls(root)
    older = previous()
    check(set(current)==set(last)==set(old)==set(cuts)==set(older))
    groups, totals, transitions = (defaultdict(Counter) for _ in range(3))
    clocks = defaultdict(list)
    for i,rec in enumerate(cap.a.ARCH.m.source(root)):
        if i not in FULL:
            continue
        direct = [e for e in rec['events'] if cap.p.direct(e)]
        attempts = [e['method']=='POST' and e['path']=='/session' for e in direct]
        visible = [j for j,e in enumerate(direct) if not (attempts[j] and e['status']==200)]
        spans,_ = tc.spans(rec,truth[i])
        tables,shared = {},{}
        for mode in MODES:
            key = i,mode
            kind,_,offset = mode.partition('/')
            lost = cap.p.f.m.losses(len(direct),kind.removeprefix('both_'),i+int(offset or 0))
            past = dict(zip(visible,older.pop(key),strict=True))
            before = cap.unpack(old_masks[f'{i}/{mode}'])[::2]
            masks = cap.unpack(frozen[f'{i}/{mode}'])[1::5]
            rows,local = {},{}
            columns = (masks,before,attempts,lost,cuts.pop(key),old.pop(key),
                       last.pop(key),current.pop(key))
            for j,(mask,orig,attempt,drop,cut,earlier,recent,obs) in enumerate(zip(*columns,strict=True)):
                prior.validate(earlier,orig,attempt,drop)
                prior.validate(recent,orig,attempt,drop)
                rows[j] = prior.validate(obs,mask,attempt,drop)
                bound = min(cut,*earlier[:4],*recent[:4],*obs[:4])
                if j in past:
                    check(past[j][2]==drop)
                    bound = min(bound,*past[j][0][:4])
                local[j] = bound
                shared[j] = min(shared.get(j,MAXIMUM),bound)
                for k,x in [('end',obs[8]),('decision',obs[5]-obs[4]),('issue',obs[5]),
                            ('current', min(obs[:4])),('individual',bound)]:
                    clocks[k].append(x)
            check(len(rows)==len(truth[i]))
            tables[mode] = rows,local
        for mode,(rows,local) in tables.items():
            for j,(p,o,first) in enumerate(truth[i]):
                clocks['common'].append(shared[j])
                for view,q in (('primary',p),('ordered',o)):
                    m = prior.metrics(rows[j],q,local[j],shared[j])
                    groups[view,i,mode,q].update(m)
                    for key in (view,f'{view}/{q}'):
                        totals[key].update(m)
                    if first:
                        totals[view+'/first'].update(m)
            for k,q,deadline,points in spans:
                for what,seq in (('first',points[:1]),('any',points)):
                    metrics = timing(seq,deadline,q,rows,local,shared)
                    for key in (what,f'{what}/{q}'):
                        transitions[key].update(metrics)
    check(not cuts and not old and not older and not last and not current)
    check(len(groups)==2352 and totals['primary']['n']==113239 and transitions['first']['n']==2597)
    return dict(capture=pin, forecasts=live.PIN, historical=EARLIER, totals=totals,
                transitions=transitions, passes=prior.base.passes(groups),
                clocks_ns={label:stats(x) for label,x in clocks.items()})


if __name__=='__main__':
    check(sys.argv[3:] in ([],['--write']))
    print(cap.t.verify_or_write(DEST,run(Path(sys.argv[1]),sys.argv[2]),len(sys.argv)==4))
