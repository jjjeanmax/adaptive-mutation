"""What an independently verified task marker could prevent, before latency."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

import capture236b as h
import score232e as conditional
from capture236b import HERE, a, f, s, prior, MODES, codec, check, verify_or_write
from score236 import b, bounds, order, compare, gates
from phase_request_conditional_access import Branches

DEST = HERE/'score236b.json'
LOCK = '935512e350ee67866f9ee85f1f39837a9fb3adbdeb05e05e6e742999fefc7b6a'
NAMES = ('base','some','owner','neighbor')


def load():
    data = json.loads(h.DEST.read_bytes())
    check(verify_or_write(h.DEST,data,False)==LOCK and data['pins']==h.pins())
    check(data['local']==list(h.LOCAL) and data['earlier']==list(h.OLD))
    return data['records']


def local(root,data,past):
    order.provenance(root)
    stats = defaultdict(lambda:defaultdict(Counter))
    runs = defaultdict(list)
    for i,rec in enumerate(f.m.source(root)):
        refs = s.t.prior.reference(rec)
        tags = order.ordering(rec)
        pairs,first = s.t.prior.groups(refs)
        back = {j for j,r in enumerate(refs) if r[3]==1 and not r[5] and r[7]
                and rec['truth'][r[7]-1]['state']==4}
        for mode in MODES:
            prefix = f'r08b/{i}/{mode}'
            old = h.decode(past,prefix,prior.LABELS)
            table = prior.masks(data.pop(prefix),h.LOCAL,old['base'])
            check(table['matched']==old['matched'])
            for name,col in table.items():
                k = mode+'/'+name
                g = stats[k]
                row = compare(g,refs,tags,back,first,pairs,table['base'],col)
                runs[k].append(row)
                for j,(x,y) in enumerate(zip(table['matched'],col,strict=True)):
                    if x!=y:
                        g['vs_matched'].update(s.unit(x,y,refs[j][3]))
    for k,g in stats.items():
        check((g['all']['n'],g['pair']['n'],g['first']['n'])==(6088,524,93))
        g['passed'] = gates([g[f'q{q}'] for q in range(6)])
        g['full'] = {i:gates(row) for i,row in enumerate(runs[k]) if all(x['n'] for x in row)}
        check(len(g['full'])==4 and not g['all']['extra'] and not g['all']['gain'])
    return dict(stats=stats,runs=runs)


def effects(refs,fixed,coupled,rows,k):
    """Paired extremes on whole allocations, never subtract marginal bounds."""
    def value(pairs):
        values = Counter()
        for i,lane in pairs:
            row = rows[i]
            q = lane * refs[i][2]
            bit = 1 << q
            mask = conditional.columns(row,lane)[k]
            old = row.ordinary
            check(mask & old == old)
            if old==row.choose():
                continue
            lost = old==bit and mask!=bit
            back = not (old & bit) and bool(mask & bit)
            saved = old==bit and mask==bit
            for name in ('all',f'q{q}'):
                values['lost_'+name] += int(lost)
                values['saved_'+name] += int(saved)
                values['back_'+name] += int(back)
        return values
    start = value(fixed)
    lo, hi = start.copy(), start.copy()
    for ix, options in coupled:
        outcomes = [value(zip(ix,allocation,strict=True)) for allocation in options]
        for field in set().union(*outcomes):
            lo[field] += min(row[field] for row in outcomes)
            hi[field] += max(row[field] for row in outcomes)
    return {f'{tag}_{key}':v for tag,c in [('min',lo),('max',hi)] for key,v in c.items()}


def earlier(folder,data,past):
    stats = defaultdict(lambda:defaultdict(Counter))
    totals = defaultdict(lambda:bounds.extrema([],[],[]))
    runs = defaultdict(list)
    check(a.c.digest(prior.DEST)=='0428c331656596d8aea718eb2696862ee20c493c6581c73d09ed6b05f4cf79d3')
    ref = json.loads(prior.DEST.read_bytes())['transfer']['stats']
    for part in a.PARTS:
        for i,rec in enumerate(a.source(folder,part)):
            refs = list(b.prev.reference(rec))
            fixed,coupled = conditional.split(rec,refs)
            pairs = list(b.paired(refs,list(b.observations(rec))))
            early = [j for j,(_,q,_,onset,_) in enumerate(refs) if onset=='strict']
            for mode in MODES:
                prefix = f'{part}/{i}/{mode}'
                old = h.decode(past,prefix,prior.EARLY)
                table = prior.masks(data.pop(prefix),h.OLD,old['base'])
                check(table['some']==old['some'] and len(old['base'])==len(refs))
                rows = [Branches(x,l,r) for x,l,r in
                        zip(table['base'],table['left'],table['right'],strict=True)]
                check(all(x.choose()==v for x,v in zip(rows,old['some'],strict=True)))
                for k,arm in enumerate(NAMES):
                    key = f'{part}/{mode}/{arm}'
                    g = stats[key]
                    result,answers,eff = conditional.evaluate(refs,fixed,coupled,rows,k)
                    delta = Counter(effects(refs,fixed,coupled,rows,k))
                    check(-eff[0]==delta['max_lost_all'] and eff[1]==0)
                    check(eff[2]==delta['max_back_all'] and eff[3]==delta['max_lost_all'])
                    g['effects'].update(delta)
                    bounds.integrate(totals[key],result)
                    full = all(v[4][0] for v in result)
                    passed = [q for q,line in enumerate(result) if line[4][0] and bounds.robust(line)]
                    runs[key].append(dict(n=len(refs),complete=full,passed=passed))
                    g['all'].update(n=len(refs),unknown_owner=len(refs)-len(fixed),
                                    full=int(full),full_pass=int(full and len(passed)==6))
                    for j in early:
                        b.tally(g['first'],answers[j],refs[j][1],rows[j].ordinary)
                    for q,l,r in pairs:
                        good = answers[l]==1 and answers[r]==1<<q
                        prev = rows[l].ordinary==1 and rows[r].ordinary==1<<q
                        g['pairs'].update(n=1,correct=int(good),loss=int(prev and not good))
        print(part,flush=True)
    for k,g in stats.items():
        part,mode,arm = k.split('/')
        check(g['all']['n']==a.N[part])
        g['limits'] = bounds.summarize(totals[k])
        g['passed'] = [q for q,line in enumerate(totals[k]) if bounds.robust(line)]
        if arm in ('base','some'):
            check(g['limits']==ref[k]['limits'] and g['pairs']==ref[k]['pairs']
                  and g['first']==ref[k]['first'])
    return dict(stats=stats,runs=runs)


def audit(root,folder):
    data, past = load(),prior.load()
    result = dict(local=local(root,data,past),transfer=earlier(folder,data,past))
    check(not data)
    return dict(**result,seal=LOCK,script=a.c.digest(Path(__file__)),
                verified_owner_at_use=False,corporate=None,timely=None)


if __name__=='__main__':
    check(len(sys.argv)==3 or sys.argv[3:]==['--write'])
    print(verify_or_write(DEST,audit(Path(sys.argv[1]),Path(sys.argv[2])),len(sys.argv)==4))
