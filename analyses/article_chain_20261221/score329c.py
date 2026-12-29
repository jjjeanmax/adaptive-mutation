"""Audit isolation and score all positions, including unobservable ones."""
from collections import Counter,defaultdict
from pathlib import Path
import json
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture329c as obs
from capture329c import cap,check,digest
from score329 import metadata,passes

DEST = HERE/'scores329c.json'


def audit(root,code):
    check(len(code)==64 and code==digest(obs.DEST) and digest(obs.b.DEST)==obs.REFERENCE)
    trial = json.loads(obs.DEST.read_bytes())
    original = json.loads(obs.b.DEST.read_bytes())
    check(trial['pins']==obs.pins() and trial['binary']==original['binary'])
    refs = list(metadata(root))
    stats = defaultdict(Counter)
    routes = defaultdict(Counter)
    modes = defaultdict(Counter)
    seen = set()
    for key,(both,scheduled,packet,broken,blocked) in trial['runs'].items():
        i,m,at = map(int,key.split('/'))
        check(i in cap.FULL and (not m or scheduled>=0))
        data = cap.unpack(packet)
        rec,_,_,views = refs[i]
        baseline = cap.unpack(original['records'][f'{i}/{cap.MODES[m]}'])
        check(len(data)==len(rec)*2 and len(baseline)==len(rec))
        owner = rec[at][2]
        check(owner in ('agent','legit'))
        check(both==(len(set(r[2] for r in rec[:at+1]))==2))
        groups = []
        if m==0:
            groups.extend(('all_openings','two_known' if both else 'only_one_known'))
        if scheduled>=0:
            item = (i,m,scheduled)
            check(both and item not in seen and scheduled in (0,1))
            seen.add(item)
            groups.extend(('first_each', 'first_'+owner))
        for arm,x,failed in (('split',data[::2],blocked),('isolate',data[1::2],broken)):
            check(x[:at+1]==baseline[:at+1])
            route = Counter(n=1,stopped=failed)
            for j in range(at+1,len(x)):
                if rec[j][2]==owner:
                    route['damaged'] += 1
                    route['improper'] += x[j]!=63
                else:
                    route['neighbour'] += 1
                    route['diff'] += x[j]!=baseline[j]
                    route['unknown'] += x[j]==63
            route['neighbour_changed'] = int(route['diff']>0)
            for sample in groups:
                routes[sample+'/'+arm].update(route)
            for view in ('primary','ordered'):
                counts = [Counter() for q in range(6)]
                for base,mask,q in zip(baseline,x,views[view],strict=True):
                    bit = 1<<q
                    z = counts[q]
                    z['n'] += 1
                    z['correct'] += mask==bit
                    z['excluded'] += not mask&bit
                    z['lost'] += mask!=bit and base==bit
                    z['new_exclusions'] += bool(base&bit) and not mask&bit
                    z['gained'] += mask==bit and base!=bit
                out = Counter()
                for q,z in enumerate(counts):
                    out.update(z)
                    out['missed_phase_'+str(q)] = int(not passes(z))
                ok = all(passes(z) for z in counts)
                out.update(traces=1,passed=int(ok))
                for sample in groups:
                    stats[sample+'/'+arm+'/'+view].update(out)
                if scheduled>=0:
                    modes[f'{arm}/{view}/{m}'].update(n=1,passed=int(ok))
    check(len(seen)==2*len(cap.MODES)*len(cap.FULL))
    grouped = Counter()
    for k,item in modes.items():
        check(item['n']==8)
        grouped[k.rsplit('/',1)[0]] += item['passed']==item['n']
    check(digest(obs.DEST)==code)
    return dict(records=code,code=digest(Path(__file__)),routes=routes,
                complete_mode_passes=grouped,stats=stats,unique_disruptions=len(trial['runs']))


if __name__=='__main__':
    check(len(sys.argv) in (3,4) and sys.argv[3:] in ([],['--write']))
    print(cap.t.verify_or_write(DEST,audit(Path(sys.argv[1]),sys.argv[2]),len(sys.argv)==4))
