"""Passive prefix replay, two serial lanes, no raw export or network."""
from collections import Counter, defaultdict
from itertools import islice
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture467 import sources, require, commit, seal_digest, load, c, refine
from capture462b import paired
from phase_pending467b import build
from phase_handoff469 import Machine
from phase_checks470 import Checks

# 469 channels plus a masked-code ablation, blind pairing and two gap tests.
ARMS = ['full','fifth','none','restore5','restore','blind','flagged','silent','oracle']
SENSORS = ['restore','blind','flagged','silent']


def series(smoke):
    for p in [*(c.a.BASE/p for p in c.a.PINS), *(c.ROOT/v[0] for v in c.PINS.values())]:
        require(p.drive.upper() in ('C:','F:'))
    rows = islice(paired(True),3) if smoke else paired(False)
    for src,row,lines in rows:
        key = src,row['split'],row['run_id']
        yield key,row,lines


def observe(row,lines):
    idx = {x[7]:(i,x) for i,line in enumerate(lines) for x in line}
    require(len(idx)==sum(map(len,lines)))
    sensors = [Checks(monitored=True) for _ in SENSORS]
    counts = Counter(sessions=1)
    events = []
    last = -float('inf')
    votes = 0
    for e in row['events']:
        t = e['received_s']
        require(t>=last)
        last = t
        if t>=row['observation_end_s']:
            continue
        if e['source']=='auth':
            votes += 1
            counts['votes'] += 1
            for j,s in enumerate(sensors):
                if votes%5 or j<2:
                    s.check(e['success'])
                elif j==2:
                    s.gap()
                    counts['dropped'] += 1
            continue
        if e['source']=='flow':
            continue
        require(e['source']=='http')
        if e['target']=='peer':
            if e['method']=='POST':
                require(c.operation(e)=='O')
                counts['peer'] += 1
                for s in sensors:
                    s.peer()
            continue
        op = refine(c.operation(e),e['path'])
        i,x = idx.pop(t,(None,None))
        hints = [s.terminal(op,None if j==1 else i) for j,s in enumerate(sensors)]
        if x is None:
            counts['unassigned'] += 1
            continue
        require(op==refine(c.a.operation(x),x[3]) and e['status']==x[4])
        counts['assigned'] += 1
        events.append((i,op,x[4],hints,x[6]))
    require(not idx)
    for name,s in zip(SENSORS,sensors,strict=True):
        counts[name+'_off'] += int(not s.states)
    return events,counts


def predict(table,events):
    lanes = [[table.start() for _ in range(2)] for _ in ARMS]
    n = [0,0]
    masks = []
    for i,op,k,hints,_ in events:
        # Even if the archive has this operation's outcome, no lane sees
        # any of it before the estimate is issued.
        masks.append([pair[i].begin(op) for pair in lanes])
        every_fifth = n[i]%5==0
        n[i] += 1
        codes = [k,None if every_fifth else k,None,
                 hints[0] if every_fifth else k,*hints,k if op=='O' else None]
        for pair,code in zip(lanes,codes,strict=True):
            pair[i].finish(code)
    return masks


def capture(smoke):
    table = Machine(build([line for _,line in sources()])[0])
    records,pins = [],[]
    for key,row,lines in series(smoke):
        events,info = observe(row,lines)
        rec = (key,events,info,predict(table,events))
        pins.append(seal_digest(rec))
        records.append(rec)
    return records,pins,dict(arms=ARMS,sensors=SENSORS,states=len(table.all))


def score(records,pins):
    rows, audit, change, counts, mixed = (defaultdict(Counter) for _ in range(5))
    for (key,events,info,masks),pin in zip(records,pins,strict=True):
        require(pin==seal_digest((key,events,info,masks)))
        src,split,_ = key
        part = src+'/'+split
        counts[part].update(info)
        prev = [None,None]
        session = defaultdict(Counter)
        for (i,op,k,hints,q),preds in zip(events,masks,strict=True):
            a = prev[i]
            prev[i] = q
            trans = a is not None and a!=q
            if op=='O':
                for s,v in zip(SENSORS,hints,strict=True):
                    x = audit[part+'/'+s]
                    x[str(k)+'/'+str(v)] += 1
            for j,(arm,m) in enumerate(zip(ARMS,preds,strict=True)):
                target = 1<<q
                h,e = int(m==target),int(not m&target)
                base = preds[1 if arm=='restore5' else 2]
                prefix = part+'/'+arm+'/'
                x = rows[prefix+str(q)]
                x['n'] += 1
                x['h'] += h
                x['e'] += e
                x['diff'] += int(m!=base)
                if trans:
                    x['t'] += 1
                    x['th'] += h
                    x['te'] += e
                    if q==1:
                        y = change[prefix+str(a)]
                        y['n'] += 1
                        y['h'] += h
                        y['e'] += e
                if arm in ('restore','restore5','blind','silent','flagged'):
                    if m!=base:
                        session[arm]['diff'] += 1
                        delta = e-int(not base&target)
                        session[arm]['delta'] += delta
                        if delta:
                            session[arm]['added' if delta>0 else 'removed'] += 1
                        if trans and q==1:
                            session[arm]['q1'] += delta
        for arm in ('restore','restore5','blind','silent','flagged'):
            s = session[arm]
            z = mixed[part+'/'+arm]
            for w in ('delta','q1'):
                z[w+'/'+str((s[w]>0)-(s[w]<0))] += 1
            z['changed'] += int(s['diff']>0)
            for w in ('diff','added','removed'):
                z[w] += s[w]
    return dict(by=rows,openings=audit,into1=change,counts=counts,session=mixed)


def audit(d,smoke=False):
    for key,x in d['by'].items():
        require(0<=x['e']+x['h']<=x['n'] and x['diff']<=x['n'])
        require(x.get('th',0)+x.get('te',0)<=x.get('t',0)<=x['n'])
    if not smoke:
        for part,x in d['counts'].items():
            for arm in ARMS:
                prefix = part+'/'+arm+'/'
                require(sum(s['n'] for k,s in d['by'].items() if k.startswith(prefix))==x['assigned'])
        require(sum(x['sessions'] for x in d['counts'].values())==324)
        require(d['counts']['r06/held_out_test']['assigned']==168686)

def main():
    require(sys.argv[1:] in (['--audit'],['--collect'],['--smoke'],['--verify']))
    result = HERE/'results470.json'
    mode = sys.argv[1]
    create, smoke = mode == '--collect', mode == '--smoke'
    if mode=='--audit':
        saved = load(result.name)
        require(saved['seal']==load('seal470.json'))
        audit(saved)
        return
    if create:
        require(not result.exists() and not (HERE/'seal470.json').exists())
    records,pins,meta = capture(smoke)
    seal = {}
    if not smoke:
        seal = commit(pins, meta, 'seal470.json') if create else load('seal470.json')
        require(seal['blocks']==len(pins)==324 and seal['observations']==seal_digest(pins))
        require(all(seal[k]==v for k,v in meta.items()))
    doc = dict(seal=seal,**score(records,pins))
    audit(doc,smoke)
    if smoke:
        print('technical traces passed')
        return
    if create:
        with result.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    require(doc==load(result.name))
    print('All logical estimates match.')


if __name__ == '__main__':
    main()
