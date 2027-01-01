"""One-step evidence fusion on the same prefixes as 470. No wall-clock claim."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import json

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture470 import (observe, series, sources, Machine, build,
                        commit, require, seal_digest, load, c)
from phase_revision470b import Revision

ARMS = ['none','check','notice','both','late','silent','silent_both','marked',
        'blind','fifth','fifth_both']
MODES = ['check','notice','both','both','check','both','both','both']


def observed(row,lines):
    events,info = observe(row,lines)
    terms = {e['received_s']:e for e in c.calls(row).values()}
    assigned = sorted(x[7] for line in lines for x in line)
    require(len(row['mutations'])<=1 and len(assigned)==len(events))
    changes = row['mutations']
    def exposed(t,delay):
        return bool(changes and changes[0]['received_s']+delay<t
                    and changes[0]['from']==terms[t]['target'])
    return [(e,exposed(t,0),exposed(t,0.250))
            for e,t in zip(events,assigned,strict=True)]


def predict(table,events):
    pairs = []
    for _ in range(2):
        pairs.append([table.start(),*(Revision(table,mode) for mode in MODES),
                      table.start(),Revision(table)])
    n = [0,0]
    masks,changed = [],[]
    for (i,op,actual,hints,q),fresh,late in events:
        lanes = pairs[i]
        pred = [lane.begin(op) for lane in lanes]
        masks.append(pred)
        h,anonymous,flagged,silent = hints
        arms = [(h,False),(None,fresh),(h,fresh),(h,late),(silent,False),
                (silent,fresh),(flagged,fresh),(anonymous,fresh)]
        lanes[0].finish(None)
        for lane,(value,notice) in zip(lanes[1:9],arms,strict=True):
            lane.finish(None,hint=value,notice=notice)
        k = None if n[i]%5==0 else actual
        lanes[9].finish(k)
        lanes[10].finish(k,hint=h,notice=fresh)
        n[i] += 1
        changed.append([int(lane.candidate is not None)
                        for lane in lanes[1:9]+lanes[10:]])
    return masks,changed


def capture(smoke):
    table = Machine(build([line for _,line in sources()])[0])
    records,pins = [],[]
    for key,row,lines in series(smoke):
        events = observed(row,lines)
        rec = (key,events,*predict(table,events))
        pins.append(seal_digest(rec))
        records.append(rec)
    return records,pins,dict(arms=ARMS,states=len(table.all))


def score(records,pins):
    rows,session,flags = (defaultdict(Counter) for _ in range(3))
    for (key,events,masks,changed),pin in zip(records,pins,strict=True):
        require(pin==seal_digest((key,events,masks,changed)))
        prefix = key[0]+'/'+key[1]+'/'
        prev = [None,None]
        balance = Counter()
        for ((i,op,k,_,q),_,_),pred,staged in zip(events,masks,changed,strict=True):
            old = prev[i]
            trans = old is not None and old!=q
            prev[i] = q
            for arm,b in zip(ARMS[1:9]+ARMS[10:],staged,strict=True):
                x = flags[prefix+arm]
                if b:
                    require(op=='O')
                    x['pending'] += 1
                    x['routine'] += int(q==0)
                    x['wrong_code'] += int(k!=409)
            for name,m in zip(ARMS,pred,strict=True):
                base = pred[9 if name.startswith('fifth') else 0]
                require(m==base or m==2)
                x = rows[prefix+name+'/'+str(q)]
                target = 1<<q
                h,e = int(m==target),int(not m&target)
                x['n'] += 1
                x['h'] += h
                x['e'] += e
                x['diff'] += int(m!=base)
                if m!=base:
                    x['added'] += e
                    x['removed'] += int(not base&target)
                balance[name] += e-int(not base&target)
                if trans:
                    x['t'] += 1
                    x['th'] += h
                    x['te'] += e
                    if q==1 and old==2:
                        x['n21'] += 1
                        x['e21'] += e
        for arm,b in balance.items():
            session[prefix+arm][str((b>0)-(b<0))] += 1
    return dict(by=rows,session=session,flags=flags)


def audit(d,smoke=False):
    for k,x in d['by'].items():
        require(0<=x['h']+x['e']<=x['n'] and x['diff']<=x['n'])
        require(0<=x.get('te',0)+x.get('th',0)<=x.get('t',0))
    if not smoke:
        for arm in ARMS:
            require(sum(sum(x.values()) for k,x in d['session'].items()
                        if k.split('/')[-1]==arm)==324)
            require(sum(x['n'] for k,x in d['by'].items()
                        if k.split('/')[2]==arm)==231656)


def main():
    require(sys.argv[1:] in (['--audit'],['--collect'],['--smoke'],['--verify']))
    result = HERE/'results470b.json'
    mode = sys.argv[1]
    create, smoke = mode == '--collect', mode == '--smoke'
    if mode=='--audit':
        saved = load(result.name)
        require(saved['seal']==load('seal470b.json'))
        audit(saved)
        return
    if create:
        require(not result.exists() and not (HERE/'seal470b.json').exists())
    records,pins,meta = capture(smoke)
    seal = {}
    if not smoke:
        seal = commit(pins, meta, 'seal470b.json') if create else load('seal470b.json')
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
