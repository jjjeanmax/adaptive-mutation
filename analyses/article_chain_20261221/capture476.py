"""Passive two-client replay after an observable service conflict."""
from bisect import bisect_right
from collections import Counter, defaultdict
from itertools import islice, product
from pathlib import Path
import json
import sys
import zlib

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture475 import (c, project, ns, sources, Machine, build, Echo,
                        load, commit, seal_digest, require, truth, target)
from phase_transfer476 import Transfer, Exceptions

MODES = ('full','hidden','none')
RULES = ('recover','carry','output','union','previous_op','restart','direct','short')


def models():
    rows = sources()
    lines = [line for _,line in rows]
    require(len(lines)==144 and sum(map(len,lines))==37936)
    folds = [[line for k,line in rows if k[0]==src] for src in ('r04','r05')]
    require(sum(map(len,folds))==144)
    fit = Exceptions(folds)
    require(fit.after=={False:1,True:2})
    table,control = (Machine(build(lines,direct=f)[0]) for f in (False,True))
    return (table,*(Transfer(table,fit,m) for m in Transfer.MODES),
            control,Transfer(control,fit,'carry'))


def predict(events,tables,mode):
    observers = [Echo(table,recover=True) for table in tables]
    lanes = [[],[]]
    for t,i,d,op,k in events:
        if i is None:
            for x in observers:
                x.notice(ns(t),d,op,k)
            continue
        lost = mode=='none' or mode=='hidden' and len(lanes[i])%5==4
        answers = [x.receipt(ns(t),i,d,None if lost else k)[0] for x in observers]
        lanes[i].append((t,answers))
    for x in observers:
        x.finish()
    return lanes


def challenge(tables):
    out = {}
    # Identical presentations under both readings. No role goes to a model.
    for history,failed,next_op in product(('GOLG','GCCG','GOCO','GOOHJ'), 'OCRH', 'CDXG'):
        word = history+failed+next_op
        masks = []
        for table in tables:
            state = 0
            for j,op in enumerate(word):
                mask,links = table.rows[state][op]
                if j+1<len(word):
                    state = links.get(409 if j+2==len(word) else 200,0)
            masks.append(mask)
        out[word]=masks
    return out


def capture(smoke):
    tables = models()
    records,pins = [],[]
    cases = challenge(tables)
    for src,_,r,_ in islice(c.inputs(smoke),3 if smoke else None):
        key = [src,r['run_id']]
        events = list(project(r))
        pred = {m:predict(events,tables,m) for m in MODES}
        pins.append(seal_digest((key,events,pred)))
        records.append((key,zlib.compress(json.dumps(pred,separators=(',',':')).encode(),1)))
    require(len(records)==(3 if smoke else 276))
    return records,pins,dict(challenge=seal_digest(cases),rules=list(RULES)),cases


def stress(cases):
    scores = defaultdict(Counter)
    require(len(cases)==64)
    for masks in cases.values():
        for rule,mask in zip(RULES,masks,strict=True):
            scores[rule].update(n=1,h0=int(mask==1),h1=int(mask==2),
                                e0=int(not mask&1),e1=int(not mask&2),
                                same=int(mask==masks[0]))
    return scores


def score(records,pins,smoke):
    stats,windows,delta,session,other = [defaultdict(Counter) for _ in range(5)]
    for (key,blob),pin,(src,_,r,_) in zip(records,pins,islice(c.inputs(smoke),len(records)),strict=True):
        pred = json.loads(zlib.decompress(blob))
        require(key==[src,r['run_id']] and pin==seal_digest((key,list(project(r)),pred)))
        ts,labels = truth(r)
        end = r['observation_end_s']
        for m,lanes in pred.items():
            first = 0
            for i,lane in enumerate(lanes):
                require([v[0] for v in lane]==[e['time_s'] for e in r['clients'] if e['actor']==c.ref.ACTORS[i]])
                bad = [False]*len(RULES)
                for t,answers in lane:
                    if t>=end:
                        continue
                    q = target(ts,labels,i,t)
                    bit = 1<<q
                    for j in range(first,len(RULES)):
                        mask = answers[j]
                        require(0<mask<=63)
                        hit = mask==bit
                        error = not mask&bit
                        bad[j] |= error
                        if mask!=answers[0]:
                            old = answers[0]
                            delta[f'{m}/{RULES[j]}/q{q}'].update(n=1,gain=int(hit),lost=int(old==bit),
                                fixed=int(not old&bit and not error),harm=int(old&bit!=0 and error))
                        for s in (src,'all'):
                            stats[f'{s}/{m}/{RULES[j]}/q{q}'].update(n=1,h=int(hit),e=int(error))
                if i==0:
                    for j in range(first,len(RULES)):
                        session[m+'/'+RULES[j]].update(n=1,false=int(bad[j]))
            times = [v for v in lanes[1] if v[0]<end]
            clock = [v[0] for v in times]
            for i,t in enumerate(ts[1:],1):
                q = labels[i]
                bit = 1<<q
                stop = min(end,t+.25,ts[i+1] if i+1<len(ts) else end)
                if q==0:
                    require(r['truth'][i]['reason']=='agent_stopped')
                    marker = next((e['ended_s'] for e in r.get('episodes',())
                                   if not e['right_censored'] and t<=e['ended_s']<stop),None)
                    for lag in (0,50,200,250):
                        start = marker+lag/1000 if marker is not None else stop
                        visible = start<stop
                        row = next((v for v in lanes[0] if start<v[0]<stop),None)
                        for j,rule in enumerate(RULES):
                            mask = row[1][j] if row else 63
                            other[f'{src}/{m}/{rule}/{lag}'].update(n=1,marked=int(marker is not None),
                                visible=int(visible),next=int(bool(row)),h=int(mask==1),e=int(not mask&1))
                a = bisect_right(clock,t)
                w = []
                while a<len(times) and clock[a]<stop:
                    w.append(times[a][1])
                    a += 1
                for j in range(first,len(RULES)):
                    masks = [z[j] for z in w]
                    error = any(not mask&bit for mask in masks)
                    for s in (src,'all'):
                        windows[f'{s}/{m}/{RULES[j]}/q{q}'].update(n=1,first=int(bool(w) and masks[0]==bit),
                              hit=int(bit in masks),empty=int(not w),clean=int(bit in masks and not error),e=int(error))
    return dict(returns=stats,windows=windows,delta=delta,sessions=session,other=other)


def audit(doc,smoke=False):
    ref = load('results475.json')
    for section in ('windows','returns'):
        rows = doc[section]
        for k,r in rows.items():
            s,m,rule,q = k.split('/')
            require(r['n']==rows[f'{s}/full/recover/{q}']['n'])
            if s=='all':
                require(all(count==sum(rows.get(f'{a}/{m}/{rule}/{q}',{}).get(i,0)
                                      for a in ('r04','r05','r06')) for i,count in r.items()))
            if rule in ('recover','direct') and not smoke:
                require(ref[section][k]==r)
    for k,r in doc['other'].items():
        require(0<=r['h']+r['e']<=r['next']<=r['visible']<=r['marked']<=r['n'])
        if k.endswith('/250'):
            require(r['visible']==0)
    for r in doc['stress'].values():
        require(r['n']==64 and r['h0']+r['h1']<=64)


def main():
    require(sys.argv[1:] in (['--audit'],['--collect'],['--smoke'],['--verify']))
    result = HERE/'results476.json'
    mode = sys.argv[1]
    create, smoke = mode == '--collect', mode == '--smoke'
    if mode=='--audit':
        saved = load(result.name)
        require(saved['seal']==load('seal476.json'))
        audit(saved)
        return
    if create:
        require(not result.exists() and not (HERE/'seal476.json').exists())
    records,pins,meta,cases = capture(smoke)
    seal = {}
    if not smoke:
        seal = commit(pins, meta, 'seal476.json') if create else load('seal476.json')
        require(seal['blocks']==len(pins)==276 and seal['observations']==seal_digest(pins))
        require(all(seal[k]==v for k,v in meta.items()))
    doc = dict(seal=seal,stress=stress(cases),**score(records,pins,smoke))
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
