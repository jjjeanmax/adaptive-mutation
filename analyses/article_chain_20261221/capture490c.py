"""Same inputs and ordered prefixes as 489A and 489C. Aggregate results only."""
from pathlib import Path
from itertools import islice
from collections import Counter
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture489a as a
import capture489c as c
from capture489a import inputs, load, commit, seal_digest, require, ref
from phase_restart490c import Detector, learn
from phase_stream490 import Stream

FILE, SEAL = 'results490c.json','seal490c.json'
# Retain the old controls and substitute the direct column during scoring.
INDEX = a.METHODS.index('direct')
NAMES = ['restart' if x=='direct' else x for x in a.METHODS]


def fit():
    data = {'r04': [], 'r05': []}
    for src,*_,lines in a.old.read_set('train'):
        for line in lines:
            if line:
                data[src].append([op for op,k,q in line])
    return tuple(learn(data[x]) for x in ('r04','r05')),seal_digest(data)


def forecast(line,plan,shift,models,tables):
    raw = a.predict(line,plan,shift,models)
    revised = bytearray(raw)
    rule = Detector(tables)
    stream = Stream(models)
    tail, alarms = [], []
    for i,(op,k) in enumerate(ref.observed(plan,shift,line)):
        width = rule.observe(op)
        if width:
            stream = Stream(models)
            for x,code in tail[len(tail)-width+1:]:
                stream.issue(x)
                stream.finish(code)
            alarms.append((i,width))
        out = stream.issue(op)[1]
        stream.finish(k)
        if not alarms:
            require(out==raw[i*c.WIDTH+3])
        revised[i*c.WIDTH+INDEX] = out
        tail = [*tail[-1:],(op,k)]
    return raw.hex(), revised.hex(), alarms


def capture(smoke):
    models, meta = a.fit()
    tables, pin = fit()
    events = []
    docs, pins, prior, controls = [], [], [], []
    require(load(a.SEAL)['training']==load(c.SEAL)['training']==meta)
    for src,kind,miss,shift,lines in islice(inputs(False),3 if smoke else None):
        tag = src,kind,miss,shift
        event=[]
        before, after = {},{}
        for plan in a.PLANS:
            pair = [forecast(line,plan,shift,models,tables) for line in lines]
            for seq,line in zip(pair,lines,strict=True):
                if line:
                    event.append((plan,'whole',len(line),0,seq[2]))
            for i, out in enumerate((before,after)):
                out[plan] = [row[i] for row in pair]
        originals, revised, used = [], [], []
        for side,line in enumerate(lines):
            if not line:
                continue
            head, tail = line[:c.LIMIT], lines[1-side][-c.LIMIT:]
            used.append((tail,head))
            m = len(tail)
            window, alt = {},{}
            for plan in c.PLANS:
                left,right,triggers = forecast(tail+head,plan,(shift-m)%32,models,tables)
                if m:
                    event.append((plan,'joined',len(head),m,triggers))
                cut = 2*c.WIDTH
                for out, seq, joined in ((window,before,left),(alt,after,right)):
                    reset = seq[plan][side][:cut*len(head)]
                    out[plan] = (reset,joined[cut*m:])
                    require(m or out[plan][0]==out[plan][1])
            originals.append((m,window))
            revised.append((m,alt))
        ctrl = (*tag,before),(*tag,originals)
        controls.append([seal_digest((d,x)) for d,x in zip(ctrl,(lines,used),strict=True)])
        doc = (*tag,after),(*tag,revised)
        docs.append(doc)
        prior.append(tuple(map(seal_digest,doc)))
        pins.append(seal_digest((doc,lines,event)))
        events.append((src,event))
    if not smoke:
        for i,k in enumerate((a.SEAL,c.SEAL)):
            require(seal_digest([r[i] for r in controls])==load(k)['observations'])
    return docs,pins,prior,meta,pin,events


def name(k):
    return k.replace('/direct','/restart')


def score(docs,prior,events):
    parts = {}
    for i, (mod,label) in enumerate(((a,'whole'),(c,'prefix'))):
        data = mod.score([row[i] for row in docs],[row[i] for row in prior])
        prev = load((a.RESULT,c.FILE)[i])
        for table in ('totals','blocks'):
            for key,stats in data[table].items():
                require('/direct' in key or stats==prev[table][key])
            data[table] = {name(k):v for k,v in data[table].items() if '/direct' in k}
        parts[label]=data
    alarm = {}
    for src, lines in events:
        for plan,scope,n,m,alerts in lines:
            counts = alarm.setdefault('/'.join((src,plan,scope)),Counter())
            relevant = [(i,width) for i,width in alerts if i>=m]
            correct = [i-m for i,width in relevant if m and i-width+1==m]
            require(len(correct)<=1 and all(0<=x<3 for x in correct))
            counts.update(lines=1,n=n,alerts=len(relevant),any=int(bool(relevant)),
                          exact=len(correct),early=int(correct==[0]),other=len(relevant)-len(correct))
    return dict(**parts, alarms=alarm)


def audit(doc):
    require(doc['seal']==load(SEAL) and doc['seal']['methods']==NAMES and
            doc['seal']['training']==load(c.SEAL)['training']==load(a.SEAL)['training'])
    for mod, label, file in ((a,'whole',a.RESULT),(c,'prefix',c.FILE)):
        old = load(file)
        for t in ('totals','blocks'):
            keys = [k for k in old[t] if '/direct' in k]
            require(set(map(name,keys))==set(doc[label][t]))
            for k in keys:
                old[t][k] = doc[label][t][name(k)]
        mod.audit(old)
    require(len(doc['alarms'])==15)
    for k,r in doc['alarms'].items():
        require(0<=r['early']<=r['exact']<=r['any']<=r['lines']<=r['n'] and
                r['exact']+r['other']==r['alerts']<=r['n'] and r['any']<=r['alerts'])
        if k.endswith('/whole'):
            require(r['exact']==0)
    require(doc['prefix']['design']==load(c.FILE)['design'])


def main():
    require(sys.argv[1:] in (['--audit'],['--collect'],['--smoke'],['--verify']))
    action = sys.argv[1]
    if action=='--audit':
        audit(load(FILE))
        return
    create = action=='--collect'
    if create:
        require(not (HERE/FILE).exists() and not (HERE/SEAL).exists())
    docs,pins,prior,training,table_pin,events = capture(action=='--smoke')
    if action=='--smoke':
        for i,mod in enumerate((a,c)):
            mod.score([r[i] for r in docs],[r[i] for r in prior])
        print('Checked aggregate calculation on three records')
        return
    meta=dict(methods=NAMES,training=training,starts=table_pin,forecasts=seal_digest(prior),alarms=seal_digest(events))
    seal=commit(pins,meta,SEAL) if create else load(SEAL)
    require(seal['observations']==seal_digest(pins) and all(seal[k]==v for k,v in meta.items()))
    doc=dict(seal=seal,**score(docs,prior,events))
    audit(doc)
    if create:
        with (HERE/FILE).open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    require(load(FILE)==doc)
    print('490C: both original forecasts and prefix comparisons checked')


if __name__=='__main__':
    main()
