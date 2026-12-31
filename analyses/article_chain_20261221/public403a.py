"""Retrospective public registry metadata. No binaries, code, payloads or user names."""
from pathlib import Path
import json
import re
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture401a import Publication,notices,get,ms,require,digest

MEM = '@memtensor/memos-cloud-openclaw-plugin'
MISTRAL = '@mistralai/mistralai'
NAMES = (MEM,MISTRAL,MISTRAL+'-azure',MISTRAL+'-gcp')
T = ('02:23:04','03:45:44','03:49:20','04:33:30','04:36:58')
REFERENCE = [ms('2026-09-23T'+s+'Z') for s in T]
START = ms('2026-05-11T22:45:00Z')
END = ms('2026-05-12T01:53:00Z')
DAY = 86400000


def expected(name):
    if name==MEM:
        return ['0.1.'+str(i) for i in range(21,26)]
    base,k = ('2.2.',2) if name==MISTRAL else ('1.7.',1)
    return [base+str(i) for i in range(k,k+3)]


def collect():
    events = []
    availability = {}
    for name in NAMES:
        metadata = json.loads(get('https://registry.npmjs.org/'+name.replace('/','%2f')))
        require(metadata['name']==name,'unexpected name')
        times = metadata['time']
        cards = metadata.get('versions',{})
        versions = expected(name)
        availability[name] = dict(time=[int(v in times) for v in versions],
                                  card=[int(v in cards) for v in versions])
        if name==MEM:
            availability[name]['offset_ms'] = [
                ms(times[v])-t if v in times else None
                for v,t in zip(versions,REFERENCE,strict=True)]
        for label,stamp in times.items():
            if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+',label):
                continue
            t = ms(stamp)
            begin,finish = ((REFERENCE[0]-DAY,REFERENCE[-1]+DAY) if name==MEM
                            else (START-31*DAY,END+30*DAY))
            if begin<=t<finish or label in versions:
                events.append(Publication(t,'A' if name==MEM else 'B',name,
                                          tuple(map(int,label.split('.')))))
        del metadata, times, cards
    return availability,sorted(events)


def version(e):
    return '.'.join(map(str,e.version))


def marked(events,lag):
    return dict(zip(events,notices(events,lag=lag),strict=True))


def compare(events,lag):
    lookup = marked(events,lag)
    def row(batch):
        return dict(n=len(batch),R=sum(lookup[e].repeat for e in batch),
                    D=sum(lookup[e].diverse for e in batch),M=sum(lookup[e].mixed for e in batch))
    bad = [e for e in events if e.provider=='B' and version(e) in expected(e.name)]
    require(len(bad)<=9,'unexpected records')
    clean = [e for e in events if e.provider=='B' and e not in bad]
    a = {version(e):e for e in events if e.provider=='A'}
    return dict(affected=row(bad), before=row([e for e in clean if START-30*DAY<=e.ms<START]),
                after=row([e for e in clean if END<=e.ms<END+30*DAY]),
                inside=row([e for e in clean if START<=e.ms<END]),
                available_in_window=sum(START<=e.ms<END for e in bad),
                mem=[int(lookup[a[v]].repeat) if v in a else None for v in expected(MEM)])


def polling(period,late,damaged):
    starts = [(t-REFERENCE[0])//1000 for t in REFERENCE]
    counts = [0]*4
    for offset in range(period):
        for miss in (range(4) if damaged else [None]):
            samples = [offset+i*period for i in range(1+starts[-1]//period) if i%4!=miss]
            flags = [any(starts[j]+late<=s<starts[j+1] for s in samples) for j in (1,3)]
            counts[int(flags[0])+2*int(flags[1])] += 1
    return counts


def article_only(lag):
    times = [Publication(t,'A',MEM,(0,1,i+21)) for i,t in enumerate(REFERENCE)]
    # Only the previous four reported publications can be evaluated as history.
    return [int(x.repeat) for x in notices(times,lag=lag)][1:]


def fixed():
    return dict(seconds=[(j-i)//1000 for i,j in zip(REFERENCE,REFERENCE[1:])],
                reported_R=[article_only(d) for d in (0,60000)],
                visibility={f'{p}/{lag}/{int(loss)}':polling(p,lag,loss)
                            for p in (60,180,240,300) for lag in (0,60) for loss in (False,True)})


if __name__=='__main__':
    dest = HERE/'results403a.json'
    require(sys.argv[1:] in ([],['--offline']),'arguments')
    if sys.argv[1:]:
        require(json.loads(dest.read_bytes())['fixed']==fixed(),'offline')
    else:
        status,ev = collect()
        data = dict(fixed=fixed(),registry=status,inputs=digest(ev),rows=len(ev),
                    observed=compare(ev,0),lag=compare(ev,60000))
        if dest.exists():
            require(json.loads(dest.read_bytes())==data,'public metadata changed')
        else:
            with dest.open('x',encoding='utf8',newline='\n') as f:
                json.dump(data,f,indent=1,sort_keys=True)
                f.write('\n')
        print(data['observed'])
