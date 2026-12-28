"""Direct decoding of reference labels, clocks and in-worker counters."""
from collections import Counter,defaultdict
import json
from pathlib import Path
import sys
from verify272c import OLD,HERE,labels,archive,unpack,require,MAXIMUM


def totals(row,prior,extra,y):
    c1,c2,c3,c4,serial,pos,n,value,enter,issue,got,begin,end,ready,closed,mask,used,failed=row
    require(all(v[0]==pos and v[-2]==v[-3]==63 for v in extra))
    require(len(extra)==4 and value*6==n*(n+1)*(2*n+1))
    require(all(x[-3 if k<6 else -4]==mask for k,x in enumerate(prior) if k>=2))
    require(0<enter<=issue<=got<=begin<=end<=ready<=closed and failed in (0,1))
    require(0<mask<64 and used==(mask if begin<MAXIMUM else 63))
    historic=min(min(x[1:3] if k<2 else x[:2] if k<=6 else x[:4]) for k,x in enumerate(prior))
    control=min(c1,c2,c3,c4,MAXIMUM,historic,*(v[3] for v in extra))
    cut=min(ready,control)
    correct=mask==y and not failed
    received=correct and issue<got<cut
    success=received and used==y and end<cut
    last=prior[-1]
    require(last[4]==pos)
    before=last[-1] and last[-2]==y and last[8]<last[12] and last[5]<last[14]<min(control,last[7])
    return Counter(n=1,correct=int(correct),issued=int(correct and issue<cut),received=int(received),
                   strict=int(success),previous=int(before),gained=int(success and not before),
                   lost=int(before and not success),failed=failed,excluded=int(not y&mask),
                   used_excluded=int(not y&used),slower_than_split=int(ready>max(c3,c4)),
                   slower_than_four=int(ready>max(c1,c2,c3,c4)))


def verify(root):
    source=[archive(name)['runs'] for name in (*OLD,'273b','276b')]
    current=archive('276c')
    extra=archive('272c')['controls']
    serials=set()
    expected=json.loads((HERE/'score276c.json').read_bytes())
    aggregate=defaultdict(Counter)
    passing=defaultdict(Counter)
    pairs=defaultdict(Counter)
    for i,truth in enumerate(labels(root)):
        for mode in ('clean','both_bursts/0'):
            for size in (4096,65536):
                tag=f'{mode}/{size}'
                key=f'{i}/{tag}'
                oldkey=f'{i}/{mode.split("/")[0]}/{size}'
                n=len(truth)
                past=[unpack(s.pop(oldkey if k<2 else key),
                       '<11Q3B' if k<6 else '<14Q4B' if k==6 else '<19Q4B',n)
                       for k,s in enumerate(source)]
                mar=unpack(current['runs'].pop(key),'<15Q3B',n)
                ctl=[unpack(v,'<13Q3B',n) for v in extra.pop(key)]
                grouped=defaultdict(Counter)
                matches=defaultdict(lambda:([],[]))
                for pos,(label,r,*history) in enumerate(zip(truth,mar,*ctl,*past,strict=True),1):
                    q,first,sig,side=label
                    require(pos==r[5] and r[4] not in serials and r[6]*4==size)
                    serials.add(r[4])
                    z=totals(r,history[4:],history[:4],1<<q)
                    grouped[q].update(z)
                    aggregate[tag,'all'].update(z)
                    if first:
                        aggregate[tag,'first'].update(z)
                    if sig:
                        matches[sig][int(side)].append(z['strict'])
                for sig,(left,right) in matches.items():
                    for group in ('all','q'+str(sig[0])):
                        pairs[tag,group].update(pairs=min(len(left),len(right)),
                                                head=sum(x*y for x,y in zip(left,right)))
                for q,c in grouped.items():
                    if len(grouped)==6:
                        require(all(expected['runs'][key][q][f]==v for f,v in c.items()))
                if len(grouped)==6:
                    for field in ('correct','issued','received','previous','strict'):
                        passing[tag][field]+=int(all(5*c[field]>=4*c['n'] and
                            20*max(c['excluded'],c['used_excluded'])<=c['n'] for c in grouped.values()))
    require(not any(source) and not current['runs'] and not extra and serials==set(range(1,24353)))
    require(len(passing)==4 and len(aggregate)==8)
    for tag,c in passing.items():
        require(all(expected['passes'][tag][f]==v for f,v in c.items()))
        for group,count in (('all',524),('q3',3)):
            observed=pairs[tag,group]
            require(observed['pairs']==count)
            require(all(expected['pairs'][tag][group]['strict'][f]==v for f,v in observed.items()))
    for (tag,group),c in aggregate.items():
        require(c['n']==(6088 if group=='all' else 93))
        require(all(expected['calls'][tag][group][f]==v for f,v in c.items()))
    print('Independent recount verified 24352 tasks, all controls, historical limits, phase gates, firsts and pairs')


if __name__=='__main__':
    verify(Path(sys.argv[1]))
