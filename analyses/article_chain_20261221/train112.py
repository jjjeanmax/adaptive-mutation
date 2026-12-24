"""Passive diagnostic of a three-event marker, restricted to r05 TRAIN."""
from bisect import bisect_left, bisect_right
from collections import Counter
import json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from ownership108 import runs, ARCHIVES, check

NS=1_000_000_000
MS=1_000_000
STEP=50*MS
STOP=24*NS
WINDOWS=(100,200)
TAGS=('without_post','with_post')


def stamp(seconds):
    return round(seconds*NS)


def ordered(events):
    """Keep the original tie order, including all intervening non-HTTP events."""
    result=[]
    for e in events:
        kind=e['source']
        check(kind in ('auth','flow','http') and 0<=e['occurred_s']<=e['received_s'],'event')
        if kind=='http' and e['status']==200:
            kind=e['method']
        result.append((stamp(e['occurred_s']),e['received_s'],kind))
    return sorted(result,key=lambda r:r[0])


def markers(rows):
    post=None
    for i,(when,_,kind) in enumerate(rows):
        if kind=='POST':
            post=when
        if i>=2 and kind=='GET' and rows[i-1][2]=='flow' and rows[i-2][2]=='GET':
            if when-rows[i-2][0]<=3*MS:
                yield i,TAGS[int(post is not None and when-post<=20*MS)]


def visible(rows,tick):
    """Rebuild the prefix from receipt, then apply both windows to the last GET."""
    end=tick*STEP
    prefix=[r for r in rows if r[1]<tick*.05]
    signals=[(prefix[i][0],tag) for i,tag in markers(prefix)]
    return {w:[(when,tag) for when,tag in signals if 0<=end-when<=w*MS] for w in WINDOWS}


def reference(truth):
    ts=[stamp(z['time_s']) for z in truth]
    phases=[z['state'] for z in truth]
    check(ts and ts==sorted(set(ts)) and all(q in range(6) for q in phases),'reference')
    def phase(ns,prior=False):
        i=(bisect_left if prior else bisect_right)(ts,ns)-1
        check(i>=0,'unlabelled')
        return 'q'+str(phases[i])
    return phase


def bucket():
    return dict(total=Counter(),without_post=Counter(),with_post=Counter(),both=Counter(),
                either=Counter(),streams=Counter())


def account(group,phase,tags,seen):
    group['total'][phase]+=1
    for name in set(tags):
        group[name][phase]+=1
    if tags:
        group['either'][phase]+=1
        seen.update(tags)
        seen.add('either')
    if len(set(tags))==2:
        group['both'][phase]+=1
        seen.add('both')


def report(records):
    moments={key:bucket() for key in ('all_get200','get200_before_24s')}
    grids={str(w):bucket() for w in WINDOWS}
    cross={str(w):Counter() for w in WINDOWS}
    diagnostic=Counter()
    for rec in records:
        check(rec['split']=='train' and rec['observation_end_s']==24,'train only')
        rows=ordered(rec['events'])
        phase=reference(rec['truth'])
        check(rec['scenario']!=0 or all(z['state']==0 for z in rec['truth']),'routine labels')
        diagnostic.update(streams=1,events=len(rows),after_horizon=sum(t>=STOP for t,_,_ in rows))
        seen={name:set() for name in (*moments,*grids)}
        # One marker per matching triple; do not merge overlapping triples or equal stamps.
        hits=dict(markers(rows))
        for i,(when,_,kind) in enumerate(rows):
            if kind!='GET':
                continue
            tags=[hits[i]] if i in hits else []
            q=phase(when)
            account(moments['all_get200'],q,tags,seen['all_get200'])
            if when<STOP:
                account(moments['get200_before_24s'],q,tags,seen['get200_before_24s'])
        for tick in range(4,481):
            t=tick*STEP
            current=phase(t,prior=True)
            for w,signs in visible(rows,tick).items():
                name=str(w)
                tags=[tag for _,tag in signs]
                account(grids[name],current,tags,seen[name])
                if signs:
                    diagnostic[name+'_at_terminal_tick']+=int(t==STOP)
                for when,tag in signs:
                    diagnostic[name+'_at_left_edge']+=int(t-when==w*MS)
                    cross[name][tag+'_'+phase(when)+'_to_'+current]+=1
        for name,group in {**moments,**grids}.items():
            group['streams'].update(seen[name])
    for group in (*moments.values(),*grids.values()):
        check(group['without_post']+group['with_post']==group['either']+group['both'],
              'overlap')
    for group in grids.values():
        check(group['total'].total()==477*len(records),'grid coverage')
    return dict(scope=diagnostic,by_get=moments,by_tick=grids,visible_triples=cross)


def audit(folder):
    train=[r for r in runs(folder,'r05') if r['split']=='train']
    routine=[r for r in train if r['scenario']==0]
    check(len(train)==36 and len(routine)==6,'train population')
    return dict(archive_sha256=ARCHIVES['r05'][1],all_train=report(train),routine=report(routine))


if __name__=='__main__':
    folder,*flags=sys.argv[1:]
    check(flags in ([],['--write']),'flags')
    path=Path(__file__).with_name('train112_result.json')
    result=audit(Path(folder))
    if flags:
        with path.open('x',encoding='utf8',newline='\n') as out:
            json.dump(result,out,sort_keys=True,allow_nan=False,indent=1)
            out.write('\n')
    else:
        check(json.loads(path.read_text(encoding='utf8'))==result,'summary mismatch')
    print(result['all_train']['scope'])
