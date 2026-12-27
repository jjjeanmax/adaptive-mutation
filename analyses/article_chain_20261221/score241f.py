"""Reproduce the prefix estimates, allocation checks and observed cell writes."""
from base64 import b64decode
from collections import Counter, defaultdict
import json
import random
import sys
import zlib

import live241f as x
from live241f import d, HERE, DEST, DUE, REPEATS, MODES, digest, require
from score240 import distribution

OUT = HERE/'score241f.json'


def forecast(observer,j,row):
    t = row['inputs']
    inputs = {k:t[k] for k in ('accepted','entered','intake','source','before','fields',
                                'local_seen','local_issue')}
    record = d.bind(j,dict(issued=t['issued'],bind=t['bind']))
    answer = d.local_answer(observer,record,j,inputs)
    require(d.seal(answer)==row['seal'] and d.summary({'m':answer})['m']==row['mask'])


def evaluate(row,case,j,order,value):
    t,a = row['inputs'],row['actual']
    who = 1 if case in (*d.CONDITIONS[5:],'shared_error') else d.prev.intended(j)
    slot,gen = int(who==1),1+int(who==2)
    shared = case.startswith('shared')
    owners = [2,1] if shared else [who]
    require(a==dict(who=who,slot=slot,generation=gen,owners=owners,amount=value))
    bad = case in ('source_error','shared_error')
    source = [0,2] if bad else [slot,gen]
    intake = 2 if bad or case in ('common_all','common_pair') else who
    if case in ('missing_accept','missing_both','old_seat','redirect_missing'):
        intake = None
    require(t['intake']==intake and t['source']==source and t['before']==d.alias(j))
    # The archived flag belongs only to the last action. Check the actual
    # contents of both cells independently of that flag for every pair.
    eligible = not shared and not bad and case not in ('old_ref','lost_ref')
    require(row['permit']==(order[-1]=='direct' or eligible))
    start = t['issued']
    require(row['reserved']<=start<=t['bind']<t['accepted']<=t['entered'])
    require(t['entered']<=t['fields']<=t['local_seen']<t['local_issue']<row['emit'])
    require(row['emit']<row['read']<row['done']<=row['finish']<t['closed'])
    state,bound,main,_ = row['mask']
    single = main.bit_count()==1
    require((bound is not None)==(state=='source'))
    false = bound is not None and bound!=who
    counts = Counter(n=1,correct=int(bound==who),wrong=int(false),unknown=int(bound is None),
                     single=int(single),full=int(main==63),checked_last=int(order[-1]=='checked'),
                     ambiguous_object=int(shared))
    times = dict(emit=row['emit']-start,read=row['read']-start)
    last = row['done']
    for mode in order:
        at,write,cell,live = row['actions'][mode]
        expected = 2 if bad else who
        require(live==[source[1],expected] and last<=at<=write<=row['finish'])
        timely = row['read']<at<=write<min(start+DUE,row['finish'])
        should = (single and expected==bound and row['read']<at<start+DUE and
                  (mode=='direct' or eligible))
        require(cell==(value if should else 0))
        changed = cell!=0
        counts.update({mode+'_timely':int(timely),mode+'_used':int(changed),
                       mode+'_foreign':int(changed and false),
                       mode+'_shared':int(changed and shared),
                       mode+'_late_used':int(changed and not timely),
                       mode+'_valid':int(changed and timely and not shared and bound==who)})
        times[mode+'_write'] = write-start
        last = write
    return counts,times


def score(data,reps=REPEATS):
    require(data['pins']==x.pins())
    model = d.observe239.model()
    rng = random.Random(2410032)
    array = [rng.randrange(1<<24) for _ in range(8192)]
    value = max(array)-min(array)
    stats,times = defaultdict(Counter),defaultdict(list)
    require(len(data['runs'])==len(x.design(reps)))
    for run,(i,stage,case) in zip(data['runs'],x.design(reps)):
        order = list(MODES if i%2==0 else MODES[::-1])
        require((run['order'],run['stage'],run['case'])==(order,stage,case))
        seats = run['seats']
        require([r[:3] for r in seats]==[[0,1,0],[1,1,1],[0,2,2]])
        require(len(run['rows'])==5+stage)
        observer = d.observe241.Session('s',0,model,original=True)
        seen = set()
        for j,row in enumerate(run['rows']):
            if j==0:
                for record in seats[:2]:
                    d.seat(observer,record)
            if j==4:
                require(run['rows'][3]['inputs']['closed']<row['old_end']<seats[2][3])
                d.seat(observer,seats[2])
            else:
                require(row['old_end'] is None)
            require(seats[1 if j<4 else 2][4]<row['reserved'])
            forecast(observer,j,row)
            is_target = j==4+stage
            scenario = case if is_target else 'shared' if j==4 and case.startswith('shared') else 'normal'
            if j==4 and case in ('old_ref','lost_ref'):
                scenario = case
            counts,delays = evaluate(row,scenario,j,order,value)
            gap = d.prev.close({'direct':observer},j,row['inputs'],row['actual'])['direct']
            require(gap==row['gap'])
            who = row['actual']['who']
            if is_target:
                for key in ('targets',case,'sender_'+str(stage),
                            'actual_repeat' if who in seen else 'actual_first',
                            'joint' if case.startswith('shared') else 'unique',
                            'original' if case in d.CONDITIONS else 'added'):
                    stats[key].update(counts)
                for k,v in delays.items():
                    times[k].append(v)
            else:
                stats['setup'].update(counts)
            seen.add(who)
    return dict(counts=dict(stats),target_ns={k:distribution(v) for k,v in times.items()})


def load():
    return json.loads(zlib.decompress(b64decode(DEST.read_bytes())))


if __name__=='__main__':
    require(sys.argv[1:] in ([],['--write']))
    summary = dict(archive=digest(DEST),program=digest(x.Path(__file__)),**score(load()))
    if sys.argv[1:]:
        with OUT.open('x',encoding='utf-8',newline='\n') as f:
            f.write(json.dumps(summary,indent=2,sort_keys=True)+'\n')
    require(json.loads(OUT.read_bytes())==summary)
    print(summary['counts']['targets'],digest(OUT))
