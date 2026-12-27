"""Audit only the recorded numeric workload. No ground-truth phase is available."""
from base64 import b64decode
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys
import zlib

import live240 as trial
from live240 import HERE, DEST, DUE, digest, pack, require

OUT = HERE/'score240.json'


def verify_times(t,j,live,fault):
    require(t['attempt']==j//3 and t['marker']==(
            None if fault=='missing' else 1-j//3 if fault=='conflict' else j//3))
    require(t['issued']<=t['sent']<t['accepted']<=t['fields']<t['seen']<=t['ledger'])
    require(t['fields']<t['poll']<=t['used']<t['finish']<t['ledger'])
    if j%3==2:
        require(t['finish']<=t['ended']<t['ledger'])
    else:
        require(t['ended'] is None)
    if live:
        require(t['issued']<=t['bind']<=t['sent'])
        require(t['seen']<=t['issue']<=t['emitted']<=t['ledger']<=t['close'])
        if j%3==2:
            require(t['ledger']<=t['end_seen']<=t['close'])
        if fault!='lost':
            require(t['emitted']<t['received']<=t['ledger'])
        else:
            require(t['received'] is None)
    else:
        require(t['received'] is None and not t['applied'])


def verify_record(s,j,t):
    trial.start(s.feed,j,t)
    ans = trial.predict(s.feed,j,t)
    require((t['state'],t['main'],t['fixed'])==(ans['binding'],ans['main'],ans['fixed']))
    require(t['claimed']==(ans['task'] is not None) and t['bound']==trial.linked(ans,j))
    require((t['before_end'],t['after_end'])==trial.finish(s,j,t))
    require(not s.current and not s.gap and not s.failed)
    if j%3==2:
        require(not s.histories)


def metrics(t,c,attempt_end):
    single = t['main'].bit_count()==1
    receipt = t['received']
    seen = receipt is not None and t['emitted']<receipt<t['used']
    limit = min(t['issued']+DUE,t['accepted']+DUE,t['fields']+DUE)
    used = t['used']-t['fields']
    control = c['used']-c['fields']
    require(t['applied']==bool(seen and single and t['bound'] and t['used']<limit))
    timely = t['applied'] and t['used']<min(t['finish'],attempt_end,limit)
    return Counter(n=1,linked=int(t['bound']),wrong=int(t['claimed'] and not t['bound']),
                   lost=int(receipt is None),missing=int(t['state']=='absent'),
                   conflict=int(t['state']=='conflict'),expired=int(t['state']=='late'),
                   all_six=int(t['main']==63),single=int(single),
                   linked_single=int(t['bound'] and single),read_first=int(seen),
                   drained=int(receipt is not None and receipt>=t['finish']),
                   emitted_after_choice=int(t['emitted']>=t['used']),
                   emitted_after_finish=int(t['emitted']>=t['finish']),
                   single_after_finish=int(single and t['bound'] and t['emitted']>=t['finish']),
                   issued_after_attempt=int(t['issue']>=attempt_end),
                   single_after_attempt=int(single and t['bound'] and t['emitted']>=attempt_end),
                   emitted_by_control=int(timely and t['emitted']-t['fields']<control),
                   read_by_control=int(timely and receipt-t['fields']<control),
                   after_250=int(used>=DUE),applied=int(t['applied']),
                   timely=int(timely),paired=int(timely and used<control),
                   hidden_late=int(timely and used>=control),
                   after_end=int(t['applied'] and t['used']>=attempt_end),
                   ended=int(t['ended'] is not None),still_before=int(bool(t['before_end'])),
                   still_after=int(bool(t['after_end'])),wrong_use=int(t['applied'] and not timely))


def timing(t,c):
    data = dict(control=c['used']-c['fields'],choice=t['used']-t['fields'],
                delta=t['used']-t['fields']-(c['used']-c['fields']),
                issue=t['issue']-t['fields'],emit=t['emitted']-t['fields'],
                intake=t['seen']-t['accepted'],finish=t['finish']-t['fields'])
    if t['received'] is not None and t['received']<t['used']:
        data['read']=t['received']-t['fields']
    if t['ended'] is not None:
        data['end_seen']=t['end_seen']-t['ended']
    return data


def distribution(values):
    xs = sorted(values)
    n = len(xs)
    return dict(n=n,minimum=xs[0],median2=xs[(n-1)//2]+xs[n//2],
                p95=xs[(95*n-1)//100],maximum=xs[-1])


def audit(data):
    require(data['pins']==trial.pins() and data['repeats']==trial.REPEATS)
    model = trial.observe239.model()
    stats = defaultdict(Counter)
    times = defaultdict(lambda:defaultdict(list))
    last = -1
    for entry,(rep,size,condition,order) in zip(data['pairs'],trial.design(trial.REPEATS),strict=True):
        require((entry['rep'],entry['size'],entry['condition'],entry['order'])==
                (rep,size,condition,list(order)))
        trials = entry['trials']
        require(set(trials)=={'0','1'})
        for arm in order:
            rows = trials[str(arm)]
            require(len(rows)==6)
            for j,t in enumerate(rows):
                require(last<t['issued'])
                verify_times(t,j,arm,trial.effect(condition,j))
                last = t['close'] if arm else t['ledger']
        s = trial.reader.Session('s',0,model,original=True)
        for j,(t,c) in enumerate(zip(trials['1'],trials['0'],strict=True)):
            require(t['value']==c['value'] and t['value']>0)
            verify_record(s,j,t)
            end = trials['1'][j//3*3+2]['ended']
            require(t['accepted']<=t['finish']<=end)
            result = metrics(t,c,end)
            prefix = f'{size}/{condition}'
            place = 'first' if j%3==0 else 'later'
            keys = ('total',place,str(size),condition,prefix,prefix+'/'+place,
                    'position'+str(j%3),'attempt'+str(j//3),'order'+str(order[0]),
                    f'{place}/attempt{j//3}',f'{size}/order{order[0]}')
            for name in keys:
                stats[name].update(result)
            for name in ('total',str(size),prefix):
                for key,value in timing(t,c).items():
                    times[name][key].append(value)
    total = stats['total']
    require(total['n']==576 and total['ended']==192 and total['lost']==96)
    return dict(pins=data['pins'],python=data['python'],checksum=digest(DEST),
                checker=digest(Path(__file__)),paired_sessions=len(data['pairs']),
                counts=stats,ns={name:{k:distribution(v) for k,v in row.items()}
                                 for name,row in times.items()},
                original_archive=None,corporate=None,phase_accuracy=None)


def read():
    raw = zlib.decompress(b64decode(DEST.read_bytes().strip(),validate=True))
    data = json.loads(raw)
    require(pack(data)==raw)
    return data


if __name__ == '__main__':
    require(sys.argv[1:] in ([],['--write']))
    raw = pack(audit(read()))
    if sys.argv[1:]:
        with OUT.open('xb') as f:
            f.write(raw)
    require(raw==OUT.read_bytes().replace(b'\r\n',b'\n'))
    print(digest(OUT))
