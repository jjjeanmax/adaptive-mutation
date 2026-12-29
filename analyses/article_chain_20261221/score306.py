"""Reference-only checks for two locked anonymous proposals before each direct HTTP."""
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from decimal import Decimal
import json
from pathlib import Path
import struct
import sys
import zlib

sys.path.insert(0,str(Path(__file__).resolve().parent))
import capture306 as c
from inputs306 import HERE, check, sha, STEP, DUE, MS, NAMES, save
from ownership108 import ACTORS
import score135 as v

UNIT = v.UNIT
RULES = ('returns','links','union','swap')
ALL = 63


def mask(code):
    check(0<=code<=6)
    return 1<<code if code!=6 else ALL


def before(trace, when):
    at, data = trace
    idx = bisect_left(at,when)-1
    if idx<0 or when>=data[idx][0]:
        return None
    return data[idx][1]


def add(count, state, phase):
    verdict = 'wrong' if not (state & (1<<phase)) else (
        'ok' if state.bit_count()==1 else 'unknown')
    count[verdict]+=1
    count['n']+=1
    return verdict=='ok'


def enough(count):
    return count['n']>0 and 5*count['ok']>=4*count['n'] and 20*count['wrong']<=count['n']


def lanes(raw, groups, digest, info):
    end = 0
    at, data = [], []
    i = info['runs']
    info['runs']+=1
    for cut,http,clients in groups:
        digest.update(c.packet([i,cut,http,clients]))
        lag,*values = next(raw)
        check(lag>0 and len(values)==8)
        end = max(cut,end)+lag
        info['cuts']+=1
        info['peak_ns'] = max(info['peak_ns'],lag)
        info['overdue']+=int(end>=cut+DUE)
        info['queued']+=int(end>cut+lag)
        for label,conf in zip(values[:4],values[4:],strict=True):
            check(0<=label<=6 and 0<=conf<=10000)
            check(conf<=8000 if label==6 else conf>=8000)
        at.append(end*UNIT)
        data.append(((cut+DUE)*UNIT, values))
    return at,data


def baseline(raw,n):
    end = 0
    at, data = [], []
    for tick in range(4,n+4):
        lag,_,_,current,_,_ = next(raw)
        cut = tick*STEP
        end = max(cut,end)+lag
        at.append(end*UNIT)
        data.append(((tick//4*4*STEP+DUE)*UNIT,current))
    return at,data


def eval_run(r, stream, old, slots, cells, splits, pairs, confidence, times, info):
    labels,_,intervals = v.truth(r)
    stamps = [v.clock(e['time_s']) for e in r['truth']]
    role_slot = {ACTORS.index(k):j for k,j in slots.items()}
    if len(role_slot)==1:
        key = next(iter(role_slot))
        role_slot[1-key] = 1-role_slot[key]
    check(sorted(role_slot.values())==[0,1])
    profile = r.get('profile','all')
    keys = RULES if old is None else (*RULES,'current')
    by_event = {}
    seen_ordinary = min(v.clock(e['time_s']+0.010) for e in r['clients'] if e['actor']=='legit')
    stop = v.clock(r['observation_end_s'])
    for at, (expiry, values) in zip(*stream,strict=True):
        if at>=stop:
            continue
        idx = bisect_right(stamps,at)-1
        check(idx>=0)
        q = r['truth'][idx]['state']
        for who,slot in role_slot.items():
            if not who and at<seen_ordinary or who and q==0:
                continue
            target = q if who else 0
            for j,name in enumerate(NAMES):
                state = mask(values[2*j+slot]) if at<expiry else ALL
                add(times[f'{name}/{profile}/{target}'],state,target)
    for i,(owner,phase) in labels.items():
        when = v.clock(r['events'][i]['received_s'])
        values = before(stream,when)
        info['direct'] += 1
        if owner is None:
            info['unresolved'] += 1
            continue
        info['known'] += 1
        info['unavailable'] += int(values is None)
        target = phase if owner else 0
        slot = role_slot[owner]
        if values is None:
            values = [6]*4 + [0]*4
        m = [mask(k) for k in values[:4]]
        choices = [m[slot],m[2+slot],m[2]|m[3],m[3-slot]]
        if old is not None:
            base = before(old,when)
            choices.append(ALL if base is None else mask(base))
        role = ('other' if owner else 'routine')+('_active' if phase else '_idle')
        age = when-stamps[intervals[i]]
        stage = 'initial' if intervals[i]==0 else (
            'first50' if age<50*MS*UNIT else 'next200' if age<250*MS*UNIT else 'later')
        successes = {}
        for name,state in zip(keys,choices,strict=True):
            ok = add(cells[f'{name}/{profile}/{target}'],state,target)
            successes[name]=ok
            for group in ('all',role,stage):
                add(splits[name+'/'+group],state,target)
        for j,name in enumerate(NAMES):
            if choices[j].bit_count()!=1:
                continue
            conf = values[4+2*j+slot]
            for group in (str(min(9,conf//1000)),'all'):
                cnt = confidence[name+'/'+group]
                cnt['n']+=1
                cnt['correct']+=int(successes[name])
                cnt['sum_1e4']+=conf
                cnt['squared_1e8']+=(10000*int(successes[name])-conf)**2
        by_event[i]=successes
    for kind, group in v.matches(r,labels,intervals).items():
        for name in keys:
            bucket=pairs[name+'/'+kind]
            bucket['n']+=len(group)
            bucket['both']+=sum(by_event[a][name] and by_event[b][name] for a,b in group)


def score(root,part,mode):
    size,n = c.SIZES[part]
    data = c.path(part,mode).read_bytes()
    raw = c.FMT.iter_unpack(zlib.decompress(data[32:]))
    digest = c.sha256()
    previous = None
    if part=='r06' and mode!='both':
        source = HERE/('trace305_'+mode+'.z')
        check(json.loads((HERE/'forecasts305.json').read_bytes())['traces'][source.name]==sha(source))
        previous = struct.iter_unpack('<Q5B',zlib.decompress(source.read_bytes()))
    cells,splits,pairs,confidence,times = (defaultdict(Counter) for _ in range(5))
    info=Counter()
    rows = c.p.records(root,part)
    for r,(groups,slots) in zip(rows,c.p.streams(rows,mode),strict=True):
        stream = lanes(raw,groups,digest,info)
        old = baseline(previous,n) if previous is not None else None
        eval_run(r,stream,old,slots,cells,splits,pairs,confidence,times,info)
    check(next(raw,None) is None and (previous is None or next(previous,None) is None))
    check(digest.digest()==data[:32] and info['cuts']==size*n)
    passed = Counter()
    worse = Counter()
    for code,counts in cells.items():
        name,suffix = code.split('/',1)
        other = cells['returns/'+suffix]
        check(counts['n']==other['n'] and counts['ok']+counts['wrong']+counts['unknown']==counts['n'])
        passed[name]+=int(enough(counts))
        worse[name]+=int(counts['ok']<other['ok'] or counts['wrong']>other['wrong'])
    check(all(splits[name+'/all']['n']==info['known'] for name in passed))
    check(len(cells)==len(passed)*(6 if part=='r04' else 18))
    return dict(info=info,passed=passed,worse=worse,cells=cells,splits=splits,pairs=pairs,
                confidence=confidence,times=times)


if __name__=='__main__':
    pins=json.loads((HERE/'pins306.json').read_bytes())
    check(all(sha(HERE/n)==v for n,v in pins.items()))
    args = sys.argv[1:]
    if len(args)==3:
        root,part,mode=args
        row=score(Path(root),part,mode)
        save(HERE/f'{part}_{mode}306.json',row)
        print(part,mode,row['info'],row['passed'],flush=True)
    else:
        check(len(args)==0)
        result={f'{part}/{mode}':json.loads((HERE/f'{part}_{mode}306.json').read_bytes())
                for part in c.SIZES for mode in c.p.MODES}
        save(HERE/'scores306.json',result)
