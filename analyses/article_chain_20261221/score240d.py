"""Audit of the timed numeric triples, including a separate guard replay."""
from base64 import b64decode
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys
import zlib

import live240d as live
from live240d import HERE, DEST, DUE, digest, pack, require, trial, guard240
from score240 import distribution

OUT = HERE/'score240d.json'


def verify_times(t,j,mode,fault):
    expected = None if fault=='missing' else 1-j//3 if fault=='conflict' else j//3
    require(t['attempt']==j//3 and t['marker']==expected)
    require(t['until']==t['issued']+(1 if fault=='expired' else DUE))
    require(t['issued']<=t['bind']<=t['sent']<t['accepted']<=t['fields'])
    require(t['fields']<t['step']<=t['used']<t['finish']<t['ledger']<=t['done'])
    if j%3==2:
        require(t['finish']<=t['ended']<t['ledger'])
    else:
        require(t['ended'] is None)
    if mode=='control':
        require(t['received'] is None and not t['applied'])
        return
    require(t['fields']<t['issue']<=t['emitted']<=t['ledger']<=t['close']<=t['done'])
    if mode=='return':
        require(t['fields']<t['seen']<=t['issue'])
    else:
        require(t['bind']<=t['prep']<t['ready']<=t['sent'])
        require(t['accepted']<=t['seen']<=t['fields'] and t['emitted']<t['step'])
    if j%3==2:
        require(t['ledger']<=t['end_seen']<=t['close'])
    if fault=='lost':
        require(t['received'] is None)
    elif mode=='local':
        require(t['emitted']<=t['received']<t['step'])
    else:
        require(t['emitted']<t['received']<=t['ledger'])
        require(t['step']<=t['received']<=t['used'] or t['finish']<=t['received'])


def compare(session,j,t,mode):
    # A projection with no result, no mode, no fault and no intake record.
    record = live.assign(j,{k:t[k] for k in ('issued','bind','until')})
    session.feed(record)
    if mode=='local':
        candidate = live.prepare(session,record)
    prefix = {k:t[k] for k in ('seen','accepted','marker','fields','issue')}
    answer = trial.predict(session.feed,j,prefix)
    if mode=='local':
        marker = None if prefix['marker'] is None else trial.owner(prefix['marker'])
        check = live.resolve(record,candidate,marker,prefix['accepted'],prefix['seen'],
                             prefix['fields'],prefix['issue'],live.SIG)
        require(answer==check)
    require((t['state'],t['main'],t['fixed'])==(answer['binding'],answer['main'],answer['fixed']))
    require(t['bound']==trial.linked(answer,j) and t['claimed']==(answer['task'] is not None))
    require((t['before_end'],t['after_end'])==trial.finish(session,j,t))
    require(not session.gap and not session.current and not session.failed)
    if j%3==2:
        require(not session.histories)


def metrics(t,c,attempt_end):
    single = t['main'].bit_count()==1
    receipt = t['received']
    read = receipt is not None and t['emitted']<receipt<t['used']
    limit = min(t['issued']+DUE,t['until'],t['accepted']+DUE,t['fields']+DUE)
    require(t['applied']==bool(read and single and t['bound'] and t['used']<limit))
    ok = t['applied'] and t['used']<min(t['finish'],attempt_end,limit)
    out = Counter(n=1,linked=int(t['bound']),wrong=int(t['claimed'] and not t['bound']),
                  lost=int(receipt is None),missing=int(t['state']=='absent'),
                  conflict=int(t['state']=='conflict'),expired=int(t['state']=='late'),
                  all_six=int(t['main']==63),single=int(single),
                  linked_single=int(t['bound'] and single),read_first=int(read),
                  drained=int(receipt is not None and receipt>=t['finish']),
                  emitted_after_finish=int(t['emitted']>=t['finish']),
                  applied=int(t['applied']),timely=int(ok),
                  after_end=int(t['applied'] and t['used']>=attempt_end),
                  ended=int(t['ended'] is not None),still_after=int(bool(t['after_end'])),
                  wrong_use=int(t['applied'] and not ok))
    candidate = (t['bound'] and single and receipt is not None and
                 t['emitted']<receipt<min(limit,t['finish'],attempt_end))
    for origin in ('fields','issued'):
        choice = t[origin]+c['used']-c[origin]
        step = t[origin]+c['step']-c[origin]
        out.update({origin+'_issued':int(ok and t['emitted']<choice),
                    origin+'_read':int(ok and receipt<choice),
                    origin+'_paired':int(ok and t['used']<choice),
                    origin+'_late':int(ok and t['used']>=choice),
                    origin+'_instant_step':int(candidate and receipt<step),
                    origin+'_choice_step':int(ok and t['used']<step)})
    return out


def timing(t):
    z = dict(step=t['step']-t['fields'],choice=t['used']-t['fields'],
             full_choice=t['used']-t['issued'],finish=t['finish']-t['issued'],
             full_cycle=t['done']-t['issued'],to_fields=t['fields']-t['issued'])
    if 'emitted' in t:
        z.update(emit=t['emitted']-t['fields'],full_emit=t['emitted']-t['issued'])
    if 'ready' in t:
        z['prepare'] = t['ready']-t['prep']
    if t['received'] is not None and t['received']<t['used']:
        z.update(read=t['received']-t['fields'],full_read=t['received']-t['issued'])
    return z


def audit(data):
    require(data['pins']==live.pins())
    model = live.observe239.model()
    times = defaultdict(lambda:defaultdict(list))
    stats, contrasts = defaultdict(Counter),defaultdict(Counter)
    last = -1
    for one,(order,size,condition) in zip(data['triples'],live.design(),strict=True):
        require((one['order'],one['size'],one['condition'])==(order,size,condition))
        arms = one['arms']
        require(set(arms)==set(live.MODES))
        for mode in order:
            rows = arms[mode]
            require(len(rows)==6)
            observer = guard240.Session('s',0,model,original=True)
            for j,t in enumerate(rows):
                require(last<t['issued'])
                last = t['done']
                verify_times(t,j,mode,trial.effect(condition,j))
                c = arms['control'][j]
                require(t['value']==c['value'] and t['value']>0)
                stem = f'{mode}/{size}'
                durations = timing(t)
                if mode!='control':
                    compare(observer,j,t,mode)
                    result = metrics(t,c,rows[j//3*3+2]['ended'])
                    for k in (stem,mode,f'{stem}/{condition}',f'{mode}/slot{j%3}',
                              f'{mode}/attempt{j//3}'):
                        stats[k].update(result)
                    for key in ('choice','full_choice','finish','full_cycle'):
                        durations[key+'_delta'] = durations[key]-timing(c)[key]
                for key,value in durations.items():
                    times[stem][key].append(value)
        for a,b in zip(arms['return'],arms['local'],strict=True):
            for key in ('main','fixed','state','bound'):
                contrasts[size][key+'_changed'] += int(a[key]!=b[key])
            contrasts[size].update(gain=int(b['applied'] and not a['applied']),
                                   loss=int(a['applied'] and not b['applied']))
    for name in ('local','return'):
        require(stats[name]['n']==360 and stats[name]['ended']==120)
    return dict(pins=data['pins'],python=data['python'],checksum=digest(DEST),
                checker=digest(Path(__file__)),triples=len(data['triples']),
                counts=stats,by_size=dict(contrasts),
                ns={name:{k:distribution(v) for k,v in row.items()} for name,row in times.items()},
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
