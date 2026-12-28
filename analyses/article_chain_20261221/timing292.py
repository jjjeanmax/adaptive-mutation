"""Passive timing audit for archived forecasts 291B and the 291C fallback.

Only input locations are command-line arguments. Writes no event or entity rows.
The default mode compares the full recomputation with the committed aggregates.
"""
from argparse import ArgumentParser
from bisect import bisect_right
from collections import Counter, defaultdict
from decimal import Decimal
from hashlib import sha256
import json
from pathlib import Path

import capture291b as trial
import score246 as labels
from phase_request_compatible import refine

a, c = trial.a, trial.c
HERE = trial.HERE
OUT = HERE / 'timing292.json'
SECOND = 10**21
MICRO = SECOND // 10**6
LIMIT = SECOND // 4
FORECAST = '5f4a2c19938c58ef199433449119bf510eb225aa31c10a9261fecb470a43de08'
N = dict(r08b=6088, test=24669, r04=27857, r06=170636)
METHODS = ('base81', 'joint81', 'compatible81')


def check(ok, detail):
    if not ok:
        raise ValueError(detail)


def time(t):
    # The published JSON decimal representation, not a reconstruction of wall time.
    stamp = Decimal(str(t)) * SECOND
    check(stamp == int(stamp), 'insufficient clock precision')
    return int(stamp)


def code_pins():
    sources = (Path(__file__), HERE/'capture291b.py', HERE/'capture256.py',
               HERE/'fit256.py', HERE/'fit222.py', HERE/'capture221.py',
               HERE/'score138.py', HERE/'ownership108.py', HERE/'prepare135.py',
               a.LAB/'phase_request_compatible.py', a.LAB/'phase_request_handler_history.py',
               a.LAB/'testbed.py', a.LAB/'loopback_entity_testbed_r08b.py')
    return {f.name:a.c.digest(f) for f in sources}


def choices(row):
    x,_,y,*_ = row
    return x, y, refine(y,x)


def unconfirmed(frame):
    """Suppress only the newest response code pending client evidence."""
    states, at, verb, site, kind = frame
    pair, = states
    missing = 0
    output = []
    for h in pair:
        if h.last >= 0 and h.received < 0:
            missing += 1
            v,_,key = h.history[-1]
            h = h._replace(history=h.history[:-1]+((v,0,key),))
        output.append(h)
    return missing, ((tuple(output),),at,verb,site,kind)


def audit_r08(rec, idx, events, rows, models, baseline, info, timing):
    # Arrival for the exact request, joined only in the verification pass.
    replies = {e['actual_response_binding']['request_id']:e for e in rec['clients']}
    check(len(replies)==len(rec['clients']), 'duplicate return')
    transitions = [time(e['time_s']) for e in rec['truth']]
    stop = time(rec['observation_end_s'])
    phase = []
    for (_,e),ref in zip(events,labels.reference(rec),strict=True):
        reply = replies[e['request_id']]
        t, received = time(e['received_s']),time(reply['time_s'])
        j = bisect_right(transitions,t)-1
        check(j>=0 and t<=received and t<stop, 'invalid server/client order')
        boundary = transitions[j+1] if j+1<len(transitions) else stop
        limit = min(boundary,stop,t+LIMIT,received)
        q = rec['truth'][j]['state'] if reply['actor']=='agent' else 0
        edge = t==transitions[j] and j>0
        previous = rec['truth'][j-1]['state'] if edge and reply['actor']=='agent' else q
        check((t,limit,q,previous,edge,received)==(ref[0],ref[1],ref[3],ref[4],ref[5],ref[9]),
              'different reference convention')
        phase.append((q,previous,edge,limit-t))
        info.update(server_before_client=int(t<received),server_equal_client=int(t==received),
                    server_after_client=int(t>received),edge=int(edge),edge_changes_q=int(q!=previous),
                    positive=int(t<limit),positive_off_edge=int(t<limit and not edge))
    for mode,records in rows.items():
        tab = timing[mode]
        frames = c.frames(rec,'r08b',idx,mode)
        for frame,row,(q,previous,edge,slack),(_,e) in zip(frames,records,phase,events,strict=True):
            check(round(e['received_s']*1e9)==frame[1], 'registration ordering')
            check(trial.evaluate(models,baseline,frame)==row, 'mask differs from frozen table')
            missing, stripped = unconfirmed(frame)
            alt = trial.evaluate(models,baseline,stripped) if missing else row
            tab['availability'].update(n=1,positive=int(slack>0),unconfirmed=int(missing>0),
                                      positive_unconfirmed=int(missing>0 and slack>0))
            tab['window_q'+str(q)].update(n=1,positive=int(slack>0),edge=int(edge))
            for name,v,w in zip(METHODS,choices(row),choices(alt),strict=True):
                ok = v==(1<<q)
                yes = slack>0 and ok
                changed = v!=w
                tab[name].update(n=1,correct=int(ok),excluded=int(not v&(1<<q)),
                    possible=int(yes),possible_off_edge=int(yes and not edge),
                    possible_previous=int(slack>0 and v==1<<previous),
                    changed=int(changed),correct_suppressed=int(w==1<<q),
                    excluded_suppressed=int(not w&(1<<q)),
                    possible_suppressed=int(slack>0 and w==1<<q))
                tab[name+'_q'+str(q)].update(n=1,possible=int(yes))
                for us in (100,1000,10000,20000):
                    tab[name]['possible_after_'+str(us)+'us'] += int(ok and slack>us*MICRO)
    return [p[0] for p in phase]


def legacy(rec, events, info):
    # No exact request/return key exists. Do not equate role resolution with receipt.
    assignment = a.REF.compatibility(a.REF.direct(rec),rec['clients'])
    starts = [time(s['time_s']) for s in rec['truth']]
    out = []
    for key,e in events:
        t = time(e['received_s'])
        owner,known = assignment[key]
        if known is None:
            check(owner=='ambiguous','unknown role')
            out.append(None)
            info['unresolved'] += 1
        else:
            known = time(known)
            info.update(resolved_late=int(known>t),resolved_by_registration=int(known<=t))
            j = bisect_right(starts,t)-1
            check(j>=0 and owner in a.REF.ACTORS,'role / truth')
            out.append(rec['truth'][j]['state'] if owner=='agent' else 0)
    return out


def audit(folder,root):
    stamp = code_pins()
    check(a.c.digest(trial.OUT)==FORECAST,'wrong forecast')
    sealed = json.loads(trial.OUT.read_bytes())
    check(sealed['pins']==trial.pins() and tuple(sealed['arms'])==trial.ARMS,'source changed')
    records = sealed['records']
    expected = json.loads((HERE/'score291b.json').read_bytes())
    check(expected['forecast']==FORECAST,'different comparison')
    models = list(trial.f.load())
    base = trial.f.f.HandlerPhase(json.loads(trial.f.f.MODEL.read_bytes()))
    result = {}
    timing = {m:defaultdict(Counter) for m in c.MODES}
    for part in ('r08b',*a.PARTS):
        source = a.ARCH.m.source(root) if part=='r08b' else a.source(folder,part)
        info = Counter()
        table = [[0]*7 for _ in range(6)]
        for idx,rec in enumerate(source):
            events = [(key,e) for _,key,e in a.ARCH.p.events(rec) if e['target']!='peer']
            info.update(n=len(events),runs=1)
            rows = {m:c.unpack(records.pop(f'{part}/{idx}/{m}'),len(trial.ARMS)) for m in c.MODES}
            check(all(len(col)==len(events) for col in rows.values()),'denominator')
            q = (audit_r08(rec,idx,events,rows,models,base,info,timing)
                 if part=='r08b' else legacy(rec,events,info))
            for (_,e),label in zip(events,q,strict=True):
                kind = trial.f.f.handler(e['method'],e['path'])
                check(1<=kind<=6 and time(e['occurred_s'])<=time(e['received_s']),'missing signal')
                info.update(resolved_handler=int(kind<6),unmapped=int(kind==6),
                            positive_latency=int(e['latency_ms']>0))
                table[kind-1][6 if label is None else label] += 1
        check(info['n']==N[part]==sum(map(sum,table)),'row count')
        for mode in c.MODES:
            cells = expected['results'][part+'/'+mode]['joint81']['cells']
            for q in range(6):
                check(sum(row[q] for row in table)==cells['q'+str(q)]['n'],'phase count')
            if part=='r08b':
                for metric in ('correct','excluded'):
                    check(sum(cells['q'+str(q)][metric] for q in range(6))==
                          timing[mode]['joint81'][metric],'mask tally')
        result[part] = dict(counts=info,kind_by_phase=table)
    check(not records and stamp==code_pins(),'coverage or code changed')
    return dict(code=stamp,forecast=FORECAST,deadline_ms=250,archives=result,
                r08b=timing,classes=[1,2,3,4,5,6],columns=['q'+str(q) for q in range(6)]+['unresolved'])


def verify(data):
    check(data['code']==code_pins() and data['forecast']==a.c.digest(trial.OUT)==FORECAST,'signature')
    check(set(data['archives'])==set(N) and set(data['r08b'])==set(c.MODES),'partitions')
    for part,n in N.items():
        z = data['archives'][part]
        x,tab = z['counts'],z['kind_by_phase']
        check(len(tab)==6 and all(len(row)==7 for row in tab),'shape')
        check(n==x['n']==sum(map(sum,tab))==x['resolved_handler']+x['unmapped'],'size')
        check(x['unmapped']==sum(tab[-1]),'handler')
        if part!='r08b':
            check(x['unresolved']==sum(row[6] for row in tab),'unresolved')
            check(x['unresolved']+x['resolved_late']+x['resolved_by_registration']==n,'owner')
            continue
        check(x['server_before_client']+x['server_equal_client']==n and x['server_after_client']==0,
              'strict time relation')
        for mode,t in data['r08b'].items():
            check(t['availability']['n']==n and t['availability']['positive']==x['positive']
                  <=x['server_before_client'],'possible time')
            for q in range(6):
                check(t['window_q'+str(q)]['n']==sum(row[q] for row in tab),'phase')
            for name in METHODS:
                m=t[name]
                check(m['n']==n and m['possible_off_edge']<=m['possible']<=x['positive'],'bound')
                check(m['changed']<=t['availability']['unconfirmed'],'status ablation')
                check(sum(t[name+'_q'+str(q)]['possible'] for q in range(6))==m['possible'],'by phase')
                vals=[m['possible']]+[m['possible_after_'+str(us)+'us'] for us in (100,1000,10000,20000)]
                check(vals==sorted(vals,reverse=True),'deadline monotonicity')


if __name__=='__main__':
    parser = ArgumentParser()
    parser.add_argument('folders',type=Path,nargs='*')
    parser.add_argument('--write',action='store_true')
    args=parser.parse_args()
    if not args.folders and not args.write:
        data=json.loads(OUT.read_bytes())
        verify(data)
        print('Aggregate consistency only. Full replay requires both archive directories.')
    else:
        check(len(args.folders)==2,'ARCHIVE_FOLDER R08B_FOLDER [--write]')
        data=audit(*args.folders)
        verify(data)
        raw=(json.dumps(data,sort_keys=True,indent=2)+'\n').encode()
        if args.write:
            with OUT.open('xb') as f:
                f.write(raw)
        check(OUT.read_bytes().replace(b'\r\n',b'\n')==raw,'replay mismatch')
        print('Full replay',sha256(raw).hexdigest())
