"""Join the sealed reference after collection and independently check the live envelopes."""
from bisect import bisect_right
from collections import Counter, defaultdict
import re

import audit421
import score405
from score405 import a, require, check, shared, signals, inside, BOUND, DELAYS

# Pause column, then opening column. All columns are present in the live payload.
ARMS = dict(suffix=(0,0), lease=(1,0), blind=(2,0), safe=(3,0),
            opening=(0,1), both=(1,1), closed=(1,2), closed_only=(0,2))
FIELDS = ['n','strict','own','exact','excluded','missing','possible_strict','early',
          'timely_excluded','common']


def project(row):
    def plain(job):
        return dict(job, messages=[(t,i,r,old,issue)
                    for t,i,r,(old,_),issue in job['messages']])
    receipts = [(t,i,r,old,issue,at) for t,i,r,(old,_),issue,at in row['receipts']
                if any(any(z) for z in old)]
    return dict(row, jobs=[[plain(j) for j in jobs] for jobs in row['jobs']], receipts=receipts)


def requests(row, active, groups):
    stamps = [s for s,q,r in row['truth']]
    versions = [row['initial']] + [s for _,_,s in row['changes']]
    require(row['envelopes'].keys() == row['checked'].keys())
    variants = {}
    for side,jobs in enumerate(row['jobs']):
        for job in jobs:
            boundary = Counter(p[0] for p in job['pauses'])
            prefix = ''
            previous = 0
            for i,(call,proof) in enumerate(zip(job['calls'],job['proofs'],strict=True)):
                ticket,(s,m,p),sent,_,_,status,forecasts = call
                before,after,delivered = proof
                for rev,site in (before,after):
                    require(previous <= rev < len(versions) and versions[rev] == site)
                    previous = rev
                require(type(delivered) is bool and (not delivered or status != 0))
                payload = row['envelopes'][ticket]
                if not active:
                    require(payload == ())
                    continue
                op = a.operation((s,m,None,p))
                if i:
                    prefix += '/'*boundary[i]
                witness = op == 'O' and bool(re.fullmatch(r'G[DCX]G?/(?:[DCX]G?/)+[DCX]G/',prefix))
                prefix += op
                expected = tuple((v, v|5 if witness and not v&4 else v, 4 if witness else v)
                                 for v in forecasts[2:])
                require(payload == (witness,expected))
                if side:
                    require(sent not in variants)
                    variants[sent] = payload
                if sent >= row['stop']:
                    continue
                j = bisect_right(stamps,sent)-1
                q = row['truth'][j][1] if side else 0
                kind = 'episode' if side else 'routine'
                groups['transport/'+kind].update(n=1,delivered=int(delivered),changed=int(before!=after))
                if side and not witness:
                    continue
                for k,outputs in enumerate(expected):
                    for name,v in zip(('base','cautious','closed'),outputs,strict=True):
                        tag = name+('_loss' if k else '')
                        stats = dict(n=1,excluded=int(not v & (1<<q)),exact=int(v==1<<q),
                                     twin_excluded=int(not v&1),altered=int(v!=outputs[0]))
                        if not side:
                            groups['routine/'+tag].update(stats)
                            if op=='O':
                                groups['routine_open/'+tag].update(stats)
                        if witness:
                            groups['witness/'+kind+'/q'+str(q)+'/'+tag].update(stats)
    return variants


def pauses(row,dwell,groups):
    stamps = [s for s,q,r in row['truth']]
    prior = score405.receive(project(row),defaultdict(Counter),dwell)
    groups['audit'].update(audit421.audit(row,dwell))
    inbox = {(t,i):(r,h,issue,at) for t,i,r,h,issue,at in row['receipts']}
    require(len(inbox)==len(row['receipts']))
    pending = defaultdict(dict)
    for side,jobs in enumerate(row['jobs']):
        for job in jobs:
            emitted = set()
            for i,(message,gate,extra) in enumerate(zip(job['messages'],job['gate'],job['augment'],strict=True)):
                t,num,rank,(old,new),issued = message
                entered,_,_,_,wake = gate
                require((t,num)==(job['token'],i))
                for k,(plain,changed,raw) in enumerate(zip(old,new,extra[1],strict=True)):
                    base,live,blind,safe = changed
                    expected = plain[0] or raw[0]
                    if expected==4:
                        if k in emitted:
                            expected = None
                        emitted.add(k)
                    require(base==blind==plain[3] and live==expected)
                    require(safe==(5 if live==4 and base!=4 else live))
                if not any(any(z) for z in old+new):
                    continue
                r,h,issue,at = inbox.pop((t,i))
                require((r,h,issue)==(rank,(old,new),issued) and issue<=at)
                groups['delivery'].update(n=1,routine=int(not side),late=int(at>=wake))
                for k,outputs in enumerate(new):
                    for col,(name,mask) in enumerate(zip(('suffix','lease','blind','safe'),outputs,strict=True)):
                        if mask is None:
                            continue
                        tag = name+('_loss' if k else '')
                        j = bisect_right(stamps,issued)-1
                        if j<0 or issued>=row['stop']:
                            groups['outside/'+tag].update(n=1)
                            continue
                        start,label,_ = row['truth'][j]
                        q = label if side else 0
                        valid = start<=entered and at<min(wake,inside(row,j))
                        audit = dict(n=1,routine=int(not side),exact=int(mask==1<<q),
                                     excluded=int(not mask & (1<<q)),late=int(at>=wake),
                                     usable=int(valid),twin_excluded=int(not mask&1),
                                     premature=int(bool(mask&4) and q==1))
                        groups['issued/'+tag].update(audit)
                        if mask&4:
                            groups['issued2/'+tag].update(audit)
                        if mask!=outputs[0]:
                            groups['added/'+tag+'/q'+str(q)].update(audit)
                        if side and j and valid:
                            for delay in DELAYS:
                                end = at+delay*1_000_000
                                if end<min(wake,inside(row,j),start+BOUND):
                                    pending[j].setdefault((k,col,delay),(end,mask))
    require(not inbox)
    for j in set(prior)|set(pending):
        for k,name in enumerate(('suffix','suffix_loss')):
            for lag in DELAYS:
                require(prior[j].get((name,lag))==pending[j].get((k,0,lag)))
    return pending


def compare(b,d,level,change,pair,source,table):
    row,ref = pair['1'],pair['0']
    require(len(row['changes'])==len(ref['changes'])==change)
    actual,control = check(row,(source,table)),check(ref,None)
    shared.pauses(row,True,defaultdict(Counter),defaultdict(Counter))
    shared.pauses(ref,False,None,None)
    signals(row,True,defaultdict(Counter))
    signals(ref,False,None)
    require(not ref['receipts'])
    groups = defaultdict(Counter)
    requests(ref,False,groups)
    variants = requests(row,True,groups)
    pending = pauses(row,d,groups)
    first,ok = {},True
    ctrl = [e for e in control[1] if e.sent<ref['stop']]
    for i,call in enumerate(actual[1]):
        if call.sent>=row['stop']:
            break
        twin = ctrl[i] if ok and i<len(ctrl) and call.route==ctrl[i].route else None
        ok = twin is not None and twin.status==call.status
        first.setdefault(call.idx,(call,twin))

    for j,(start,q,reason) in enumerate(row['truth']):
        if j==0 or start>=row['stop']:
            continue
        deadline = min(start+BOUND,inside(row,j))
        event,twin = first.get(j,(None,None))
        for k,postfix in enumerate(('','_loss')):
            e = None
            if event:
                witness,outputs = variants[event.sent]
                e = event._replace(placed=event.ready,estimates=outputs[k])
            for lag in (DELAYS if q==2 else (0,)):
                scores = {}
                for name,(col,index) in ARMS.items():
                    tag = name+postfix
                    sig = pending[j].get((k,col,lag))
                    v = shared.evaluate(e,twin,q,deadline,row['origin'],ref['origin'],index,sig)
                    scores[name] = v
                    if lag:
                        groups['lag/'+str(lag)+'/'+tag].update(v)
                        continue
                    groups[tag+'/q'+str(q)].update(v)
                    if e and witness and not v['early']:
                        mask = e.estimates[index]
                        groups['selected/'+tag+'/q'+str(q)].update(
                            n=1,exact=v['exact'],strict=v['strict'],excluded=v['excluded'],
                            altered=int(mask!=e.estimates[0]),twin_excluded=int(not mask&1))
                    if q==2:
                        groups['timing/'+tag].update(
                            n=1,no_control=int(not v['common']),unavailable=int(not v['possible']),
                            own_only=v['own']-v['strict'],early_strict=v['early']*v['strict'],
                            early_wrong=v['early']*v['excluded'])
                    for refname in (('suffix','lease') if name in ('both','closed') else ('suffix',)):
                        before = scores[refname]
                        delta = dict(n=1,gained=int(v['strict']>before['strict']),
                                     lost=int(v['strict']<before['strict']),
                                     exact_lost=int(v['exact']<before['exact']),
                                     new_exclusion=int(v['excluded']>before['excluded']),
                                     removed=int(v['excluded']<before['excluded']))
                        key = 'delta/'+refname+'/'+tag
                        groups[key].update(delta)
                        if q==2:
                            groups[key+'/q2'].update(delta)
                require(scores['suffix']==scores['blind'])
    return groups


def score(records,source,table):
    totals = defaultdict(lambda:defaultdict(Counter))
    blocks = []
    for b,d,l,c,pair in records:
        counts = {}
        for key,row in compare(b,d,l,c,pair,source,table).items():
            totals['all'][key].update(row)
            if re.fullmatch(r'[a-z_]+/q[0-5]',key):
                for group in (('static','mutated')[c],f'cell{b}{d}'):
                    totals[group][key].update(row)
                counts[key] = [row[field] for field in FIELDS]
        blocks.append(dict(pace=b,dwell=d,level=l,change=c,counts=counts))
    return dict(blocks=blocks,fields=FIELDS,totals=totals)
