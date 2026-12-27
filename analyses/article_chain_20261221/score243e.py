"""Separate operational correctness, control-equivalent time and added latency."""
from base64 import b64decode
from collections import Counter, defaultdict
import json
import sys
import zlib

import live243e as x
from live243e import b, HERE, Path, DEST, DUE, REPEATS, digest, require
from score243b import blind, outcome, table

OUT = HERE/'score243e.json'


def comparable(r):
    return [None if v is None else [v[1]-v[0],*v[2:]] for v in r['views']]


def audit(r,key,mode,role,control,fault):
    issued = r['issued']
    key2,available,received,masks,emit = r['returned']
    require(key2==key and tuple(masks)==blind(r['views'],key,issued))
    for v in r['views']:
        if v is not None:
            require(v[0]==r['registered'] and v[0]<issued)
    read = r['read']
    before = read<r['use']
    require(r['frozen']<=available<=received<=emit<=read<r['after'])
    require(issued<=received)
    if mode=='local':
        require(available==r['frozen'] and r['done']<=received<=read<r['use'])
    require(before or read>=r['finish'])
    require(r['done']<=r['check']<=r['written']<=r['use'])
    if r['cancelled'] is not None:
        require(r['done']<=r['cancelled']<=r['check'])
    revoked = fault=='cancel' or fault=='silent' and mode=='local'
    require((r['withdrawn'] is not None)==revoked)
    if revoked:
        require(r['cancelled']<=r['withdrawn']<=r['check'])
    m = masks[2]
    single = m in (1,2)
    deadline = min(issued+DUE,min((v[1] for v in r['views'] if v is not None),default=0))
    allowed = single and not revoked and read<r['check']<deadline
    require(r['cell']==(m if allowed else 0))
    used = bool(r['cell'])
    timely = read<r['check']<=r['written']<min(r['use'],deadline)
    right = used and role==m and timely
    fit = r['written']-issued < control['use']-control['issued']
    fit_full = r['written']-r['registered'] < control['use']-control['registered']
    stats = Counter(n=1,available_early=int(available<issued),received=int(before),
                    right=int(single and role==m),wrong=int(single and role!=m),
                    dual=int(m==3),unknown=int(m==0),used=int(used),
                    valid=int(right),foreign=int(used and role!=m),late_use=int(used and not timely),
                    fits_if_valid=int(right and fit),fits_full_if_valid=int(right and fit_full),
                    after_due=int(r['use']>=issued+DUE),late_right=int(single and role==m and not before))
    times = dict(emit=emit-issued,read=read-issued,write=r['written']-issued,
                 lead=issued-r['registered'],use=r['use']-issued,
                 full=r['use']-r['registered'],
                 extra=r['use']-issued-(control['use']-control['issued']),
                 extra_full=r['use']-r['registered']-(control['use']-control['registered']))
    return stats,times


def score(data,reps=REPEATS):
    require(data['pins']==x.pins())
    counts = defaultdict(lambda:defaultdict(Counter))
    changes = defaultdict(Counter)
    times = defaultdict(lambda:defaultdict(lambda:defaultdict(list)))
    datasets = {(i,n):b.inputs(1000+i,n) for i in range(reps) for n in x.SIZES}
    previous = -1
    for entry,row in zip(x.design(reps),data['rows'],strict=True):
        i,n,mask,fault = entry
        require((row['block'],row['n'],row['group'],row['fault'])==entry)
        require(row['order']==list(x.ORDERS[i%6]))
        arms = row['arms']
        require(comparable(arms['local'])==comparable(arms['remote']))
        numbers,v,key = datasets[i,n]
        require(list(key)==row['key'])
        control = arms['control']
        require(control['returned'] is control['check'] is control['views'] is control['read'] is None)
        require(control['cell']==0 and control['withdrawn'] is None)
        bins = [0]*7
        for z in numbers[:48]:
            bins[z%7] += 1
        bins[(v+11)%7] += 1
        require(control['baseline']==[sum(numbers[:48])+v+11,bins])
        for mode in row['order']:
            r = arms[mode]
            require(previous<r['start']<r['registered']<=r['frozen']<=r['issued']<r['done'])
            require(r['done']<=r['written']<=r['use']<=r['finish']<r['after'])
            previous = r['after']
            require(r['v']==v and r['baseline']==control['baseline'] and r['changed']==control['changed'])
        role = outcome(control['baseline'],control['changed'],v)
        require(role==(0 if fault in ('cancel','silent','both_lost') else mask))
        for r in arms.values():
            require((r['cancelled'] is not None)==(fault in ('cancel','silent','both_lost')))
        sections = ['all',fault,'actual_'+str(role),'size_'+str(n),fault+'_'+str(n)]
        sections.append('original' if fault!='both_lost' else 'additional')
        if fault=='ok':
            sections += ['intact_'+str(mask)]
            if mask in (1,2):
                sections.extend(['intact_single','intact_single_'+str(n)])
        if fault in ('cancel','silent','both_lost'):
            sections.append('cancelled')
        if role in (1,2):
            sections.append('actual_single')
        pair = {}
        for mode in ('remote','local'):
            stats,delays = audit(arms[mode],row['key'],mode,role,control,fault)
            pair[mode] = stats
            for section in sections:
                counts[section][mode].update(stats)
                for k,v2 in delays.items():
                    times[section][mode][k].append(v2)
        for section in sections:
            changes[section]['n']+=1
            for k in ('valid','foreign','fits_if_valid','fits_full_if_valid'):
                delta = pair['local'][k]-pair['remote'][k]
                changes[section][k+'_gain']+=int(delta>0)
                changes[section][k+'_loss']+=int(delta<0)
            for k,origin in (('use','issued'),('full','registered')):
                times[section]['control'][k].append(control['use']-control[origin])
    selected = ('all','size_256','size_8192','intact_single_256','intact_single_8192')
    return dict(counts=dict(counts),paired=dict(changes),ns={
        k:{m:{z:table(v) for z,v in vals.items()} for m,vals in times[k].items()} for k in selected})


def load():
    return json.loads(zlib.decompress(b64decode(DEST.read_bytes())))


if __name__=='__main__':
    require(sys.argv[1:] in ([],['--write']))
    summary = dict(archive=digest(DEST),program=digest(Path(__file__)),**score(load()))
    if sys.argv[1:]:
        with OUT.open('x',encoding='utf-8',newline='\n') as f:
            f.write(json.dumps(summary,indent=2,sort_keys=True)+'\n')
    require(json.loads(OUT.read_bytes())==summary)
    print(summary['counts']['all'],digest(OUT))
