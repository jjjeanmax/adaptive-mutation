"""First-request replay and independent finite-difference outcome calculation."""
from base64 import b64decode
from collections import Counter, defaultdict
import json
import sys
import zlib

import live243b as x
from live243b import HERE, Path, DEST, Snapshot, digest, require, DUE, REPEATS

OUT = HERE/'score243b.json'
ARMS = ('notice','agreement')


def table(values):
    xs = sorted(values)
    n = len(xs)
    return dict(n=n,minimum=xs[0],maximum=xs[-1],median2=xs[(n-1)//2]+xs[n//2],
                p95=xs[(n*95-1)//100])


def view(raw):
    if raw is None:
        return None
    t,expiry,roots,ops = raw
    return Snapshot(t,expiry,tuple((node,tuple(key)) for node,key in roots),
                    tuple((node,op,tuple(prior)) for node,op,prior in ops))


def blind(raw,key,issued):
    return x.decide(*map(view,raw),tuple(key),issued)


def outcome(baseline,changed,v):
    # This function may inspect outputs only. No dependency graph, schedule,
    # input selector, estimator answer, cancellation notice or case.
    total,bins = baseline
    require(len(bins)==7 and sum(bins)==49 and len(changed)==2)
    result = set()
    for delta,(other,counts) in zip((-1,1),changed):
        diff = other-total
        require(diff in (0,delta) and len(counts)==7 and sum(counts)==49)
        alternative = list(bins)
        alternative[(v+11)%7] -= 1
        alternative[(v+11+delta)%7] += 1
        require(counts==bins or counts==alternative)
        result.add(int(diff!=0)+2*int(counts!=bins))
    require(len(result)==1)
    return result.pop()


def validate(row,entry,numbers,cached,key,role):
    i,n,mask,fault = entry
    require((row['block'],row['n'],row['group'],row['fault'])==entry)
    require(row['key']==list(key) and row['v']==cached)
    expected_bins = [0]*7
    for v in numbers[:48]:
        expected_bins[v%7]+=1
    expected_bins[(cached+11)%7]+=1
    require(row['baseline']==[sum(numbers[:48])+cached+11,expected_bins])
    cancelled = fault in ('cancel','silent')
    require(role==(0 if cancelled else mask))
    require(row['revoked']==(fault=='cancel'))
    require((row['cancelled'] is not None)==cancelled)
    for k,item in enumerate(row['views']):
        if fault=='blind' or (fault=='loss' and k==0):
            require(item is None)
            continue
        graph = view(item)
        require(graph.registered==row['registered'])
        require(graph.expires==graph.registered+(0 if fault=='withdrawn' else 10_000_000_000))
        visible = 0 if fault in ('neighbor','withdrawn') else mask
        if fault=='both_swap' or fault=='one_swap' and k==0:
            visible = 3-mask
        require(row['returned'][3][k]==visible)
        if fault=='neighbor':
            neighbor = list(key)
            neighbor[i%4]+=17
            require(tuple(neighbor) in dict(graph.pending).values())
    require([a[0] for a in row['actions']]==([0,1] if i%2==0 else [1,0]))


def score(data,reps=REPEATS):
    require(data['pins']==x.pins())
    grouped = defaultdict(lambda:defaultdict(Counter))
    changes = defaultdict(Counter)
    times = defaultdict(lambda:defaultdict(list))
    datasets = {(i,n):x.inputs(i,n) for i in range(reps) for n in x.SIZES}
    previous = -1
    for r,entry in zip(data['rows'],x.design(reps),strict=True):
        issued = r['issued']
        predicted = blind(r['views'],r['key'],issued)
        received_key,available,received,masks,emit = r['returned']
        require(tuple(masks)==predicted and received_key==r['key'])
        role = outcome(r['baseline'],r['changed'],r['v'])
        i,n,mask,fault = entry
        validate(r,entry,*datasets[i,n],role)
        require(previous<r['start']<r['registered']<=r['frozen']<issued<r['done'])
        require(r['frozen']<=available<=received<=emit<=r['read']<r['after'])
        require(issued<=received and r['done']<r['use']<=r['finish']<r['after'])
        previous = r['after']
        timely = r['read']<r['use']
        require(timely or r['read']>=r['finish'])
        first = r['cancelled'] if r['cancelled'] is not None else r['actions'][0][1]
        require((r['read'] if timely else r['done'])<=first)
        sections = ['all',fault,'actual_'+str(role),'size_'+str(n),fault+'_'+str(n)]
        if fault=='ok':
            sections += ['intact_'+str(mask)]
            if mask in (1,2):
                sections.extend(['intact_single','intact_single_'+str(n)])
        if fault in ('cancel','silent'):
            sections.append('cancelled')
        if role in (1,2):
            sections.append('actual_single')
        if fault=='neighbor':
            sections.append('neighbor_field_'+str(i%4))
        for section in ('all','size_'+str(n)):
            for name,val in dict(prepare=issued-r['start'],lead=issued-r['registered'],
                                 queued=available-issued,emit=emit-issued,read=r['read']-issued,
                                 ready=r['done']-issued,use=r['use']-issued,
                                 total=r['use']-r['registered']).items():
                times[section][name].append(val)
        last = first
        arms = {}
        for k,check,at,write,cell in r['actions']:
            require(last<=check<=at<=write<=r['use'])
            last = write
            m = predicted[2*k]
            single = m in (1,2)
            deadline = min(issued+DUE,min((item[1] for item in r['views'][:k+1]
                                         if item is not None),default=0))
            expected = single and r['read']<check and at<deadline and not r['revoked']
            require(cell==(m if expected else 0))
            used = cell!=0
            valid = used and cell==role and write<min(r['use'],deadline)
            arms[k] = Counter(n=1,single=int(single),right=int(single and m==role),
                              wrong=int(single and m!=role),unknown=int(m==0),
                              dual=int(m==3),no_unique=int(not single),
                              available_before_request=int(available<issued),
                              issued_before_use=int(emit<r['use']),read_in_time=int(timely),
                              right_missed=int(single and m==role and not timely),
                              after_due=int(write>=issued+DUE),applied=int(used),
                              valid=int(valid),foreign=int(used and cell!=role),
                              late_write=int(used and write>=min(r['use'],deadline)))
            for section in sections:
                grouped[section][ARMS[k]].update(arms[k])
        for section in sections:
            changes[section]['n'] += 1
            for field in ('right','wrong','valid','foreign'):
                delta = arms[1][field]-arms[0][field]
                changes[section][field+'_gained']+=int(delta>0)
                changes[section][field+'_lost']+=int(delta<0)
    return dict(counts=dict(grouped),changes=dict(changes),ns={
        k:{name:table(v) for name,v in vals.items()} for k,vals in times.items()})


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
