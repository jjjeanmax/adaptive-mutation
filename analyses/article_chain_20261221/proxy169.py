"""Replay prior POST outcomes with the frozen 168 replies. No online actions."""
from base64 import b64encode, b64decode
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
import sys
import zlib

import capture168t as driver
import outside140 as archive
import reuse169 as reuse
from capture168t import c, HERE, PIN, check, digest, read
from prepare135 import pack
from phase_request_attested import Check, Channel, Estimate
from phase_request_recovery import Missing

FIELDS = Estimate._fields
OUT = HERE/'proxy169.json'


def controls(root):
    """Align the status code with the 168 stream, including its second ordering."""
    streams = iter(c.model.controls(root))
    for package in archive.PACKAGES:
        names, hosts, objects = {}, {}, {}
        lib = reuse.recordings(root, package+'prior', hosts, objects, names)
        for key,(seq,h) in reuse.recordings(root, package, hosts, objects, names).items():
            part, archived = next(streams)
            check(part=='azure')
            ht, ob = {}, {}
            for (method,host,obj,_),(verb,server,target) in zip(seq,archived,strict=True):
                check(method==verb and host==ht.setdefault(server,host))
                check(obj==ob.setdefault((server,target),obj))
            check(len(set(ht.values()))==len(ht) and len(set(ob.values()))==len(ob))
            kind = ('same' if h==lib[key][1] else 'changed') if key in lib else 'new'
            yield part,kind,archived,[r[3] for r in seq]
    for part in ('agent','agent_tie'):
        for seq in archive.agent(root,part=='agent_tie'):
            name, archived = next(streams)
            check(name==part)
            objects = {}
            for (method,obj,_),(verb,server,target) in zip(seq,archived,strict=True):
                check(method==verb and obj==objects.setdefault((server,target),len(objects)))
            yield part,None,archived,[r[2] for r in seq]
    check(next(streams,None) is None)


def evidence(tick, call, link, status):
    if type(call) is Missing or call.query.method!='POST' or status==999 or status is None:
        return ()
    check(type(status) is int and 100<=status<=599)
    return (Check(call.query.request,call.query.before,link.after,call.service,tick,200<=status<300),)


def replay(encoded, status, lost, base):
    """Strictly increasing ticks in all selected series. Single call per group."""
    check(len(encoded)==len(base)==len(status))
    out, counts, channel = bytearray(),Counter(),Channel()
    last = -1
    for j,((tick,call,link),mask) in enumerate(zip(encoded,base,strict=True)):
        check(tick>last and call.query.request==link.request and call.query.before==link.after)
        last = tick
        item = Missing(call.query.request,call.query.before) if j in lost else call
        value, = channel.predict((item,),(mask,))
        check(value.base==mask and all(v in (mask,1,8) and v & mask==v for v in value))
        check(value.robust in (mask,value.conditional))
        if j in lost:
            check(value==Estimate())
        out.extend(v^mask for v in value[1:])
        witness = evidence(tick,item,link,status[j])
        check(channel.commit(tick,(item,),(link,),witness))
        if call.query.method=='POST':
            counts['posts'] += 1
            if j in lost:
                counts['masked'] += 1
            elif not witness:
                counts['unknown'] += 1
            else:
                counts['positive' if witness[0].success else 'negative'] += 1
    check(counts['posts']==sum(counts[k] for k in ('masked','unknown','negative','positive')))
    return out, counts


def base_masks(entry):
    return c.recover(entry[1:],3)[2]


def sources(folder, root, doc):
    for part in ('test','r06'):
        for i,rec in enumerate(c.model.partition(folder,part)):
            raw,_,gaps = c.model.w.p.assigned(rec)
            unbound,entries = doc['entries'].pop(f'{part}/{i}')
            check(gaps==unbound)
            yield part,i,None,raw,[r[2][1] for r in raw],entries
    check(all(k.startswith('r08b/') for k in doc['entries']))
    seen = Counter()
    for part,kind,archived,status in controls(root):
        i = seen[part]
        seen[part] += 1
        yield part,i,kind,c.model.external(archived),status,doc['external'][part][i]
    check(seen=={k:len(v) for k,v in doc['external'].items()})


def capture(folder, root):
    pins = {f.name:digest(f) for f in (HERE/'PLAN169.md', HERE/'reuse169.py',
            c.model.LAB/'phase_request_attested.py',HERE/'capture168t.py')}
    doc = driver.forecasts()
    archive_rows = {}
    evidence_map = defaultdict(Counter)
    for part,i,kind,raw,status,entries in sources(folder,root,doc):
        encoded = list(c.model.encoded(raw))
        row = {}
        for mode in c.MODES:
            lost = {j for j,b in enumerate(c.r.losses(len(raw),mode,i)) if b}
            check(entries[mode][0]==len(lost))
            base = base_masks(entries[mode])
            delta, distribution = replay(encoded,status,lost,base)
            evidence_map[f'{part}/{mode}'].update(distribution)
            row[mode] = b64encode(zlib.compress(delta,9)).decode('ascii')
        archive_rows[f'{part}/{i}'] = (kind,row)
    return dict(parent=PIN,pins=pins,fields=FIELDS,entries=archive_rows,
                checks=evidence_map)


def decode(payload, base):
    raw = zlib.decompress(b64decode(payload,validate=True))
    check(len(raw)==4*len(base))
    for i,b in enumerate(base):
        estimate = Estimate(b, *(v^b for v in raw[i*4:i*4+4]))
        check(all(v in (b,1,8) and v&b==v for v in estimate))
        yield estimate


def checksum(value):
    return sha256(pack(value)).hexdigest()


def lock(folder,root):
    seal = capture(folder,root)
    stamp = checksum(seal)
    with OUT.open('xb') as f:
        f.write(pack(dict(seal=seal,sha256=stamp))+b'\n')
    print(stamp,flush=True)


STAMP = 'e95b0ff5654a29daa8027bae46d97dcaeb58bf873a62d9ab52879fecd8984846'


def verify(doc):
    check(doc['sha256']==STAMP==checksum(doc['seal']))
    check(doc['seal']['parent']==PIN and tuple(doc['seal']['fields'])==FIELDS)
    return doc['seal']['entries']


def cell(freq):
    totals = Counter()
    for (q,base,v),n in freq.items():
        truth = 1<<q
        flags = dict(n=True, right=v==truth, excluded=not v&truth,
            unknown=bool(v&truth) and v!=truth, new_excluded=bool(base&truth) and not v&truth,
            false_quiet=q!=0 and v==1, new_false_quiet=q!=0 and v==1 and base!=1,
            changed=base!=v,gain=v==truth and base!=truth,loss=base==truth and v!=truth)
        for k,yes in flags.items():
            totals[k]+=n*int(yes)
    check(totals['right']+totals['unknown']+totals['excluded']==totals['n'])
    return totals


def assess(folder, doc):
    data = verify(doc)
    locked = driver.forecasts()
    reference = read('score168')
    check(reference['seal']==PIN)
    scores,runs,external = (defaultdict(Counter) for _ in range(3))
    gaps = Counter()
    seen = set()
    for part in ('test','r06'):
        for i,rec in enumerate(c.model.partition(folder,part)):
            key = f'{part}/{i}'
            seen.add(key)
            kind,row = data[key]
            unbound,entries = locked['entries'][key]
            _,labels,missing = c.model.b.conditional(rec)
            check(kind is None and unbound==missing)
            gaps[part]+=missing
            for mode in c.MODES:
                base = base_masks(entries[mode])
                values = list(decode(row[mode],base))
                check(len(labels)==len(values))
                for j,variant in enumerate(FIELDS):
                    freq = Counter((q,b,v[j]) for q,b,v in zip(labels,base,values,strict=True))
                    name = f'{part}/{mode}/{variant}'
                    totals = cell(freq)
                    scores[name+'/all'].update(totals)
                    runs[name+f'/{i}'].update(totals)
                    for q in range(6):
                        scores[name+f'/q{q}'].update(cell({k:n for k,n in freq.items() if k[0]==q}))
    for part,entries in locked['external'].items():
        for i,entry in enumerate(entries):
            key = f'{part}/{i}'
            seen.add(key)
            kind,row = data[key]
            check(kind in reuse.KINDS if part=='azure' else kind is None)
            for mode in c.MODES:
                base = base_masks(entry[mode])
                values = list(decode(row[mode],base))
                for j,variant in enumerate(FIELDS):
                    masks = [v[j] for v in values]
                    active = sum(v!=1 and v.bit_count()==1 for v in masks)
                    for cat in (reuse.groups(kind) if kind else ('all',)):
                        external[f'{part}/{mode}/{variant}/{cat}'].update(
                            tasks=1,total=len(masks),quiet=masks.count(1),active=active,
                            changed=sum(b!=v for b,v in zip(base,masks,strict=True)),
                            flagged=int(active>0),excluded=sum(not v&1 for v in masks),
                            all_quiet=int(all(v==1 for v in masks)),any_quiet=int(1 in masks))
    check(seen==set(data))
    for part in ('test','r06'):
        check(gaps[part]==reference['unbound'][part])
        for mode in c.MODES:
            previous = reference['scores'][f'{part}/{mode}/chosen']
            for name in FIELDS:
                for q,v in previous.items():
                    result = scores[f'{part}/{mode}/{name}/{q}']
                    check(result['n']==v['total'])
                    check(result['right']==v['right']+result['gain']-result['loss'])
                    check(result['excluded']==v['excluded']+result['new_excluded'])
                    check(result['false_quiet']==v['false_quiet']+result['new_false_quiet'])
                    check(not result['loss'])
    for key,metric in external.items():
        part,mode,variant,cat = key.split('/')
        if variant=='base' and cat=='all':
            ref = reference['external'][mode][part]['chosen']
            check(all(metric[k]==ref[k] for k in ('tasks','total','quiet','active','flagged','excluded')))
        metric['passed'] = 5*metric['quiet']>=4*metric['total'] and 20*metric['flagged']<=metric['tasks']
    return dict(scores=scores,runs=runs,unbound=gaps,external=external,corporate_validation=None,
                delivery_time=None)


if __name__ == '__main__':
    folder,root = map(Path,sys.argv[1:3])
    options = sys.argv[3:]
    check(options in ([],['--capture'],['--evaluate']))
    if options==['--capture']:
        lock(folder,root)
    else:
        d = read('proxy169')
        verify(d)
        if not options:
            check(checksum(capture(folder,root))==STAMP)
        summary = assess(folder,d)
        if options==['--evaluate']:
            check(set(d)=={'sha256','seal'})
            OUT.write_bytes(pack(dict(d,results=summary))+b'\n')
        check(pack(read('proxy169')['results'])==pack(summary))
        print('proxy169',STAMP,digest(OUT))
