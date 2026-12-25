"""Passive length-only projection of registered pre-decision HTTP records.

Fit on one CI development partition. No test-stage or client journal is
consulted during the prediction pass. Do not mix with the 76 protocol.
"""
from collections import Counter
from decimal import Decimal
from hashlib import sha256
from pathlib import Path
import json
import sys
import zipfile

import transfer97 as t
import prefix150
from prepare135 import HERE, LAB, check, digest, pack, read, save
from measure135 import coded, unpack
from phase_line_size import ALL, Line, LineSupport, VIEWS

SCHEMA = 'r04-lab03-http-response'
STEP = 200_000_000
MODES = ('clean','scaled','gap','hidden')
NAMES = (*VIEWS,'132')
PILOTS = {
    'pilot02_eps0.0':'478c6adbc51075bc9d117a148c5098894bbcb027ece0d2a7196c48c1028eb7a8',
    'pilot02_eps0.1':'a03879d69796583cccbd33e4c27076fbd3d752cbe2ecfefedfca9c4f4edd1e51',
    'pilot02_eps0.25':'b71ac74a1ec42fc66c6673c4f59d07099a8dbc09f156a5cc557eb47ee68d419c'}
STAGE = dict(discover=1,collect=3,transition=4,pivot=4,done=0,absent=0)
SERIES = {row[1]:row for row in t.SERIES}
FIRST = next(iter(SERIES))


def pins():
    paths = (HERE/'PLAN155.md', Path(__file__), LAB/'phase_line_size.py', HERE/'transfer97.py',
             HERE/'pilot132.py',HERE/'live96.py',HERE/'prefix150.py')
    return {p.name:digest(p) for p in paths}


def verify_map(protocol):
    check(protocol['stage_phase_map']=={k:'q'+str(v) for k,v in STAGE.items()})


def pilot(name):
    folder = t.ROOT/name
    path = folder/'raw_runs.zip'
    meta = json.loads((folder/'raw_runs_manifest.json').read_bytes())
    check(sha256(path.read_bytes()).hexdigest()==PILOTS[name]==meta['archive_sha256'])
    inventory = meta['member_sha256']
    plan = json.loads((folder/'plan.json').read_bytes())
    protocol = json.loads((folder/'protocol.json').read_bytes())
    verify_map(protocol)
    cases = {c['id']:c for c in protocol['cases']}
    # The original pilot froze the Windows bytes of this text file.
    freeze = (folder/'freeze.json').read_bytes().replace(b'\r\n',b'\n').replace(b'\n',b'\r\n')
    with zipfile.ZipFile(path) as z:
        check(len(z.namelist()) == len(set(z.namelist())) == len(plan) ==
              len(inventory) == len({s['run_id'] for s in plan}) == 98)
        for spec in plan:
            key = spec['run_id']+'.json'
            raw = z.read('runs/'+key)
            check(sha256(raw).hexdigest()==inventory[key])
            row = json.loads(raw)
            check(row['spec']==spec and row['case']==cases[spec['case_id']])
            check(row['freeze_sha256']==sha256(freeze).hexdigest() and spec['block'] in (0,1))
            yield row


def records(name):
    if name in PILOTS:
        yield from pilot(name)
    else:
        folder,n,d = SERIES[name]
        path, = (t.ROOT/folder).glob('*.zip')
        with zipfile.ZipFile(path) as z:
            p = n+'/protocol.json'
            checks = {k:v for v,k in (r.split('  ',1) for r in z.read('SHA256SUMS').decode().splitlines())}
            raw = z.read(p)
            check(sha256(raw).hexdigest()==checks[p])
            verify_map(json.loads(raw))
        yield from t.archive(t.ROOT,folder,n,d)


def ns(secs):
    # Floor rather than round at a strict, integral grid boundary.
    return int(Decimal(str(secs))*1_000_000_000)


def streams(row):
    obs = row['decision_observation']
    groups = t.partition(obs)
    stop = ns(obs['end_s'])
    check(1<=len(groups)<=2 and stop>=STEP)
    return {key:tuple(Line(ns(e['occurred_s']),ns(e['received_s']),e['bytes'])
                      for e in events) for key,events in groups.items()}, stop


def windows(scope,stop):
    return range((max(v[0].received_ns for v in scope.values())//STEP+1)*STEP, stop+1, STEP)


def prefix(seq,cut):
    return tuple(e for e in seq if e.received_ns<cut)


def reference(row,key,cut):
    stage = t.reference(row['evaluation_only'],key,cut/1_000_000_000)
    if stage=='routine':
        return 0
    check(stage in STAGE)
    return STAGE[stage]


def train():
    rows = []
    seeds, totals = set(), Counter()
    for r in records(FIRST):
        if not 2<=r['spec']['block']<20:
            continue
        seeds.add(r['spec']['seed'])
        groups,stop = streams(r)
        for k,seq in groups.items():
            for cut in range(STEP, stop+1, STEP):
                history = prefix(seq,cut)
                if history:
                    q = reference(r,k,cut)
                    totals[q] += 1
                    rows.append((history,cut,q))
    check(len(seeds)==126)
    model = LineSupport(SCHEMA,rows)
    info = dict(training=dict(totals),seeds=len(seeds),
                banks_sha256=sha256(pack([sorted(b.items()) for b in model.banks])).hexdigest())
    return model, seeds, info


def removed(groups,offset):
    order = sorted((e.received_ns, i, j) for i,k in enumerate(groups)
                   for j,e in enumerate(groups[k]))
    # Stable ties by input stream order. The order never uses the reference.
    return {(i,j) for n,(_,i,j) in enumerate(order,offset+1) if n%10==0}, offset+len(order)


def project(rows,cut,skip,mode):
    check(mode in MODES)
    out = []
    lost = False
    for j,e in enumerate(rows):
        if e.received_ns>=cut:
            break
        if mode in ('gap','hidden') and j in skip:
            lost = True
        else:
            out.append(e._replace(size=e.size*3) if mode=='scaled' else e)
    return tuple(out), not (lost and mode=='gap')


class Frozen:
    """Reuse read-only weights. Each task gets a new namespace until its final tick."""
    def __init__(self):
        import live96
        self.stream = live96.Stream()
        self.index = 0

    def predict(self,groups,cut):
        import pilot132
        self.index += 1
        block = prefix150.packet(cut,[[dict(occurred_ns=e.occurred_ns,
                                             received_ns=e.received_ns,bytes=e.size) for e in seq]
                                      for seq in groups])
        if len(groups)==1:
            block['tasks'].append(dict(task='emptyhistory',complete=False,events=[]))
        block['session'] = f'control{self.index:09d}'
        reply = pilot132.estimate(self.stream,block)
        check(not self.stream.active)
        return tuple(sum(1<<q for q in a['possible']) for a in reply['tasks'][:len(groups)])


def one(model, frozen, groups, stop, offset):
    missing,offset = removed(groups,offset)
    check(windows(groups,stop))
    result = []
    for cut in windows(groups,stop):
        batch, cache = [], {}
        for mode in MODES:
            current = [project(seq,cut,{j for k,j in missing if k==i},mode)
                       for i,seq in enumerate(groups.values())]
            predictions = [model.evaluate(x,cut,schema=SCHEMA,complete=c) for x,c in current]
            given = tuple(x for x,c in current)
            if given not in cache:
                cache[given] = frozen.predict(given,cut)
            estimates = []
            for i,(r,(_,complete)) in enumerate(zip(predictions,current,strict=True)):
                masks = [p.phases for p in r]+[cache[given][i] if complete else ALL]
                # A known gap never supplies a decision to the consumer.
                check(complete or all(m==ALL for m in masks))
                estimates.append(masks)
            batch.append(estimates)
        for base,scaled in zip(batch[0],batch[1],strict=True):
            check(all(base[j]==scaled[j] for j in (0,3,4,5,6)))
        result.append(batch)
    return result,offset


def capture(manifest):
    before = pins()
    prefix150.verify(manifest)
    model,used,info = train()
    table = {}
    print(info,flush=True)
    tests,early = set(),set()
    with t.threadpool_limits(limits=1):
        engine = Frozen()
        for name in (*PILOTS,*SERIES):
            data, offset, known = [],0,set()
            for row in records(name):
                spec = row['spec']
                if name in SERIES and spec['block']<20:
                    continue
                known.add(spec['seed'])
                groups,stop = streams(row)
                answers,offset = one(model,engine,groups,stop,offset)
                data.append(answers)
            check(len(data)==(98 if name in PILOTS else 567) and not used & known)
            (early if name in PILOTS else tests).update(known)
            table[name] = dict(events=offset,blocks=len(data),sha=sha256(pack(data)).hexdigest(),
                               answers=coded(data))
            print(name,len(data),offset,flush=True)
    check(len(tests)==63 and len(early)==14 and not tests&early and before==pins())
    return dict(pins=before,development=info,series=table,methods=NAMES,modes=MODES)


if __name__=='__main__':
    save('sealed155',capture(sys.argv[1]),sys.argv[2:])
