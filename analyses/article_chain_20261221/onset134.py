"""Audit wrong singletons on a sealed request prefix, without changing decisions."""
from bisect import bisect_left
from collections import Counter
from decimal import Decimal
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
MS = 1_000_000
SEC = 1000*MS
SHIFT = 35*MS
PROFILES = ('nominal', 'slower_agent', 'higher_legit')
MODES = ('single', 'bursts')
TRAINING = {'client_agent', 'direct_agent'}
ROUTINE = {'client_legit', 'direct_legit'}
COLUMNS = ('n', 'wrong', 'first_200ms', 'no_record', 'no_delivery',
           'only_routine', 'delivered_direct', 'recorded_direct',
           'recorded_possible', 'delivered_possible', 'delivered_auth',
           'delivered_flow', 'delivered_internal', 'previous_phase')


def require(ok, message):
    if not ok:
        raise ValueError(message)


def stamp(t):
    return Decimal(str(t))*SEC


def read(stem):
    return json.loads((HERE/(stem+'.json')).read_bytes())


def digest(stem):
    return sha256((HERE/(stem+'.json')).read_bytes().replace(b'\r\n', b'\n')).hexdigest()


def inventory(record, owner):
    # The association can use later returns. It belongs to the audit only.
    direct = owner.direct(record)
    links = owner.compatibility(direct,record['clients'])
    lookup = {}
    raw = []
    def add(key,t,kind):
        require(key not in lookup,'timestamp collision')
        lookup[key] = (stamp(t),kind)
        raw.append(lookup[key])
    for i,e in enumerate(record['events']):
        tag = e['source']
        kind = tag
        if tag=='http':
            kind = 'direct_'+links[i][0] if i in links else 'internal'
        # Use the same shifted time representation as the replay to join to
        # exact source times. These keys never enter output or decisions.
        add((tag,e['occurred_s']+SHIFT/SEC),e['occurred_s'],kind)
    for c in record['clients']:
        add(('client',round(c['time_s']*SEC)+SHIFT),c['time_s'],'client_'+c['actor'])
    return lookup,sorted(raw)


def classify(start,cut,created,visible,previous):
    require(start<cut,'interval')
    raw = {k for k,t in created.items() if start<=t<cut}
    seen = {k for k,t in visible.items() if start<=t<cut}
    require(seen<=raw,'impossible arrival')
    possible = TRAINING | {'direct_ambiguous'}
    return dict(wrong=1, first_200ms=int(cut-start<=200*MS),
                no_record=int(not raw), no_delivery=int(not seen),
                only_routine=int(bool(seen) and seen<=ROUTINE),
                delivered_direct=int(bool(seen & TRAINING)),
                recorded_direct=int(bool(raw & TRAINING)),
                delivered_possible=int(bool(seen & possible)),
                recorded_possible=int(bool(raw & possible)),
                delivered_auth=int('auth' in seen), delivered_flow=int('flow' in seen),
                delivered_internal=int('internal' in seen),previous_phase=int(previous))


def run(record,source,tape,cells,a,owner):
    codes,_ = a.unpack(tape[1],source,SHIFT)
    require(len(codes)==477 and a.RULES[3]=='strict','control')
    ts,qs = a.z.stats.reference(record)
    lookup,raw = inventory(record,owner)
    visible,created = {},{}
    cursor = 0
    for j,((h,frame),row) in enumerate(zip(a.messages(source,SHIFT),codes,strict=True)):
        cut = h['tick']*50*MS-SHIFT
        require(cut==(165+50*j)*MS,'schedule')
        while cursor<len(raw) and raw[cursor][0]<cut:
            t,kind = raw[cursor]
            created[kind] = t
            cursor += 1
        def mark(key):
            t,kind = lookup[key]
            require(t<cut,'future message')
            visible[kind] = max(visible.get(kind,-1),t)
        for e in h['events']:
            mark((e['source'],e['occurred_s']))
        if not j:
            require(frame is None,'warm-up')
            continue
        for part in frame['parts']:
            if part is not None:
                for t,_ in part['tail']:
                    mark(('client',t))
        i = bisect_left(ts,cut)-1
        require(i>=0,'reference onset')
        label = qs[i]
        cell = cells[(j-1)%4][label]
        cell.update(n=1)
        if row[3] not in (6,label):
            cell.update(classify(ts[i],cut,created,visible,i>0 and qs[i-1]==row[3]))


def report(cell):
    row = {k:cell[k] for k in COLUMNS}
    n,w = row['n'],row['wrong']
    row.update(max_wrong=n//20, residual_possible=w-row['recorded_possible'],
               residual_delivered=w-row['delivered_possible'])
    return row


def compare(cells,control):
    for lane,baseline in zip(cells,control,strict=True):
        for c,b in zip(lane,baseline,strict=True):
            require(c['n']==sum(b.values()) and c['wrong']==b.get('wrong',0),'request cell')
    return dict(cells=[[report(c) for c in lane] for lane in cells],
                totals=[report(sum((lane[q] for lane in cells),Counter())) for q in range(6)])


def audit(folder):
    import measure132 as a
    import ownership108 as owner
    rows = owner.runs(folder,'r06')
    require(Counter(x['profile'] for x in rows)==Counter({k:72 for k in PROFILES}),'profiles')
    out = dict(source=owner.ARCHIVES['r06'][1],modes={})
    for mode in MODES:
        stem = 'r06_'+mode+'132'
        capture = read(stem+'_trace')
        control = read(stem+'_result')
        pin = read('pins132')[stem+'_trace.json']
        require(pin==digest(stem+'_trace')==control['sha256'] and
                capture['meta']==a.pins('r06',mode),'input integrity')
        tables = {p:[[Counter() for q in range(6)] for i in range(4)] for p in PROFILES}
        for r,src,tape in zip(rows,a.inputs(folder,'r06',mode),capture['runs'],strict=True):
            run(r,src,tape,tables[r['profile']],a,owner)
        base = control['lead10']['measured']['results']['strict']['profiles']
        data = {k:compare(v,base[k]['request']['cells']) for k,v in tables.items()}
        out['modes'][mode] = dict(tape=pin,profiles=data)
        print(mode,[(q,data['slower_agent']['totals'][q]) for q in (2,4)],flush=True)
    return out


if __name__=='__main__':
    folder,*flags = sys.argv[1:]
    require(flags in ([],['--write']),'flags')
    result = audit(Path(folder))
    if flags:
        with (HERE/'onset134_result.json').open('x',encoding='utf-8',newline='\n') as f:
            json.dump(result,f,sort_keys=True,indent=1)
            f.write('\n')
    else:
        require(result==read('onset134_result'),'reproduction')
