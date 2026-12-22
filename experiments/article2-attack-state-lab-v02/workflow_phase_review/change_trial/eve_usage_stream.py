"""Retrospective projection of EVE observations. No sealed assignments or choices.

No final bytes from the writer. The grant's row pair and the observed source
are projected to one allowance. The queued remainder and executing token are
reconstructions under the synchronous collection schedule, not new sensors.
"""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys

from . import eve_usage_score as original
from ..evaluate import binding, parse, pinned, require
from ..relation import PHASES
from ..task_assignment import register_unclassified, OPERATION, EXECUTION
from ..task_replay import TaskPhaseObserver, QUEUE
from ..task_stream import decisions
from ..usage_stream import ORDER, DRAFT, SAVED, COLUMNS


KINDS = dict(owner=OPERATION, order=ORDER, writer=DRAFT, receiver=SAVED, execution=EXECUTION, queue=QUEUE)
SOURCES = {k:dict(kinds=[v],max_age_ns=5_000_000_000) for k,v in KINDS.items()}
SOURCES['owner']['without_purpose'] = True


def fingerprint(raw):
    return sha256(raw).hexdigest()


def project(calls, domain):
    """Only transport receipts and the previous read are used, never a future response."""
    grants, active, drafts, batches = {}, {}, {}, defaultdict(list)
    for row in calls:
        peer = row['peer']
        data = row['reply']
        if peer=='reader' and data['op']=='close':
            continue
        key = data['session'],data['task']
        identity = dict(binding=['fixture',key[0],'single', 'file', domain],task_id=key[1])
        token,version = data['operation'],data['version']
        arrived = row['arrived_ns']
        if peer=='reader' and data['op']=='begin':
            active[key]=(token,version)
            batches[key].append((arrived, register_unclassified(identity,token,version,arrived)))
            continue
        require(active[key]==(token,version), 'foreign projection')
        if peer=='grant':
            grants[token]=data
            continue
        part = data['parts'] if peer=='reader' else data['part']
        if part==3:
            continue
        work = dict(operation_id=token,operation_version=version)
        tx = dict(work,transaction=f'{token}-{part}',part=part)

        def emit(source,stamp,**payload):
            body = dict(identity,**payload,kind=KINDS[source],source_id=source,asof_ns=stamp)
            event = dict(source_id=source,evidence_id=f'{token}-{part}-{source}',body=body)
            batches[key].append((arrived,event))

        if peer=='reader':
            g = grants[token]
            raw = bytes.fromhex(data['data'])
            require(fingerprint(raw)==data['sha256'], 'source mismatch')
            def cell(choice,col):
                off = g['pairs'][choice][col]*16+12*col
                return fingerprint(raw[off:off+4])
            a = g['active']
            emit('order',arrived,**tx,fields=[
                dict(column=name,expected=cell(a,i),alternate=cell(1-a,i)) for i,name in enumerate(COLUMNS)])
        elif peer=='executor':
            values = [dict(slot=r['slot'],digest=fingerprint(bytes.fromhex(r['draft']))) for r in data['records']]
            drafts[token,part]=arrived
            emit('writer',arrived,**tx,fields=values)
        else:
            require(peer=='store' and drafts[token,part]<row['sent_ns'], 'missing draft')
            values = [dict(slot=r['slot'],digest=fingerprint(bytes.fromhex(r['applied']))) for r in data['records']]
            emit('receiver',arrived,**tx,fields=values)
            emit('execution',arrived,**work)
            emit('queue',arrived,complete=True,items=[dict(operation_id=token,resource_kind='file',
                                                           admitted_units=3,remaining_units=3-part)])
    return batches


def evaluate(events, ticks, omit=None):
    key = binding(events[0][1]['body'],task_bound=True)
    observer = TaskPhaseObserver(key,SOURCES,measured_work=True)
    def batches():
        low = 0
        for tick in ticks:
            batch = []
            while low<len(events) and events[low][0]<tick:
                stamp,event = events[low]
                low += 1
                if event['source_id']!=omit:
                    batch.append((stamp,json.dumps(event)))
            yield tick,batch,None
    return list(decisions(observer,SOURCES,batches(),measured=True))


def audit(mode,pins):
    def read(name):
        return pinned(original.ROOT/mode/name,pins[name])
    public = parse(read('public.json'))
    rows = [parse(line) for line in read('calls.jsonl').splitlines()]
    events = project(rows,public['domain'])
    reference = defaultdict(list)
    for line in read('predictions.jsonl').splitlines():
        p = parse(line)
        reference[p['session'],p['task']].append(p)
    require(events.keys()==reference.keys() and len(events)==162, 'missing trace')
    counts = Counter()
    for key, records in events.items():
        cuts = [p['tick_ns'] for p in reference[key]]
        require(len(cuts)==4 and cuts==sorted(cuts),'invalid schedule')
        for result, p in zip(evaluate(records,cuts),reference[key],strict=True):
            require('input_error' not in result and result['phases']==list(PHASES)
                    and result['usage_status']=='observed' and result['valid_until_ns'] is None
                    and result['operation_binding']['operation_id']==p['operation'], 'unsafe or incomplete result')
            old = p['estimate']['scoped']
            use = result['usage']
            require(all(old[k]==use[k] for k in ('draft','applied','corrected')) and
                    old['cautious']==use['conditional_roles'] and p['part']==use['part'], 'projection mismatch')
            counts.update(confirmed=1,corrected=int(use['corrected']),unique_phases=int(len(result['phases'])==1))
        for source in ('writer','receiver','order'):
            for r in evaluate(records,cuts,source):
                require('usage' not in r and r['phases']==list(PHASES), 'unsupported evidence')
                counts['withheld_without_'+source]+=1
    return dict(counts)


def report():
    pins = parse(pinned(original.ROOT/'index.json', original.INDEX))
    return dict(scope='Retrospective, projected joint snapshots. No new delivery times or independent labels.',
                index_sha256=original.INDEX, modes={m:audit(m,p) for m,p in pins.items()})


if __name__=='__main__':
    data = report()
    if sys.argv[1:]==['--verify']:
        require(data==parse(Path(__file__).with_name('usage_stream.json').read_bytes()), 'report changed')
        print('Reproduced receiver-only field observations across all three series')
    else:
        print(json.dumps(data,indent=2,sort_keys=True))
