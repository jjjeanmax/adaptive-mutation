"""Passive boundary accounting for archived q2 masks, not a phase relabelling.

Only read pinned JSON files in this directory and the twelve r08b records
under the supplied prepared directory. No model, source snapshot or sender
is imported. Never write primary rows or the identity of a case.
"""
from base64 import b64decode
from bisect import bisect_right
from collections import Counter,defaultdict
from decimal import Decimal
from hashlib import sha256
import json
from pathlib import Path
from random import Random
import sys
import zlib

HERE = Path(__file__).resolve().parent
SOURCES = {
    'sealed168':'44d7fd21f663d55ff55ba4e67727c63edf8ea473bcdbe5ecfa5294c5705ba80d',
    'sealed171':'c5f3e16391688e88a805f4c6fb50abac9cf32c8b1f7548d7538e64119c9068fd',
    'sealed173':'80ce2660f5025ce54175e51abc85a5c5fd375464a3111f93838fd383e18a46ff',
    'score173':'1a49ed6520e541877463c2f5aea289b240b2f27a34d8fe3f6a025851aea308d7',
    'order143':'5575a50bf92c8d5658277f94eb7beacbe2c8a968bbd1dbef33a705e5680665da',
}
ARCHIVE = '971be7876bb98b8252884c64168d6a19237db3031e4e5677fd824d716f18323b'
MODES = ('clean','single','bursts')
NAMES = ('base','missing_only','chosen')
CELLS = ('same','registration','return','straddles','interior')


def check(ok):
    if not ok:
        raise ValueError('inconsistent boundary records')


def fixture(name):
    raw = (HERE/(name+'.json')).read_bytes().replace(b'\r\n',b'\n')
    check(sha256(raw).hexdigest()==SOURCES[name])
    return json.loads(raw)


def recover(entry):
    count,stamp,data = entry
    rows = json.loads(zlib.decompress(b64decode(data,validate=True)))
    packed = json.dumps(rows,separators=(',',':'),sort_keys=True).encode('ascii')
    check(stamp==[len(rows),sha256(packed).hexdigest()])
    check(all(len(x)==3 and all(type(z) is int and 1<=z<=63 for z in x) for x in rows))
    return count,rows


def losses(n,mode,i):
    # Reproduce only the visibility schedule of measure138.
    rng = Random(138000+100*MODES.index(mode)+i)
    hidden = mode=='bursts' and rng.random()<.1
    for _ in range(n):
        if mode=='single':
            hidden = rng.random()<.1
        yield hidden
        if mode=='bursts' and rng.random()<(.2 if hidden else 1/45):
            hidden = not hidden


def masks(pins,i,mode):
    entries = [doc['entries'][f'r08b/{i}'] for doc in pins]
    check(all(n==0 for n,_ in entries))
    loaded = [recover(table[mode]) for _,table in entries]
    rows = loaded[-1][1]
    hidden = tuple(losses(len(rows),mode,i))
    check(all(n==sum(hidden) for n,_ in loaded))
    for (old,middle,current),lost in zip(zip(*(v for _,v in loaded),strict=True),hidden,strict=True):
        base,restored,selected = current
        check(old[2]==middle[0]==base)
        if lost:
            check(base==63 and restored==middle[2] and selected in (63,restored))
        else:
            check(base==restored==selected)
    return rows,hidden


def relation(at,returned,changes):
    """Classify the full closed registration/return interval without rounding."""
    check(at<=returned)
    touched = [edge for edge in changes if at<=edge<=returned]
    check(len(touched)<=1)
    if not touched:
        return 'interior'
    if at==returned:
        return 'same'
    if at==touched[0]:
        return 'registration'
    if returned==touched[0]:
        return 'return'
    return 'straddles'


def records(run):
    times = [r['time_s'] for r in run['truth']]
    states = [r['state'] for r in run['truth']]
    finish = run['observation_end_s']
    check(times==sorted(set(times)) and times[0]==0 and finish==24)
    check(all(type(q) is int and 0<=q<6 for q in states))
    changes = {t for t in times[1:] if t<finish}
    starts = {e['started_s'] for e in run['episodes']}
    ends = {e['ended_s'] for e in run['episodes']}
    clients = {c['actual_response_binding']['request_id']:c for c in run['clients']}
    check(len(clients)==len(run['clients']))
    for event in run['events']:
        if event['source']!='http' or event['target']=='peer':
            continue
        client = clients.pop(event['request_id'])
        at,returned = event['received_s'],client['time_s']
        if at>=finish:
            continue
        check(client['actor'] in ('legit','agent') and 0<=at<=returned)
        agent = client['actor']=='agent'
        pos = bisect_right(times,at)-1
        q = states[pos] if agent else 0
        edge = relation(at,returned,changes)
        prior = states[pos-1] if agent and at in changes else q
        check((edge in ('same','registration'))==(at in changes))
        yield (q,prior,agent,edge,at in starts or returned in starts,at in ends or returned in ends)
    check(not clients)


def account(cell,q,mask,old,lost):
    bit = 1<<q
    correct = mask==bit
    excluded = not mask&bit
    cell.update(total=1,right=int(correct),excluded=int(excluded),
                unknown=int(not (correct or excluded)),
                wrong_single=int(excluded and mask.bit_count()==1),
                gain=int(correct and old!=bit),introduced=int(excluded and bool(old&bit)),
                missing=int(lost))


def measure(root):
    paths = sorted((root/'private_runs').glob('*.json'))
    check(len(paths)==12)
    raw = [f.read_bytes() for f in paths]
    check(sha256(b''.join(sha256(row).digest() for row in raw)).hexdigest()==ARCHIVE)
    docs = [fixture('sealed'+n) for n in ('168','171','173')]
    old = fixture('order143')['summary']
    summary = fixture('score173')
    check(tuple(docs[-1]['names'])==NAMES and summary['seal']==SOURCES['sealed173'])
    audit = Counter()
    cells = defaultdict(Counter)
    changes = defaultdict(Counter)
    for i,source in enumerate(raw):
        forecasts = {m:masks(docs,i,m) for m in MODES}
        refs = list(records(json.loads(source,parse_float=Decimal)))
        for _,_,agent,edge,_,_ in refs:
            term = dict(same='both_equal',registration='at_equal',
                        **{'return':'return_equal'}).get(edge,edge)
            audit[('agent' if agent else 'legit')+'_'+term]+=1
        for mode,(rows,hidden) in forecasts.items():
            for (q,prior,agent,edge,start,end),values,lost in zip(refs,rows,hidden,strict=True):
                base,restored,selected = values
                for name,mask in zip(NAMES,values,strict=True):
                    key = f'{mode}/{name}'
                    if q==2:
                        for k in ('all',edge):
                            account(cells[f'{key}/{k}'],q,mask,base,lost)
                        diag = changes[key]
                        diag['episode_start'] += int(start)
                        diag['episode_end'] += int(end)
                        diag['excluded_points_to_previous'] += int(not mask&4 and mask==1<<prior)
                        diag['excluded_includes_previous'] += int(not mask&4 and bool(mask&(1<<prior)))
                        diag['rejected_correct_restore'] += int(restored==4 and selected!=4 and name=='chosen')
                        diag['lost_at_border'] += int(lost and edge!='interior')
                    if mask==4 and q!=2:
                        changes[key]['false_q2'] += 1
                        changes[key]['false_q2_at_exit'] += int(prior==2)
                        changes[key]['false_q2_interior'] += int(edge=='interior')
                    if prior==2 and q!=2:
                        changes[key]['q2_exit_tie'] += 1
    check(sum(audit.values())==6088 and all(old.get(k,0)==v for k,v in audit.items()))
    check(audit['agent_interior']+audit['legit_interior']==5935)
    for mode in MODES:
        for name in NAMES:
            key = f'{mode}/{name}'
            counts = {k:cells[f'{key}/{k}'] for k in CELLS}
            total = cells[f'{key}/all']
            check(sum(counts.values(),Counter())==total and total['total']==405)
            check(counts['same']['total']==25 and counts['return']['total']==2
                  and counts['interior']['total']==378)
            if mode!='clean':
                hidden = summary['hidden']['r08b/'+key]['q2']
                check(total['missing']==hidden['total'] and total['gain']==hidden['gain'])
            check(changes[key]['false_q2']==changes[key]['false_q2_at_exit'])
            check(changes[key]['excluded_points_to_previous']==total['excluded'])
            splits = dict(ties=counts['same']+counts['registration'],
                          outside=counts['return']+counts['straddles']+counts['interior'],
                          r08b=total)
            for part,cell in splits.items():
                target = summary['scores'][f'{part}/{key}']['q2']
                check(all(cell[v]==target[v] for v in
                          ('total','excluded','gain','right','unknown','introduced')))
    return dict(pins=SOURCES,archive=ARCHIVE,event_audit=audit,q2=cells,diagnostic=changes,
                corporate_validation=None,timing=None)


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']))
    text = json.dumps(measure(Path(sys.argv[1])),indent=2,sort_keys=True)+'\n'
    path = HERE/'border174.json'
    if sys.argv[2:]:
        with path.open('x',encoding='utf-8',newline='\n') as f:
            f.write(text)
    check(path.read_text(encoding='utf-8')==text)
    print(sha256(text.encode()).hexdigest())
