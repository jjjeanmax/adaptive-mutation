"""Audit three observers before unsealing the executor's actual array result."""
from base64 import b64decode
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import random
import sys
import zlib

import live241d as x
from live241d import HERE, DEST, DUE, digest, pack, require, REPEATS, MODES, prev
import score241c as earlier
from score240 import distribution

OUT = HERE/'score241d.json'


def local_prefix(t,local):
    return {**{k:t[k] for k in ('accepted','entered','intake','before','fields')},
            **{k:local[k] for k in ('source','local_seen','local_issue')}}


def prediction(s,local_session,j,row,order):
    t,local = row['inputs'],row['local']
    record = x.bind(j,dict(issued=t['issued'],bind=t['bind']))
    answer = x.local_answer(local_session,record,j,local_prefix(t,local))
    require(x.seal(answer)==local['seal'])
    wire = earlier.input_only(t)
    for obs in s.values():
        obs.feed(record)
    answers = prev.forecast(s,j,wire,order)
    require(prev.seal(answers)==row['seal'])
    answers['direct'] = answer
    require(prev.summary(answers)==row['masks'])
    return answers


def actual(scenario,t,local,a,j,seats,value,action_order):
    expected = 1 if scenario in x.CONDITIONS[5:] else prev.intended(j)
    slot,generation,who,issued,accepted,_ = seats[expected]
    require((a['slot'],a['generation'],a['who'])==(slot,generation,who))
    require(accepted<a['reserved']<t['accepted'] and a['amount']==value)
    require(t['fields']<=local['local_seen']<local['local_issue']<=local['emit_direct'])
    require(local['emit_direct']<local['read']<t['seen'])
    require(local['read']<a['poll']<a['finish']<local['closed_direct']<t['closed'])
    require(t['sealed']<a['read']<local['closed_direct'])
    if j==4:
        require(seats[0][4]<a['old_end']<seats[2][3])
    else:
        require(a['old_end'] is None)
    intake = who
    original = [slot,generation]
    if scenario=='source_error':
        original = [0,2]
    copy = original
    if scenario in ('missing_accept','missing_both','old_seat','redirect_missing'):
        intake = None
    if scenario in ('missing_work','missing_both'):
        copy = None
    if scenario=='old_seat':
        copy = [0,1]
    if scenario in ('common_pair','common_all','source_error'):
        intake = 2
    if scenario=='common_all':
        copy = [0,2]
    require((local['source'],t['intake'],t['work'])==(original,intake,copy))
    last = a['poll']
    for mode in action_order:
        decision,write,_,observed = a['actions'][mode]
        seat = seats[2 if scenario=='source_error' else expected]
        require(observed==seat[1:3])
        require(last<=decision<=write<=a['finish'])
        last = write
    require(a['read']<=a['actions'][action_order[0]][0] or a['read']>=a['finish'])


def classify(t,local,a,row,mode,session_end):
    state,bound,main,fixed = row['masks'][mode]
    require((bound is not None)==(state=='source'))
    correct = bound==a['who']
    single = main.bit_count()==1
    used,write,cell,observed = a['actions'][mode]
    end = min(t['issued']+DUE,a['finish'],session_end)
    receipt = local['read'] if mode=='direct' else a['read']
    read = receipt<used
    timely = read and used<end and write<end
    matches = observed[1]==bound and (mode!='local' or local['source']==t['work'])
    change = read and matches and single and used<t['issued']+DUE
    require(cell==(a['amount'] if change else 0))
    return Counter(n=1,bound=int(bound is not None),correct=int(correct),
                   wrong=int(bound is not None and not correct),lost=int(bound is None),
                   conflict=int(state=='conflict'),absent=int(state=='absent'),
                   late=int(state=='late'),all_six=int(main==63),single=int(single),
                   fixed_single=int(fixed.bit_count()==1),linked_single=int(correct and single),
                   wrong_single=int(bound is not None and not correct and single),
                   gap_at_close=row['gaps'][mode],read_first=int(read),delivered=int(timely),
                   applied=int(change),applied_in_time=int(change and timely),
                   deadline=int(write>=t['issued']+DUE),applied_wrong=int(change and not correct),
                   valid_use=int(change and correct and timely))


def times(t,local,a,mode):
    decision,write,_,_ = a['actions'][mode]
    origin = t['issued']
    source = local if mode=='direct' else t
    receipt = local['read'] if mode=='direct' else a['read']
    return dict(emit=source['emit_'+mode]-origin,observed=t['seen']-origin,read=receipt-origin,
                choice=decision-origin,finish=a['finish']-origin,write=write-origin,
                local_processing=local['emit_direct']-t['accepted'])

def audit(data):
    require(data['pins']==x.pins())
    model = x.observe239.model()
    stats = defaultdict(Counter)
    stamps = defaultdict(lambda:defaultdict(list))
    masks = {}
    root = sha256()
    rng = random.Random(2410032)
    values = tuple(rng.randrange(1<<24) for _ in range(8192))
    value = max(values)-min(values)
    last = worker_last = -1
    for run,(i,stage,case) in zip(data['runs'],x.design(REPEATS),strict=True):
        order = list(prev.MODES if not i%2 else prev.MODES[::-1])
        require((run['stage'],run['case'],run['order'])==(stage,case,order))
        seats = run['seats']
        require(len(seats)==3 and len(run['records'])==5+stage)
        s = prev.sessions(model)
        active = x.observe241.Session('s',0,model,original=True)
        occupied = set()
        for j,row in enumerate(run['records']):
            for r in ((0,1) if not j else (2,) if j==4 else ()):
                item = seats[r]
                earlier.inspect_seat((*item[:4],item[5]),r,worker_last)
                # Local registration can share a tick with local intake.
                # Both must strictly precede the beginning of actual work.
                require(item[5]>last and item[3]<=item[4]<item[5])
                x.seat(active,item[:5])
                x.seat(s['local'],(*item[:4],item[5]))
            t,local = row['inputs'],row['local']
            require(t['issued']>last and t['issued']>seats[prev.intended(j)][5])
            earlier.validate(t,j,seats[prev.intended(j)],order)
            prediction(s,active,j,row,order)
            root.update(bytes.fromhex(local['seal']))
            root.update(bytes.fromhex(row['seal']))
            # Only now open the physical array receipt. Not an input to prediction.
            a = row['actual']
            require(t['issued']<a['finish']<run['end'])
            target = j==4+stage
            actual(case if target else 'normal',t,local,a,j,seats,value,x.ORDERS[i%6])
            first = a['who'] not in occupied
            occupied.add(a['who'])
            if j==4:
                require(worker_last<a['old_end'])
            gaps = prev.close(s,j,t,a)
            gaps.update(prev.close({'direct':active},j,dict(closed=local['closed_direct'],
                                                          before=t['before']),a))
            require(gaps==row['gaps'])
            last = t['closed']
            worker_last = local['closed_direct']
            for mode in MODES:
                cell = classify(t,local,a,row,mode,run['end'])
                if target:
                    phase = 'first' if not stage else 'repeat'
                    real = 'actual_first' if first else 'actual_repeat'
                    origin = 'distorted' if case=='source_error' else 'trusted'
                    keys = (mode,mode+'/'+case,mode+'/'+phase,mode+'/'+case+'/'+phase,
                            mode+'/'+real,mode+'/'+origin)
                    masks[i,stage,case,mode] = row['masks'][mode][2:]
                else:
                    keys = ('preparation/'+mode,)
                for key in keys:
                    stats[key].update(cell)
                    if target:
                        for k,n in times(t,local,a,mode).items():
                            stamps[key][k].append(n)
        worker_last = run['end']
    same = {mode:{case:sum(masks[i,stage,'normal',mode]==masks[i,stage,case,mode]
                           for i in range(REPEATS) for stage in (0,1))
                  for case in x.CONDITIONS} for mode in MODES}
    tests = dict(recovered=all(stats['direct/'+k]['correct']==same['direct'][k]==2*REPEATS
                               for k in x.CONDITIONS[1:5]),
                 honest=stats['direct/trusted']['wrong']==stats['direct/trusted']['applied_wrong']==0,
                 rejected=all(stats['direct/'+k]['conflict']==2*REPEATS for k in x.CONDITIONS[5:9]),
                 unknown=stats['direct/actual_first']['n']==stats['direct/actual_first']['all_six'])
    return dict(pins=data['pins'],python=data['python'],checksum=digest(DEST),
                checker=digest(Path(__file__)),sessions=len(data['runs']),
                seals=root.hexdigest(),same_masks=same,checks=tests,counts=stats,
                ns={name:{k:distribution(v) for k,v in row.items()} for name,row in stamps.items()},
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
