"""Audit 241C receipts only after replaying both observers from truncated records."""
from base64 import b64decode
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import random
import sys
import zlib

import live241c as x
from live241c import HERE, DEST, DUE, digest, pack, require, REPEATS, MODES
from score240 import distribution

OUT = HERE/'score241c.json'


def inspect_seat(r,i,prior):
    slot,generation,who,issued,at = r
    require((slot,generation,who)==((0,1,0),(1,1,1),(0,2,2))[i])
    require(prior<issued<at)


def input_only(t):
    return {key:t[key] for key in ('issued','bind','accepted','entered','intake','work',
                                    'before','fields','seen','issue')}


def validate(t,j,registration,order):
    require(t['issued']<=t['bind']<t['accepted']<=t['entered']<=t['fields'])
    require(t['fields']<t['seen']<t['issue']<=t['emit_'+order[0]]<=t['emit_'+order[1]])
    require(t['emit_'+order[1]]<=t['sealed']<t['closed'])
    require(t['before']==x.alias(j))
    require(registration[4]<t['entered']<t['issue']<registration[3]+x.LEASE)


def prediction(s,j,row,order):
    prefix = input_only(row['inputs'])
    x.dispatch(s,j,prefix)
    answers = x.forecast(s,j,prefix,order)
    require(x.seal(answers)==row['seal'] and x.summary(answers)==row['masks'])
    return answers


def actual(scenario,t,a,j,seats,value):
    expected = 1 if scenario in x.CONDITIONS[5:] else x.intended(j)
    slot,generation,who,issued,at = seats[expected]
    require((a['slot'],a['generation'],a['who'])==(slot,generation,who))
    require(at<t['entered'] and a['amount']==value)
    require(t['fields']<a['poll']<a['finish']<t['closed'])
    require(t['sealed']<a['read']<t['closed'])
    if j==4:
        require(seats[0][4]<a['old_end']<seats[2][3])
    else:
        require(a['old_end'] is None)
    accept = who
    work = [slot,generation]
    if scenario in ('missing_accept','missing_both','old_seat','redirect_missing'):
        accept = None
    if scenario in ('missing_work','missing_both'):
        work = None
    if scenario=='old_seat':
        work = [0,1]
    if scenario in ('common_pair','common_all'):
        accept = 2
    if scenario=='common_all':
        work = [0,2]
    require((t['intake'],t['work'])==(accept,work))
    last = a['poll']
    for mode in MODES:
        decision,write,_ = a['actions'][mode]
        require(last<=decision<=write<=a['finish'])
        last = write
    require(a['read']<=a['actions']['old'][0] or a['read']>=a['finish'])


def classify(t,a,row,mode,session_end):
    state,bound,main,fixed = row['masks'][mode]
    require((bound is not None)==(state=='source'))
    correct = bound==a['who']
    single = main.bit_count()==1
    used,write,cell = a['actions'][mode]
    end = min(t['issued']+DUE,a['finish'],session_end)
    read = a['read']<used
    timely = read and used<end and write<end
    change = read and correct and single and used<t['issued']+DUE
    require(cell==(a['amount'] if change else 0))
    return Counter(n=1,bound=int(bound is not None),correct=int(correct),
                   wrong=int(bound is not None and not correct),lost=int(bound is None),
                   conflict=int(state=='conflict'),absent=int(state=='absent'),
                   late=int(state=='late'),all_six=int(main==63),single=int(single),
                   fixed_single=int(fixed.bit_count()==1),linked_single=int(correct and single),
                   wrong_single=int(bound is not None and not correct and single),
                   gap_at_close=row['gaps'][mode],read_first=int(read),delivered=int(timely),
                   applied=int(change),applied_in_time=int(change and timely),
                   deadline=int(write>=t['issued']+DUE),applied_wrong=int(cell and not correct))


def times(t,a,mode):
    decision,write,_ = a['actions'][mode]
    origin = t['issued']
    return dict(emit=t['emit_'+mode]-origin,observed=t['seen']-origin,read=a['read']-origin,
                choice=decision-origin,finish=a['finish']-origin,write=write-origin)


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
        order = list(MODES if not i%2 else MODES[::-1])
        require((run['stage'],run['case'],run['order'])==(stage,case,order))
        seats = run['seats']
        require(len(seats)==3 and len(run['records'])==5+stage)
        s = x.sessions(model)
        occupied = set()
        for j,row in enumerate(run['records']):
            for r in ((0,1) if not j else (2,) if j==4 else ()):
                # The worker may recycle a slot while the other process
                # is still consuming the preceding completion message.
                inspect_seat(seats[r],r,worker_last)
                require(seats[r][4]>last)
                x.seat(s['local'],seats[r])
            t = row['inputs']
            require(t['issued']>last and t['issued']>seats[x.intended(j)][4])
            validate(t,j,seats[x.intended(j)],order)
            prediction(s,j,row,order)
            root.update(bytes.fromhex(row['seal']))
            # Only now open the executor's actual row and append the service result.
            a = row['actual']
            require(t['issued']<a['finish']<run['end'])
            target = j==4+stage
            actual(case if target else 'normal',t,a,j,seats,value)
            first = a['who'] not in occupied
            occupied.add(a['who'])
            if j==4:
                require(worker_last<a['old_end'])
            require(x.close(s,j,t,a)==row['gaps'])
            last = t['closed']
            worker_last = a['finish']
            for mode in MODES:
                cell = classify(t,a,row,mode,run['end'])
                if target:
                    phase = 'first' if not stage else 'repeat'
                    real = 'actual_first' if first else 'actual_repeat'
                    keys = (mode,mode+'/'+case,mode+'/'+phase,mode+'/'+case+'/'+phase,
                            mode+'/'+real)
                    masks[i,stage,case,mode] = row['masks'][mode][2:]
                else:
                    keys = ('preparation/'+mode,)
                for key in keys:
                    stats[key].update(cell)
                    if target:
                        for k,n in times(t,a,mode).items():
                            stamps[key][k].append(n)
        worker_last = run['end']

    same = {mode:sum(masks[i,stage,'normal',mode]==masks[i,stage,'missing_accept',mode]
                     for i in range(REPEATS) for stage in (0,1)) for mode in MODES}
    independent = ('redirect','redirect_missing','common_pair')
    tests = dict(recovered=stats['local/missing_accept']['correct']==same['local']==2*REPEATS,
                 honest_conflict=sum(stats['local/'+k]['wrong'] for k in independent)==0,
                 old_seat=stats['local/old_seat']['conflict']==2*REPEATS,
                 missing_both=stats['local/missing_both']['bound']==0)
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
