"""Audit 248 against separate owner records and controlled changes of each input."""
from collections import Counter, defaultdict
from functools import lru_cache
import json
import sys
import live248 as x
from live248 import check,model as m,HERE
import reference248 as ref
import capture247 as earlier
import capture247e as scoped
from phase_request_handler_history import CATALOG, DESCRIBE, OPEN

OUT = HERE/'score248.json'
CLOSED = 1|8|32
FAULTS = ('intact','copy_changed','copy_missing','direct_missing','late',
          'wrong_recipient','wrong_attempt','sums_reversed','common_copy',
          'input_replaced','totals_missing','inputs_missing')


def freeze(obj):
    return tuple(map(freeze,obj)) if type(obj) is list else obj


def doc(row):
    return m.Observation(*freeze(row))


def class_of(field,grant):
    if field in grant:
        return 1
    return 8 if field<2 else 32


def switched(doc):
    a,b = doc.data
    return doc._replace(data=(1-a,2+(b-1)%3))


def displaced(doc,index):
    key = list(doc.key)
    key[index] += 1
    return doc._replace(key=tuple(key))


def challenge(group,copy,case,cut):
    totals,inputs,owner = group
    if case=='copy_changed':
        copy = switched(copy)
    elif case=='copy_missing':
        copy = None
    elif case=='direct_missing':
        owner = None
    elif case=='late':
        owner = owner._replace(received=cut+1)
    elif case=='wrong_recipient':
        owner = displaced(owner,6)
    elif case=='wrong_attempt':
        owner = displaced(owner,2)
    elif case=='sums_reversed':
        totals = totals._replace(data=totals.data[::-1])
    elif case=='common_copy':
        copy,owner = switched(copy),switched(owner)
    elif case=='totals_missing':
        totals = None
    elif case=='inputs_missing':
        inputs = None
    elif case not in ('intact','input_replaced'):
        raise ValueError(case)
    return (totals,inputs,owner),copy


def predict(key,start,cut,group,copy):
    a,b,d = group
    args = key,start,cut,a,b
    return dict(possible=m.estimate(*args,d,possible=True,teaching=True),
                copy=m.estimate(*args,copy,teaching=True),
                direct=m.estimate(*args,d,teaching=True),
                agree=m.estimate(*args,d,agree=True,copy=copy,teaching=True),
                open_mode=m.estimate(*args,d))


@lru_cache(maxsize=2)
def tree(prior):
    first = ('POST',0,OPEN,401) if prior else ('GET',1,DESCRIBE,200)
    events = [first,('POST',0,OPEN,200),('GET',0,CATALOG,200)]
    variants,added,_ = earlier.fitted()
    bounded,_,_ = scoped.setup()
    arms = (variants[0],variants[1],bounded[1])
    return earlier.numeric(events,0,'clean',arms,added)[-1][:3]


def verify_arithmetic(db,n,totals,inputs):
    # Re-execute both earlier sums and the actual consumer at ten neighbours.
    changes = []
    x.register(db,x.PLANS.index(inputs))
    for i in range(5):
        row = []
        for offset in (-1,1):
            values = list(x.VALUES)
            values[i] += offset
            db.execute('UPDATE metrics SET a=?,b=?,c=?,d=?,e=?',values)
            earlier = x.post(db,totals)
            current = db.execute(x.SQL,(n,)).fetchone()[0]
            row.append(x.consume(db,earlier,current))
        changes.append(row)
    return changes


def tally(cell,mask,truth):
    cell.update(n=1,correct=int(mask==truth),excluded=int(not(mask&truth)),
                ambiguous=int(mask.bit_count()!=1),
                false_match=int(mask==1 and truth!=1),outside=int(truth!=1))


def timed(row,reply,action):
    measured = row['measured']
    start,use = measured['start'],measured['use']
    cut,value,issued,got = reply
    limit = min(value.until,start+m.MAX_AGE,measured['finish'])
    return (action is not None and action[1]==value and
            start<cut<issued<got<action[0]<action[2]<use<limit and measured['accepted'])


def timing(row,cols,reply,action):
    measured,control = row['measured'],row['control']
    start,use = measured['start'],measured['use']
    cut,value,issued,got = reply
    check(start<=cut<=issued<=got)
    for arm in (measured,control):
        ordered = [arm[k] for k in ('start','begin','computed','use','finish')]
        check(all(type(t) is int and t>0 for t in ordered) and sorted(ordered)==ordered)
        check(arm['output']==[185,555])
    check(control['reply'] is None and control['applied'] is None and not control['accepted'])
    if action is None:
        check(got>=measured['finish'] and not measured['accepted'])
    else:
        check(measured['computed']<=got<=action[0]<=action[2]<=use)
        check(action[3]==cols[1].data)
        check(measured['accepted'] is (action[0]<action[2]<use<action[1].until))
        check(m.at_use(value,cols[0].key,start,cut,issued,got,action[0],
                       cols,cols,teaching=True)==action[1])
    duration = control['use']-control['start']
    return dict(start_to_cut=cut-start,compute=issued-cut,delivery=got-issued,
                elapsed=got-start,baseline=duration,monitored=use-start,
                total_cost=(measured['finish']-start)-(control['finish']-control['start']))


def distribution(t):
    ordered = sorted(t)
    count = len(t)
    return [ordered[0],ordered[(count-1)//2],ordered[count//2],ordered[(95*count-1)//100],ordered[-1]]


def audit(data,original,probe=False):
    check(data['pins']==x.pins() and data['corporate'] is None)
    if not probe:
        check(original['forecasts']==x.digest(x.RECORDS))
    # No target selection or filtering on owner confirmation.
    samples,history,signals = defaultdict(Counter),defaultdict(Counter),defaultdict(Counter)
    pairs = defaultdict(dict)
    intervals = defaultdict(lambda:defaultdict(list))
    actual_groups = defaultdict(set)
    usedkeys = set()
    design = list(x.design())[:24 if probe else 960]
    db = x.table()
    clocks = Counter()
    try:
        for record,spec,closed in zip(data['rows'],design,original['rows'],strict=True):
            key,group,rank,pair,plan,h,n,first = spec
            check(key not in usedkeys and h==record['history'] and n==record['n'])
            usedkeys.add(key)
            cols = tuple(map(doc,record['contract']))
            totals,inputs,owner = cols
            copy = doc(record['copy'])
            a,b = record['control'],record['measured']
            check((b['finish']<=a['start'] if first else a['finish']<=b['start']))
            check(max(a['finish'],b['finish'],b['reply'][-1])<=original['sealed'])
            check(record['posted']==[925,925] and inputs.data==x.PLANS[plan]
                  and totals.data==x.weights(pair))
            start = b['start']
            cut,pred,issued,got = freeze(b['reply'])
            value = m.Answer(*pred)
            reply = cut,value,issued,got
            action = b['applied']
            if action is not None:
                action = action[0],m.Answer(*action[1]),action[2],tuple(action[3])
            for obs in (*cols,copy):
                check(obs.key==key and obs.created<=obs.received<=min(a['start'],start)
                      and obs.end==obs.created+x.TTL)
            measurements = timing(record,cols,reply,action)
            for k,v in measurements.items():
                intervals[str(n)][k].append(v)
            answers = predict(key,start,cut,cols,copy)
            check(value==answers['direct'])
            # Open original only for grading. It is not input to predict().
            k,created,grant = freeze(closed)
            check(k==key and copy.created==created and grant in x.GRANTS
                  and copy.data==grant==owner.data and created<=owner.created)
            actual_groups[group].add(grant)
            before,after = ref.recover(totals.data,m.SUMMARY)
            check(before==0 and after==sum(1<<j for j in pair))
            changes = verify_arithmetic(db,n,totals.data,inputs.data)
            used = ref.infer_used(b['output'][1],changes)
            check(used==1<<pair[plan] and all(c==([540,570] if used==1<<j else [555,555])
                                              for j,c in enumerate(changes)))
            truth = class_of(used.bit_length()-1,grant)
            check(answers['open_mode'].compatible==63)
            masks = {name:answer.compatible for name,answer in answers.items()}
            masks.update(zip(('history','extended','domain'),tree(h),strict=True))
            masks['grant'] = CLOSED
            ontime = timed(record,reply,action) and value.compatible==truth
            feasible = got-start < measurements['baseline'] and value.compatible==truth
            masks['timed'] = value.compatible if timed(record,reply,action) else 63
            pk = (h,n,pair,grant)
            check(plan not in pairs[pk])
            pairs[pk][plan] = truth,masks
            name = 'q'+str(truth.bit_length()-1)
            for label,mask in masks.items():
                for segment in ('all',f'{h}/{n}/{name}',str(n),name,f'h{h}'):
                    tally(samples[f'{label}/{segment}'],mask,truth)
            for label in ('all',str(n),name,f'{h}/{n}/{name}'):
                history[label].update(n=1,available=int(value.after==after and value.before==before),
                    used=int(value.used==used),timely=int(ontime),receipt_fits=int(feasible),
                    check_fits=int(ontime and action[2]-start<measurements['baseline']),
                    polled=int(action is not None),accepted=int(b['accepted']),strict_delivery=int(got<b['use']),
                    before_apply=int(action is not None and action[2]<b['use']),
                    tied_apply=int(action is not None and action[2]==b['use']),
                    all_within=int(got-start<m.MAX_AGE),
                    used_in_budget=int(ontime and b['use']-start<measurements['baseline']))
            clocks.update(snapshot=int(start==cut),issued=int(cut==issued),
                          delivery=int(issued==got),use=int(got==b['use']),
                          end=int(b['use']==b['finish']))
            for fault in FAULTS:
                faulty,working = challenge(cols,copy,fault,cut)
                replies = predict(key,start,cut,faulty,working)
                current = faulty
                target,field = truth,used
                if fault=='input_replaced':
                    other = x.PLANS[1-plan]
                    current = totals,inputs._replace(data=other),owner
                    field = ref.infer_used(b['output'][1],verify_arithmetic(db,n,totals.data,other))
                    check(field==1<<pair[1-plan])
                    target = class_of(field.bit_length()-1,grant)
                for label,result in replies.items():
                    cell = signals[f'{fault}/{label}']
                    tally(cell,result.compatible,target)
                    cell.update(bad_yes=int(result.agreement==1 and target!=1),
                                wrong_input=int(result.used not in (field,None)),
                                no_input=int(result.used is None))
                # Isolate the consumer's state comparison from transportation.
                # This is a fault replay, not a second timing measurement.
                checked = replies['direct'].compatible if faulty==current else 63
                tally(signals[f'{fault}/unchanged'],checked,target)
                if action is not None:
                    checked = m.at_use(replies['direct'],key,start,cut,issued,got,action[0],
                                       faulty,current,teaching=True)
                    tally(signals[f'{fault}/received_subset'],checked.compatible,target)
    finally:
        db.close()
    grouped = defaultdict(Counter)
    if not probe:
        check(len(actual_groups)==160 and all(v==set(x.GRANTS) for v in actual_groups.values()))
        check(len(pairs)==480 and len(usedkeys)==960)
        for (h,n,pair,grant),block in pairs.items():
            (left,one),(right,two) = block[0],block[1]
            check(left==class_of(pair[0],grant) and right==class_of(pair[1],grant))
            if left==right:
                continue
            kind = ''.join(str(v.bit_length()-1) for v in sorted((left,right)))
            for method in one:
                good = one[method]==left and two[method]==right
                error = not(one[method]&left) or not(two[method]&right)
                for part in ('all',kind,f'{h}/{n}/{kind}',f'h{h}'):
                    grouped[f'{method}/{part}'].update(n=1,correct=int(good),excluded=int(error))
    return dict(n=len(usedkeys),counts=samples,pairs=grouped,timing=history,clock_ties=clocks,
                faults=signals,paired_comparisons=len(pairs),corporate=None,phase_acceptance=None,
                nanoseconds={k:{field:distribution(t) for field,t in group.items()}
                             for k,group in intervals.items()})


def run(write):
    check(x.pins()==json.loads(x.LOCK.read_bytes()))
    result = audit(x.read(x.RECORDS),x.read(x.OWNER))
    result['hashes'] = {p.name:x.digest(p) for p in (x.OWNER,x.RECORDS,x.LOCK)}
    raw = x.pack(result)
    if write:
        with OUT.open('xb') as f:
            f.write(raw)
    check(raw==OUT.read_bytes())
    print(x.digest(OUT))


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--write']))
    run(bool(sys.argv[1:]))
