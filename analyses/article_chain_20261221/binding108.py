"""Evaluate the task-scope precondition, without predicting phase from caller identity."""
from bisect import bisect_right
from collections import Counter, defaultdict
from decimal import Decimal
from pathlib import Path
import sys
import score107 as s
import ownership108 as ref
from phase_binding import Correlator
from score107 import require

METHODS = ('agree', 'repeated', 'confirm')
SCENES = ('clean','single','bursts')
LAGS = (0,5,25,50,100,250)
NS = 1_000_000_000
# Exact offsets in units of 10^-21 s. No flooring of epoch times before ordering.
SCALE = 10**12


def clock(t):
    x = Decimal(str(t)) * NS * SCALE
    require(int(x) == x, 'precision')
    return int(x)


def journal(row, lanes):
    source = sorted(ref.direct(row).items(), key=lambda pair: pair[1]['received_s'])
    order = {event:i for i,(event,_) in enumerate(source)}
    rows = [(clock(e['received_s']),i,None,e['status']) for i,(_,e) in enumerate(source)]
    rows.extend((clock(r['time_s']),None,lanes[r['actor']],r['status']) for r in row['clients'])
    rows.sort(key=lambda t: t[0])
    return rows, order


def bind(row,items):
    """Use only the common, complete prefix and check every distinct 50 ms cut.

    A single forward pass records the first time a binding was proven. Query
    snapshots for all lags at their exact common watermark, never after it.
    """
    lanes = dict(zip(ref.ACTORS,('x','y')))
    rows, order = journal(row,lanes)
    model = Correlator(tuple(lanes.values()))
    questions = defaultdict(list)
    for i in items:
        for lag in LAGS:
            end = max(0,i.cut_ns-lag*1_000_000)*SCALE
            questions[end].append((i.event,lag))
    ptr = 0
    answers = {}
    for end,qs in sorted(questions.items()):
        stop = ptr
        while stop < len(rows) and rows[stop][0] < end:
            stop += 1
        model.feed(end, rows[ptr:stop], complete=True)
        require(not model.invalid,'inconsistent prefix')
        ptr = stop
        for key in qs:
            view = model.get(order[key[0]])
            answers[key] = view.candidates[0] if view.reason == 'unique' else view.reason
    model.feed(rows[-1][0]+1 if rows[-1][0]>=model.end else model.end,rows[ptr:],
               complete=True,final=True)
    require(not model.invalid and len(answers)==len(items)*len(LAGS),'incomplete')
    for item in items:
        expected = lanes.get(item.role,'ambiguous')
        final = model.get(order[item.event])
        require((final.candidates[0] if final.reason == 'unique' else final.reason)==expected,
                'wrong final assignment')
        known = [answers[item.event,t] in lanes.values() for t in LAGS]
        require(known[0]==item.known_by_cut and known==sorted(known,reverse=True),
                'inconsistent observed prefixes')
        require(all(answers[item.event,t]==expected for t,v in zip(LAGS,known) if v),
                'contradictory premature assignment')
    return answers, {a.event:model.get(order[a.event]).evidence_at for a in items}


def windows(row, items, proof, ends, seq):
    """Best possible attribution with zero transport delay, not a latency measurement.

    A server record is NOT the start of an operation. For each resolved read
    use the registration of the return as an optimistic upper endpoint.
    """
    out = defaultdict(Counter)
    exhaustive = ref.compatibility(ref.direct(row),row['clients'])
    for a in items:
        start = clock(row['events'][a.event]['received_s'])
        who, stamp = exhaustive[a.event]
        found = proof[a.event]
        require(who==a.role and found==(clock(stamp) if stamp is not None else None),
                'first evidence differs')
        c = out[f'q{a.phase}_{a.role}']
        c['n'] += 1
        if found is None:
            c['unresolved'] += 1
            continue
        end = ends[a.event]
        cut = a.cut_ns*SCALE
        answer = seq[(a.cut_ns-s.START)//s.STEP][1]*SCALE
        require(start<=found and start<end and cut<=answer,'invalid ordering')
        c['proof_before'] += found<end
        c['proof_at'] += found==end
        c['proof_after'] += found>end
        c['return_by_cut'] += end<=cut
        c['return_after_cut_by_answer'] += cut<end<=answer
        c['return_after_answer'] += answer<end
        c['bound_at_cut_before_return'] += found<cut<end
        c['bound_and_answer_before_return'] += max(answer,found)<end
        for ms in (1,5,10,25,50):
            c['gap_gt_'+str(ms)+'ms'] += end-start>ms*1_000_000*SCALE
    return out


def key(e):
    return e['occurred_s'],e['method'],e['status'],e['bytes']


def cuts(row,events,items):
    # The monitor does not get the join key or role. Verify uniqueness before matching.
    by_event = {}
    for e in row['events']:
        if e['source']=='http':
            require(key(e) not in by_event,'ambiguous event projection')
            by_event[key(e)] = e['received_s']
    first = {}
    for e in events:
        if e['source']!='http':
            continue
        k = key(e)
        require(k in by_event and k not in first and e['received_s']>=by_event[k],
                'projection changed')
        j = bisect_right(s.bench.DENSE,e['received_s'])
        require(j==bisect_right(ref.CUTS,e['received_s']),'cutoff rounding')
        first[k] = j
    result = {}
    for item in items:
        j = first.get(key(row['events'][item.event]))
        result[item.event] = j if j is not None and j<len(ref.CUTS) else None
    return result


def returns_for(row,items):
    """A serial caller has exactly one next return after its own server record."""
    times = {actor:sorted(clock(c['time_s']) for c in row['clients'] if c['actor']==actor)
             for actor in ref.ACTORS}
    out = {}
    for item in items:
        if item.role not in ref.ACTORS:
            continue
        when = clock(row['events'][item.event]['received_s'])
        stamps = times[item.role]
        end = stamps[bisect_right(stamps,when)]
        require(item.returned_by_cut == (end<item.cut_ns*SCALE),'wrong end')
        out[item.event] = end
    require(len(set(out.values()))==len(out),'duplicated return')
    return out


def compare(stream,item,j,seq,stamps,phases,client_end):
    event = stream['events'][item.event]
    at = clock(event['received_s'])
    h = bisect_right(stamps,at)-1
    require(h>=0 and phases[h]==item.phase,'phase mismatch')
    if j is None:
        return None
    cut,end,call,off,q = seq[j]
    limit = min(s.r.HORIZON*SCALE,stamps[h+1]) if h+1<len(stamps) else s.r.HORIZON*SCALE
    require(at < cut*SCALE and cut==s.START+j*s.STEP and end>=cut,'noncausal time')
    stable = cut*SCALE <= limit
    valid = end*SCALE < limit and end <= cut+s.r.DUE
    before = client_end is not None and end*SCALE < client_end
    return dict(code=q, cut=cut, at_cut=stable, kept=valid, timely=valid and q==item.phase,
                no_longer_current=end*SCALE>=limit, before_return=before,
                timely_before_return=before and valid and q==item.phase,
                cut_before_return=client_end is not None and cut*SCALE<client_end)


def classify(items,matched,responses):
    out = {}
    for phase in (0,5):
        for role in (*ref.ACTORS,'ambiguous'):
            c=Counter()
            for item in items:
                if item.phase!=phase or item.role!=role:
                    continue
                c['n']+=1
                resp=responses[item.event]
                if resp is None:
                    c['no_cut']+=1
                    continue
                c['q'+str(resp['code'])]+=1
                for field in ('at_cut','kept','timely','no_longer_current','before_return',
                              'timely_before_return','cut_before_return'):
                    c[field]+=resp[field]
            out[f'q{phase}_{role}']=c
        c=Counter()
        for a,b in matched[phase]:
            x,y=responses[a.event],responses[b.event]
            c['pairs']+=1
            if x is None or y is None:
                c['missing']+=1
                continue
            c['both_kept']+=x['kept'] and y['kept']
            c['both_timely']+=x['timely'] and y['timely']
            c['same_code']+=x['code']==y['code']
            c['same_known']+=x['code']==y['code']!=6
            c['both_raw']+=x['code']==phase and y['code']==5
            c['either_unsure']+=6 in (x['code'],y['code'])
            c['q0_q5']+=x['code']==0 and y['code']==5
            c['q5_q5']+=x['code']==5 and y['code']==5
            c['separate_cuts']+=x['cut']!=y['cut']
            c['before_both_returns']+=x['before_return'] and y['before_return']
            c['before_one_return']+=x['before_return'] or y['before_return']
            c['stable']+=x['at_cut'] and y['at_cut']
            c['codes_'+str(x['code'])+str(y['code'])]+=1
        out[f'pair{phase}5']=c
    return out


def evaluate(root,mode):
    totals = defaultdict(lambda:defaultdict(Counter))
    bindings = defaultdict(Counter)
    timing = defaultdict(Counter)
    refs = {tag:s.r.s.records(root,tag) for tag in ('r05','r06')}
    seen=set()
    source = s.base.inputs if mode=='clean' else s.inputs
    for i,(row,events,log,times,pins,_,_) in enumerate(source(root,mode)):
        tag='r05' if i<36 else 'r06'
        uid = row['run_id']
        require((tag,uid) not in seen and uid in refs[tag],'stream')
        seen.add((tag,uid))
        sequences = {m:s.old.replay(log,times,m,(pins or {}).get(m),selector=s.select)
                     for m in METHODS}
        _,ts,phases,_ = refs[tag][uid]
        stamps = [v*SCALE for v in ts]
        items = [a for a in ref.reads(row) if a.phase in (0,5)]
        matched={q:ref.pairs(items,q,5) for q in (0,5)}
        ends = returns_for(row,items)
        received = cuts(row,events,items)
        if mode=='clean':
            require(all(received[x.event] == (x.cut_ns-s.START)//s.STEP for x in items),
                    'original cut changed')
            evidence, proof = bind(row,items)
            for name,c in windows(row,items,proof,ends,sequences['agree']).items():
                timing[tag+'_'+name].update(c)
            for lag in LAGS:
                b = bindings[tag+'_'+str(lag)]
                for x in items:
                    k = f'q{x.phase}_'
                    b[k+'n']+=1
                    result=evidence[x.event,lag]
                    b[k+('unique' if result in ('x','y') else result)]+=1
                    b[k+'already_returned']+=x.returned_by_cut
                    b[k+'bound_and_returned']+=x.returned_by_cut and result in ('x','y')
                for phase,pp in matched.items():
                    b[f'pair{phase}5_known']+=sum(all(evidence[x.event,lag] in ('x','y') for x in pair)
                                                 for pair in pp)
        for method,seq in sequences.items():
            responses={a.event:compare(row,a,received[a.event],seq,stamps,phases,ends.get(a.event))
                       for a in items}
            for k,c in classify(items,matched,responses).items():
                totals[tag+'_'+method][k].update(c)
    require(len(seen)==252,'population')
    return dict(results={k:dict(v) for k,v in totals.items()},bindings=dict(bindings),
                windows=dict(timing))


if __name__=='__main__':
    folder,*flags=sys.argv[1:]
    result={mode:evaluate(Path(folder),mode) for mode in SCENES}
    s.stats.write('read108_result',result,flags)
    for mode,c in result.items():
        print(mode,[c['results']['r06_'+m]['pair05']['both_timely'] for m in METHODS])
