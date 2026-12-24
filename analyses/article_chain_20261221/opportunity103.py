"""Post-hoc diagnostics of agree on the archived r06 observations and 102 clocks.

From this directory run python -B opportunity103.py ARCHIVE_FOLDER to verify.
Add --write only for exclusive creation of opportunity103_result.json.
The six perturbations and four grid offsets reuse the same 216 records.
An event in the reference interval may be routine. Membership is available
only to the retrospective audit, never to the prefix selector. Only aggregate
counts leave this script. No new model, calibration or independent test.
"""
from bisect import bisect_left, bisect_right
from collections import Counter
from decimal import Decimal
from hashlib import sha256
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from measure102 import CONDITIONS, check_reference, data, streams, pack, sha
from score99 import read, require, write
from pair102 import choose

NS = 1_000_000_000
STEP = 50_000_000
LIMIT = 250_000_000
HORIZON = 24*NS
THRESHOLD = 10_000  # 0.01 in millionths, selected after inspecting these data.
SIGNALS = ('request_p5','last_p5','last_one_minus_p4','last_age_ms')
AVAILABILITY = ('starts_after_prefix','no_event','during_wait','by_request')


def ns(value):
    return Decimal(str(value))*NS


def auc(positive,negative):
    """Count wins and ties for every positive-negative pair, higher is riskier."""
    ordered = sorted(negative)
    require(positive and ordered,'empty ranking class')
    pairs = len(positive)*len(ordered)
    wins = ties = 0
    for v in positive:
        n = bisect_left(ordered,v)
        wins += n
        ties += bisect_right(ordered,v)-n
    return dict(pairs=pairs,wins=wins,ties=ties,numerator=2*wins+ties,denominator=2*pairs)


def availability(first,cut,seen,max_at_cut,max_at_seen):
    """Prefixes exclude events with receipt exactly at their right boundary."""
    if first>=seen:
        return 'starts_after_prefix'
    if max_at_seen<first:
        return 'no_event'
    return 'by_request' if max_at_cut>=first else 'during_wait'


def prefixes(events,grid):
    # Reproduce slices(events, DENSE) including the original float grid.
    latest = -1
    j = 0
    out = []
    for end in grid:
        while j<len(events) and events[j]['received_s']<end:
            e = events[j]
            require(e['occurred_s']<=e['received_s'] and
                    (not j or events[j-1]['received_s']<=e['received_s']),'unordered receipt')
            latest = max(latest,ns(e['occurred_s']))
            j += 1
        age = round((end-events[j-1]['received_s'])*1000) if j else -1
        out.append((latest,age,j))
    return out


def present_at_return(events,start,first,end):
    for j in range(start,len(events)):
        if ns(events[j]['received_s'])>=end:
            break
        if ns(events[j]['occurred_s'])>=first:
            return True
    return False


def replay(log,times,pin):
    checked,delivered = [],[]
    free = 0
    require(len(log)==len(times)==477,'incomplete run')
    for j,(parsed,verified,total) in enumerate(times):
        require(0<parsed<=verified<=total,'timing order')
        start = max((j+4)*STEP,free)
        free = start+total
        checked.append(start+verified)
        delivered.append(free)
    raw = []
    for i in range(len(log)):
        k,q = choose(log,i,'agree')
        cut = (i+4)*STEP
        require(i<=k<=i+2 and q in range(7),'bad decision')
        raw.append([k,q,6 if k==len(log)-1 or checked[k]>cut+LIMIT else q])
        yield i,k,q,cut,delivered[k]
    require(sha256(pack(raw)).hexdigest()==pin,'different from measured decisions')


def outcomes(ts,qs,cut,end,q):
    # The request uses the left limit, delivery uses the right-continuous state.
    i = bisect_left(ts,cut)-1
    require(i>=0 and cut<=end,'invalid request')
    stop = min(ts[i+1],HORIZON) if i+1<len(ts) else HORIZON
    timely = end<=cut+LIMIT
    def mark(truth,on_time):
        if q==6:
            return 'unknown'
        if q!=truth:
            return 'wrong'
        return 'hit' if on_time else 'late'
    before = mark(qs[i],timely and end<stop)
    if end>=HORIZON:
        return before,None,None,None
    k = bisect_right(ts,end)-1
    return before,'use_'+mark(qs[k],timely),qs[k],ts[k]


def signals(rows):
    # Compare q4 answers when q5 was true with q4 answers when q4 was true.
    # An unavailable request score (-1) is ranked below every measured score.
    errors = [x for q,x in rows if q==5]
    correct = [x for q,x in rows if q==4]
    out = dict(errors=len(errors),correct=len(correct))
    for j,name in enumerate(SIGNALS):
        bad = [x[j] for x in errors]
        good = [x[j] for x in correct]
        item = auc(bad,good)
        if j<2:
            item.update(missing_errors=bad.count(-1),missing_correct=good.count(-1),
                        errors_flagged=sum(x>=THRESHOLD for x in bad),
                        correct_flagged=sum(x>=THRESHOLD for x in good))
            if -1 in bad or -1 in good:
                item['available_only'] = auc([x for x in bad if x>=0],[x for x in good if x>=0])
        out[name] = item
    return out


def observations(log,events,raw,pin,record,groups,ranks):
    ts,qs = [],[]
    for entry in record['truth']:
        if not qs or qs[-1]!=entry['state']:
            qs.append(entry['state'])
            ts.append(ns(entry['time_s']))
    require(ts==sorted(set(ts)) and all(q in range(6) for q in qs),'bad reference intervals')
    prefix = prefixes(events,[(j+4)*.05 for j in range(len(log))])
    for i,k,q,cut,end in replay(log,raw,pin):
        grid = i%4
        c = groups[grid]
        before,after,actual,first = outcomes(ts,qs,cut,end,q)
        c[before] += 1
        c['deadline'] += end>cut+LIMIT
        c['at_deadline'] += end==cut+LIMIT
        if after is None:
            continue
        c[after] += 1
        latest,age,n = prefix[k]
        seen = (k+4)*STEP
        if actual==5:
            c['q5_'+after] += 1
            if after=='use_wrong':
                c['q5_as_'+str(q)] += 1
                kind = availability(first,cut,seen,prefix[i][0],latest)
                queued = latest<first and present_at_return(events,n,first,end)
                for key in (('errors','as4') if q==4 else ('errors',)):
                    c[key+'_'+kind] += 1
                    c[key+'_new_event_before_return'] += queued
        if q==4 and actual in (4,5):
            require(log[k][21]>=0 and age>=0,'q4 without observations')
            vector = log[i][22],log[k][22],1_000_000-log[k][21],age
            ranks[grid].append((actual,vector))


def report(c,rows):
    c = c.copy()
    for key in ('at_deadline','deadline','use_late','q5_use_late'):
        c.setdefault(key,0)
    for i in range(5):
        c.setdefault('q5_as_'+str(i),0)
    for prefix,total in (('errors',c['q5_use_wrong']),('as4',c['q5_as_4'])):
        for key in AVAILABILITY+('new_event_before_return',):
            c.setdefault(prefix+'_'+key,0)
        require(sum(c[prefix+'_'+key] for key in AVAILABILITY)==total,'availability balance')
    require(sum(c['q5_as_'+str(q)] for q in range(5))==c['q5_use_wrong'],'confusion balance')
    ranked = signals(rows)
    require(ranked['errors']==c['q5_as_4'],'ranking denominator')
    return dict(counts=dict(c),q4_answers=ranked)


def run(root):
    # Keep the original iteration order and RNG resets. Only r06 is scored.
    archive = data(root)
    expected = read('measured102_result')
    groups = [Counter() for _ in range(4)]
    ranks = [[] for _ in range(4)]
    traces = {}
    for mode in CONDITIONS:
        inputs,prior = check_reference(mode)
        trace = read(mode+'102_clock')
        digest = sha(HERE/(mode+'102_clock.json'))
        require(len(inputs)==252 and trace['prior']==prior and trace['condition']==mode and
                digest==expected['details'][mode]['trace'],'trace mismatch')
        traces[mode] = dict(inputs=prior,clock=digest)
        seen = set()
        for j,((run,_,ev),(uid,log),(other,raw,pins)) in enumerate(zip(
                streams(archive,mode),inputs,trace['runs'],strict=True)):
            if j<36:
                continue
            require(uid==other==run['run_id'] and uid not in seen,'record mismatch')
            seen.add(uid)
            observations(log,ev,raw,pins['agree'],run,groups,ranks)
        require(len(seen)==216,'r06 coverage')
    base = expected['totals']['agree']['views']['raw']['grids']
    for counts,frozen in zip(groups,base,strict=True):
        for label in ('hit','wrong','late','unknown'):
            for prefix in ('','use_'):
                require(counts[prefix+label]==frozen[prefix+label],'score mismatch')
        require(counts['deadline']==frozen['deadline'] and
                counts['q5_as_4']==frozen['use_5_as_4'],'deadline or substitution mismatch')
    return dict(post_hoc=True,method='agree',threshold_millionths=THRESHOLD,traces=traces,
                by_offset_ms={str(i*50):report(groups[i],ranks[i]) for i in range(4)},
                pooled_repeated=report(sum(groups,Counter()),sum(ranks,[])))


if __name__=='__main__':
    folder,*args = sys.argv[1:]
    result = run(Path(folder))
    write('opportunity103_result',result,args)
    print('q5 classified as q4',result['by_offset_ms']['0']['counts']['q5_as_4'],
          result['pooled_repeated']['counts']['q5_as_4'])
