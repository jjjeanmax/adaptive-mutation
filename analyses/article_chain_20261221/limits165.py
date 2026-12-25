"""What can removing one measured stage of 164B accomplish? No new timings."""
from collections import Counter, defaultdict
from itertools import groupby
from pathlib import Path
import sys

from prepare135 import check, save
from score157 import describe, reference, matching, chronology
from score164 import LIMIT, p
from score164b import measurements, TIME, capture

TICK = 100


def within(row, control, shift=0, *, room=False, error=0):
    """Shift all operator events equally. Compare with the UNCHANGED raw deadline.

    For the error check shift is the difference of two further stamp readings.
    Keep local differences intact. Bound a duration comparison by 6*error
    when subtracting the measured inference interval, 4*error otherwise.
    """
    start, sample, first, use = row[1], row[2], row[4], row[7]
    check(not (room and error) and error >= 0 and shift <= row[0])
    if room:
        sample = start + TICK
    extra = 2*error if shift else 0
    return (start + 2*error < sample and sample + 2*error < min(first, use)
            and sample - shift + 2*error + extra < LIMIT
            and sample - shift + 4*error + extra < control[7])


def external_room(raw):
    # Actual STMT and ROW are unobserved, but must lie within sqlite3_step.
    return raw[0] + TICK < min(raw[5], raw[7], LIMIT)


def project(row, raw, traced, costs, *, present):
    """All hypothetical times are for the existing mask, never an oracle label."""
    d, common_decode, common_begin, decode_time = costs
    check(0 <= d <= row[0] and 0 <= decode_time and all(x % TICK == 0 for x in costs))
    half = d // (2*TICK) * TICK
    overlap = min(d,decode_time)
    v = dict(measured=within(row,raw),
             measured_room=within(row,raw,room=True),
             overlap=within(row,raw,overlap),
             overlap_room=within(row,raw,overlap,room=True),
             half=within(row,raw,half),
             free=within(row,raw,d),
             free_room=within(row,raw,d,room=True),
             common_decode=within(row,raw,common_decode),
             common_decode_room=within(row,raw,common_decode,room=True),
             common_begin=within(row,raw,common_begin),
             common_begin_room=within(row,raw,common_begin,room=True),
             trace_sample=within(traced,raw),
             trace_room=within(traced,raw,room=True),
             raw_outer_room=external_room(raw),
             free_trace_deadline=within(row,traced,d))
    v['free_both'] = v['free'] and v['free_trace_deadline']
    for u in (50,100,1000):
        v['free_error_'+str(u)] = within(row,raw,d,error=u)
    check(v['measured'] <= v['half'] <= v['free'] <= v['free_room'])
    check(v['measured'] <= v['overlap'] <= v['free'])
    check(v['overlap'] <= v['overlap_room'] <= v['free_room'])
    for k in ('measured','common_decode','common_begin','trace_sample'):
        check(v[k] <= v[k.replace('_sample','')+'_room'])
    return {key: bool(present and ok) for key,ok in v.items()}


def groups(arms):
    """Positive shifts remove elapsed time, negative shifts add it."""
    raw, _, _, service = arms
    issued, decoded = service[0][:2]
    # One common shift for ALL members, preserving earlier siblings' costs.
    return (issued - decoded, issued - raw[0][1],
            service[1][0][0] - raw[1][0][0], decoded - service[0][4])


def observe(arms, order, stats, delays):
    costs = groups(arms)
    d = costs[0]
    raw, traced, _, service = arms
    strata = ('service_first' if order.index(3) < order.index(0) else 'raw_first',
              'slot_'+str(order.index(3)+1))
    delays['inference'].append(d)
    delays['decode_time'].append(costs[3])
    stats['inference_longer_than_decode'] += d > costs[3]
    delays['decode_gap'].append(service[0][1] - raw[0][1])
    delays['abs_decode_gap'].append(abs(delays['decode_gap'][-1]))
    for j,row in enumerate(service[1]):
        z, t = raw[1][j], traced[1][j]
        check(all(value % TICK == 0 for r in (z,t,row)
                  for value in r[:-2] if value is not None))
        stats['observations'] += 1
        stats['missing'] += 1 - row[11]
        stats['entry_tie'] += row[1] == row[2]
        stats['row_tie'] += row[2] == row[4]
        stats['free_control_tie'] += row[2]-d == z[7]
        stats['raw_interval_too_short'] += not external_room(z)
        delays['free_margin'].append(z[7] - (row[2]-d))
        delays['abs_trace_raw_use_gap'].append(abs(t[7]-z[7]))
        flags = project(row, z, t, costs, present=row[11])
        yield row[10], flags, (*strata, 'position_'+str(j+1))


def count(result, mask, q, flags):
    result['n'] += 1
    result['right'] += mask == 1<<q
    result['excluded'] += not mask & (1<<q)
    for k,ok in flags.items():
        result[k] += int(mask == 1<<q and ok)


def evaluate(root):
    chronology.provenance(root)
    tape = measurements()
    report = {}
    for i,run in enumerate(p.m.source(root)):
        refs = reference(run)
        tags = chronology.ordering(run,stats=Counter())
        check(len(tags)==len(refs))
        pairs = list(matching(refs,False))
        widths = [len(list(g)) for _,g in groupby(p.m.incoming(run),lambda r:r[0])]
        for n in capture.SIZES:
            idx,size,batches,expected = next(tape)
            check((idx,size)==(i,n) and len(expected)==len(refs)
                  and [len(a[0][1]) for _,a in batches]==widths)
            trial = report.setdefault(str(n),dict(
                clock=Counter(), delays_ns=defaultdict(list),
                counts=defaultdict(Counter), pairs=Counter(), order_effect=Counter()))
            trial['clock']['groups'] += len(batches)
            rows, by_order = [], defaultdict(Counter)
            for order,arms in batches:
                for mask,flags,strata in observe(arms,order,trial['clock'],trial['delays_ns']):
                    ref = refs[len(rows)]
                    q = ref[3]
                    alt = ref[4] if tags[len(rows)]=='before' else q
                    for k in ('all','q'+str(q),*strata):
                        count(trial['counts'][k],mask,q,flags)
                    count(trial['counts']['ordered'],mask,alt,flags)
                    count(by_order[strata[0]],mask,q,flags)
                    rows.append((mask == 1<<q,flags))
            check(len(rows)==len(refs))
            a,b = by_order['raw_first'],by_order['service_first']
            check(a['n']>0 and b['n']>0)
            for kind in ('measured','free','common_decode'):
                diff = a[kind]*b['n'] - b[kind]*a['n']
                trial['order_effect'][kind+'_raw_first_higher'] += diff > 0
                trial['order_effect'][kind+'_tied'] += diff == 0
            for _,left,right in pairs:
                (a,x),(b,y) = rows[left],rows[right]
                trial['pairs']['n'] += 1
                trial['pairs']['right'] += int(a and b)
                for k in x:
                    trial['pairs'][k] += int(a and b and x[k] and y[k])
    check(i==11 and next(tape,None) is None)
    for trial in report.values():
        a = trial['counts']['all']
        check(trial['clock']['groups']==5120 and a['n']==6088 and
              trial['clock']['missing']==0 and (a['right'],a['excluded'])==(5766,88)
              and trial['pairs']['n']==328 and trial['pairs']['right']==283)
        trial['delays_ns'] = {k:describe(v) for k,v in trial['delays_ns'].items()}
    return dict(times=TIME, seal=capture.SEAL, tick_ns=TICK, scenarios=report,
                new_measurements=False, corporate_validation=None)


if __name__=='__main__':
    save('limits165', evaluate(Path(sys.argv[1])), sys.argv[2:])
