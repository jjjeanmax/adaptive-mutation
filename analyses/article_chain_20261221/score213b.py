"""Audit final selection, actual accumulator inputs, timing and matched controls."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import live213b as x
import score211b as prior
from score211b import metrics
from live213b import check, digest, HERE, ALL, LIMIT, SIZE, ARMS, p, t, v, m

PIN = '910f0e56164d7422af8a5d6ae90552fb6cb2e591d78c3a2cb85e0fca9af08bb0'
CLOCKS = (*prior.TIMES,'selection_after_header','read_minus_control','selection_minus_first_read')


def parse(row,job,g):
    check(len(row)==42 and all(type(a) is int for a in row))
    result = {}
    for i,arm in enumerate(x.ORDERS[(job+g)%6]):
        block = row[i*14:i*14+14]
        dispatch,issued,sent,closed,began,made,ready,sampled,chosen,read,use,end,ok,taken = block
        check(0<=dispatch<=issued<=sent<=closed)
        check(0<=began<=made<=ready<=sampled<=chosen<=read<=use<=end)
        check(ok in (0,1) and taken==int(ok and sampled<LIMIT))
        check((not ok or issued<=sampled) and (not taken or chosen<LIMIT))
        if arm=='control':
            check(not ok and dispatch==closed)
        result[arm] = block
    return result


def success(b,control,common,mask,bit):
    chosen,read,taken = b[8],b[9],b[13]
    hit = bool(taken and mask==bit and chosen<read and chosen<LIMIT)
    return dict(correct=hit,strict=hit and chosen<control,common=hit and chosen<common,
                ordered=bool(taken and mask==bit))


def grade(rec,groups,job,forecast,refs,first,pairs):
    trace = t.unpack(rec['trace'])
    selected = defaultdict(list)
    windows = defaultdict(list)
    clocks = defaultdict(lambda:defaultdict(list))
    extra = defaultdict(lambda:defaultdict(Counter))
    changes = defaultdict(Counter)
    n = len(refs)
    check(n==len(forecast) and 0<len(trace)==len(groups))
    check(rec['emitted']=={arm:v.m.p.coded(forecast) for arm in ARMS[1:]})
    for g,((_,batch),row) in enumerate(zip(groups,trace,strict=True)):
        table = parse(row,job,g)
        ref = table['control']
        common = min(b[9] for b in table.values())
        for arm,b in table.items():
            dispatch,issued,sent,closed,began,made,ready,sampled,chosen,read,use,end,ok,taken = b
            durations = (*b[:12],end-ref[11],chosen-ref[9],chosen-ready,read-ref[9],chosen-common)
            for name,value in zip(CLOCKS,durations,strict=True):
                clocks[arm][name].append(value)
            for j,_,_ in batch:
                check(j==len(selected[arm]))
                used = forecast[j] if taken else ALL
                selected[arm].append(used)
                windows[arm].append((bool(taken),chosen<read and chosen<LIMIT,chosen<ref[9]))
        for j,_,_ in batch:
            bit = 1<<refs[j][3]
            tags = ('all',f'q{refs[j][3]}')
            scores = {}
            for arm in ARMS[1:]:
                b = table[arm]
                scores[arm] = success(b,ref[9],common,forecast[j],bit)
                for tag in tags:
                    extra[arm][tag].update(
                        ordered=int(scores[arm]['ordered']),
                        common=int(scores[arm]['common']),
                        tied_common=int(b[13] and b[8]==common and forecast[j]==bit),
                        available=b[12],tied=int(b[13] and b[8]==b[9]),
                        missing=int(not b[13]),issued_before_control=int(b[1]<ref[9]),
                        header_before_control=int(b[6]<ref[9]),
                        issued_correct_unavailable=int(not b[13] and forecast[j]==bit),
                        tied_correct=int(b[13] and b[8]==b[9] and forecast[j]==bit))
            for tag in tags:
                for k,old in scores['pipe'].items():
                    new = scores['shared'][k]
                    changes[tag][k+'_gain'] += int(new and not old)
                    changes[tag][k+'_loss'] += int(old and not new)
    check(set(rec['applied'])==set(rec['ledger'])==set(ARMS))
    for arm,values in selected.items():
        check(len(values)==n and v.m.p.coded(values)==rec['applied'][arm]
              and metrics.ledger(values,SIZE)==rec['ledger'][arm])
    results = {}
    for arm in ARMS[1:]:
        row = metrics.score(selected[arm],windows[arm],forecast,refs,first,pairs)
        for tag in extra[arm]:
            stats = row[tag]
            stats.update(extra[arm][tag])
            check(stats['issued_correct']==stats['correct']+stats['tied_correct']
                  +stats['issued_correct_unavailable'])
            check(stats['common']<=stats['strict']<=stats['correct']<=stats['ordered'])
            if tag.startswith('q'):
                stats.update(runs=1,pass_runs=metrics.meets(stats))
        results[arm] = dict(row)
    for tag in changes:
        for name in ('common','correct','strict','ordered'):
            check(results['shared'][tag][name]-results['pipe'][tag][name]==
                  changes[tag][name+'_gain']-changes[tag][name+'_loss'])
    return results,clocks,changes


def run(root):
    check(digest(HERE/'live213b.json')==PIN)
    doc = p.c.read('live213b')
    check(doc['pins']==x.pins())
    _,locked = m.load()
    summary = defaultdict(lambda:defaultdict(Counter))
    clocks = defaultdict(lambda:defaultdict(list))
    changes = defaultdict(lambda:defaultdict(Counter))
    runs = {}
    for i,rec in enumerate(m.ARCH.m.source(root)):
        groups = p.source(rec)[1]
        refs = metrics.old.prior.b.reference(rec)
        first = metrics.old.prior.b.firsts(rec,refs)
        pairs,_ = metrics.old.prior.b.groups(refs)
        for mode in v.MODES:
            key = f'r08b/{mode}/{i}/pair'
            forecast = metrics.old.unpack({'masks':locked[key][0]},len(refs))
            job = len(runs)
            rows,times,delta = grade(doc['records'].pop(key),groups,job,forecast,refs,first,pairs)
            runs[key] = dict(rows=rows,changes=delta)
            for arm,by_time in times.items():
                for label,samples in by_time.items():
                    clocks[mode+'/'+arm][label].extend(samples)
            for arm,r in rows.items():
                for tag,stats in r.items():
                    summary[mode+'/'+arm][tag].update(stats)
            for tag,stats in delta.items():
                changes[mode][tag].update(stats)
    check(len(runs)==24 and not doc['records'])
    for label,totals in summary.items():
        check(totals['all']['n']==m.COUNT and totals['first_q1']['n']==28
              and totals['pair_q4']['n']==20 and len(clocks[label]['end'])==5120)
        for q in range(6):
            row = totals['q'+str(q)]
            row.update(passes=metrics.meets(row),risk_ok=int(20*row['excluded']<=row['n']))
    candidate = all(
        all(summary[mode+'/shared']['all'][s]>summary[mode+'/pipe']['all'][s]
            for s in ('correct','common')) and
        summary[mode+'/shared']['all']['issued_correct_unavailable']<=
        summary[mode+'/pipe']['all']['issued_correct_unavailable'] and
        all(summary[mode+'/shared']['q'+str(q)]['risk_ok'] for q in range(6))
        for mode in v.MODES)
    times = {key:{k:metrics.old.summary(vv) for k,vv in by_time.items()}
             for key,by_time in clocks.items()}
    bounds = {}
    for mode in v.MODES:
        left,right = [summary[mode+'/'+arm]['all'] for arm in ARMS[1:]]
        bounds[mode] = {}
        for tag,ties in [('common','tied_common'),('correct','tied_correct')]:
            diff = right[tag]-left[tag]
            bounds[mode][tag] = [diff-left[ties],diff+right[ties]]
    return dict(capture=PIN,score=digest(Path(__file__)),summary=summary,runs=runs,
                clocks_ns=times,changes=changes,delta_bounds=bounds,candidate=candidate,
                real_incidents=None,protective_effect=None)


if __name__=='__main__':
    t.save('score213b',run(Path(sys.argv[1])),sys.argv[2:])
