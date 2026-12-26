"""Audit final selection, staged objects, timing and matched controls."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import live213 as x
import score211b as prior
from score211b import metrics
from live213 import check, digest, HERE, ALL, LIMIT, SIZE, ARMS, p, t, v, m

PIN = 'e229fe2cc7791a2659c0faeb8491f8f93d0f7ff5c71a965bf56dd44242463855'
CLOCKS = (*prior.TIMES,'selection_after_header','read_minus_control','selection_minus_first_read')


def parse(row,job,g):
    check(len(row)==45 and all(type(a) is int for a in row))
    result = {}
    for i,arm in enumerate(x.ORDERS[(job+g)%6]):
        block = row[i*15:i*15+15]
        dispatch,issued,sent,closed,began,made,ready,sampled,chosen,read,use,end,ok,taken,stage = block
        check(0<=dispatch<=issued<=sent<=closed)
        check(0<=began<=made<=ready<=sampled<=chosen<=read<=use<=end)
        check(ok in (0,1) and taken==int(ok and sampled<LIMIT))
        check((not ok or issued<=sampled) and (not taken or chosen<LIMIT))
        if arm=='parallel':
            check(issued<=stage and (not ok or stage<=sampled))
        else:
            check(stage==(chosen if taken else -1))
        if arm=='control':
            check(not ok and dispatch==closed)
        result[arm] = block
    return result


def success(b,control,common,mask,bit):
    chosen,read,taken,stage = b[8],b[9],b[13],b[14]
    hit = bool(taken and mask==bit and chosen<read and chosen<LIMIT)
    return dict(correct=hit,strict=hit and chosen<control,common=hit and chosen<common,
                staged=hit and 0<=stage<control)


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
            dispatch,issued,sent,closed,began,made,ready,sampled,chosen,read,use,end,ok,taken,stage = b
            durations = (*b[:12],end-ref[11],chosen-ref[9],chosen-ready,read-ref[9],chosen-common)
            for name,value in zip(CLOCKS,durations,strict=True):
                clocks[arm][name].append(value)
            if stage>=0:
                clocks[arm]['prepared'].append(stage)
            if arm=='parallel':
                clocks[arm]['stage_after_issue'].append(stage-issued)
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
                        staged_control=int(scores[arm]['staged']),
                        common=int(scores[arm]['common']),
                        prepared_before_header=int(0<=b[14]<b[6]),
                        available=b[12],tied=int(b[13] and b[8]==b[9]),
                        missing=int(not b[13]),issued_before_control=int(b[1]<ref[9]),
                        header_before_control=int(b[6]<ref[9]),
                        issued_correct_unavailable=int(not b[13] and forecast[j]==bit),
                        tied_correct=int(b[13] and b[8]==b[9] and forecast[j]==bit))
            for tag in tags:
                for k,old in scores['pipe'].items():
                    new = scores['parallel'][k]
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
            check(stats['common']<=stats['strict']<=stats['staged_control']<=stats['correct'])
            if tag.startswith('q'):
                stats.update(runs=1,pass_runs=metrics.meets(stats))
        results[arm] = dict(row)
    for tag in changes:
        for name in ('common','correct','strict'):
            check(results['parallel'][tag][name]-results['pipe'][tag][name]==
                  changes[tag][name+'_gain']-changes[tag][name+'_loss'])
    return results,clocks,changes


def previous(rows,groups,job):
    totals = Counter()
    for g,((_,batch),row) in enumerate(zip(groups,t.unpack(rows['trace']),strict=True)):
        table = prior.parse(row,job,g)
        for name,idx in [('issued',1),('sent',2),('ready',6),('chosen',8)]:
            if table['baseline'][idx]<table['control'][9]:
                totals[name] += len(batch)
    return totals


def run(root):
    check(digest(HERE/'live213.json')==PIN and digest(HERE/'live211b.json')==prior.PIN)
    doc = p.c.read('live213')
    check(doc['pins']==x.pins())
    earlier = p.c.read('live211b')
    _,locked = m.load()
    summary = defaultdict(lambda:defaultdict(Counter))
    clocks = defaultdict(lambda:defaultdict(list))
    changes = defaultdict(lambda:defaultdict(Counter))
    old = defaultdict(Counter)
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
            old[mode].update(previous(earlier['records'].pop(key),groups,job))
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
    check(len(runs)==24 and not doc['records'] and not earlier['records'])
    for label,totals in summary.items():
        check(totals['all']['n']==m.COUNT and totals['first_q1']['n']==28
              and totals['pair_q4']['n']==20 and len(clocks[label]['end'])==5120)
        for q in range(6):
            row = totals['q'+str(q)]
            row.update(passes=metrics.meets(row),risk_ok=int(20*row['excluded']<=row['n']))
    candidate = all(
        all(summary[mode+'/parallel']['all'][s]>summary[mode+'/pipe']['all'][s]
            for s in ('correct','common')) and
        all(summary[mode+'/parallel']['q'+str(q)]['risk_ok'] for q in range(6))
        for mode in v.MODES)
    times = {key:{k:metrics.old.summary(vv) for k,vv in by_time.items()}
             for key,by_time in clocks.items()}
    return dict(capture=PIN,score=digest(Path(__file__)),summary=summary,runs=runs,
                clocks_ns=times,changes=changes,prior211b=old,candidate=candidate,
                real_incidents=None,protective_effect=None)


if __name__=='__main__':
    t.save('score213',run(Path(sys.argv[1])),sys.argv[2:])
