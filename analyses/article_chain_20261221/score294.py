"""Only after a separate immutable capture. No inference or refitting here."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import capture294 as cap
from capture294 import ARMS, HERE, a, check, prior, unpack, verify_or_write

OUT = HERE/'scores294.json'
PROTOCOL = prior.protocol
DETAIL = ('clean','both_bursts/0')
FIELDS = ('n','correct','excluded','wrong','changed','added','on_edge','gained','positive',
          'positive_correct','first','first_correct','pairs','pairs_correct','q3_pairs',
          'q3_correct','q3_positive','full','passed','retained','all_six')
LOCK_PATH = HERE/'seal294.json'


def routine(data):
    summary = defaultdict(Counter)
    conditions = {}
    for key, packet in data.items():
        stats = defaultdict(Counter)
        for row in unpack(packet):
            for name,answer in zip(ARMS,row,strict=True):
                prior.record(stats[name],0,row[0],answer)
        conditions[key] = {k:[v['n'],v['correct'],v['excluded'],v['new_exclusions']]
                           for k,v in stats.items()}
        for name,x in stats.items():
            summary[name].update(x)
    return dict(total=summary,conditions=conditions,fields=['n','correct','excluded','added'])


def metadata(root):
    PROTOCOL.order.provenance(root)
    for rec in a.ARCH.m.source(root):
        refs = PROTOCOL.reference(rec)
        order = PROTOCOL.order.ordering(rec)
        pairs,first = PROTOCOL.groups(refs)
        yield refs,pairs,first,{v:PROTOCOL.phases(refs,order,v) for v in PROTOCOL.VIEWS}


def row_counts(answer,base,bit,edge,positive,first):
    ok = answer==bit
    missing = not (answer & bit)
    added = bool(base & bit) and missing
    return (1,ok,missing,not ok and answer.bit_count()==1,answer!=base,added,added and edge,
            ok and base!=bit,positive,positive and ok,first,first and ok)


def evaluate(inputs,records,mode,view):
    columns = {name:[Counter() for q in range(6)] for name in ARMS}
    output, runs = defaultdict(Counter),{}
    for i,((refs,pairs,first,phases),rows) in enumerate(zip(inputs,records,strict=True)):
        totals = {name:[Counter() for q in range(6)] for name in ARMS}
        for j,(r,q,row) in enumerate(zip(refs,phases[view],rows,strict=True)):
            bit,edge,positive = 1<<q, r[2]=='agent' and r[5], r[0]<r[1]
            for name,ans in zip(ARMS,row,strict=True):
                counts = row_counts(ans,row[0],bit,edge,positive,j in first)
                cell = totals[name][q]
                for field,value in zip(FIELDS,counts):
                    cell[field] += int(value)
        full = all(c['n'] for c in totals['base'])
        for name,six in totals.items():
            if full:
                passed = prior.passes(six)
                output[name].update(full=1,passed=passed,
                                    retained=int(passed>=prior.passes(totals['base'])))
                runs.setdefault(str(i),{})[name] = [passed,[[c['n'],c['correct'],c['excluded']]
                                                              for c in six]]
            for q,c in enumerate(six):
                columns[name][q].update(c)
                output[name].update(c)
        for q,l,h,_ in pairs:
            check(phases[view][l]==0 and phases[view][h]==q)
            possible = refs[l][0]<refs[l][1] and refs[h][0]<refs[h][1]
            for col,name in enumerate(ARMS):
                ok = rows[l][col]==1 and rows[h][col]==1<<q
                output[name].update(pairs=1,pairs_correct=int(ok),q3_pairs=int(q==3),
                                    q3_correct=int(ok and q==3),q3_positive=int(q==3 and possible))
    for name,six in columns.items():
        output[name]['all_six'] = prior.passes(six)
        t = output[name]
        check((t['n'],t['full'],t['pairs'],t['q3_pairs'])==(6088,4,524,3))
        check(t['changed']==t['gained']+t['wrong']-output['base']['wrong'])
        check(t['excluded']==output['base']['excluded']+t['added'])
    simple = {name:[v[k] for k in FIELDS] for name,v in output.items()}
    detailed = (dict(total=output,phases=columns,runs=runs) if mode in DETAIL else None)
    return simple,detailed


def score(root):
    seal = json.loads(LOCK_PATH.read_bytes())
    check(a.c.digest(cap.DEST)==seal['capture'])
    data = json.loads(cap.DEST.read_bytes())
    check(data['pins']==cap.pins() and tuple(data['arms'])==ARMS)
    controls = {k:routine(data[k]) for k in ('normal','parallel')}
    old = json.loads((HERE/'repeat293t.json').read_bytes())['summary']['287']
    compare = {name:controls['normal']['total'][name]==old[other]
               for name,other in [('base','prior'),('branch','refined'),('own','own_unique')]}
    inputs = list(metadata(root))
    results, details = {},{}
    for mode in cap.MODES:
        rows = [unpack(data['archive'].pop(f'{i}/{mode}')) for i in range(len(inputs))]
        for view in PROTOCOL.VIEWS:
            small,detail = evaluate(inputs,rows,mode,view)
            key = mode+'/'+view
            results[key] = small
            if detail:
                details[key] = detail
    check(not data['archive'])
    checks = {}
    for arm in ARMS:
        routine_ok = all(obj['total'][arm]['new_exclusions']==0 for obj in controls.values())
        for view in PROTOCOL.VIEWS:
            rows = {m:dict(zip(FIELDS,results[m+'/'+view][arm],strict=True)) for m in cap.MODES}
            gain = all(rows[m]['q3_correct']>details[m+'/'+view]['total']['base']['q3_correct']
                       for m in DETAIL)
            passed = sum(t['passed'] for t in rows.values())
            retained = sum(t['retained'] for t in rows.values())
            added = sum(t['added'] for t in rows.values())
            checks[arm+'/'+view] = dict(paired_gain=gain,routine=routine_ok,passed=passed,
                retained=retained,added=added,all_six_modes=sum(t['all_six'] for t in rows.values()),
                changed_modes=sum(t['changed']>0 for t in rows.values()),
                gate=(passed==196 and gain and routine_ok and added==0 and retained==196))
    return dict(controls=controls,comparison287=compare,summary=checks,fields=FIELDS,
                details=details,by_mode=results,archive=seal,delivery=None,corporate=None)


if __name__ == '__main__':
    check(sys.argv[2:] in ([],['--write']))
    print(verify_or_write(OUT,score(Path(sys.argv[1])),bool(sys.argv[2:])))
