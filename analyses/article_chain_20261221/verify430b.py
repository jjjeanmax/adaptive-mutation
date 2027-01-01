"""Verify published counts and accounting. No capture, SQL, threads or timings."""
from collections import Counter
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
CASES = ('base','repeat','dual','early','late','cancel','late_cancel','missing_grant',
         'missing_receipt','outage','stale','stale_only','changed','current','continuation','split')
MODES = ('free','held')
RULES = ('packet','local','owner','simple','joined','after429')


def check(ok):
    if not ok:
        raise ValueError('inconsistent aggregate')


def load(number):
    read = lambda name: json.loads((HERE/name).read_text(encoding='utf8'))
    doc = read('results'+number+'.json')
    seal = read('seal'+number+'.json')
    check(doc['seal']==seal and seal['blocks']==384 and seal['repeats']==24)
    check(len(doc['by_block'])==24 and len(bytes.fromhex(seal['observations']))==32)
    return doc


def logical(case, held, original):
    # Each worker's binary result inferred from the plan, without SQL or production code.
    initial = original if case not in ('early','stale','stale_only') else not original
    has_cells = (initial or case in ('split','continuation')) and case!='cancel'
    has_task = case not in ('changed','current')
    overlap = has_cells and has_task and not (case=='continuation' and original)
    if case in ('changed','current','cancel'):
        used = False
    elif case=='split':
        used = True
    elif case in ('early','stale','stale_only','continuation'):
        used = not original
    elif not held and case in ('late','late_cancel'):
        used = case=='late' and not original
    else:
        used = original
    packet = None if case in ('missing_grant','outage') else (
        original if case in ('stale','stale_only') else overlap)
    old = None if case in ('outage','stale_only') else overlap
    return used,dict(packet=packet,local=has_task,owner=has_cells,
                     simple=has_cells and has_task,joined=overlap,after429=old)


def static(case,held,rule):
    totals = Counter()
    for original in (True,False):
        used,answers = logical(case,held,original)
        answer = answers[rule]
        wrong = answer is not None and answer!=used
        totals.update(n=1,applied=int(used),dual=int(case=='dual' and used),
                      error=int(wrong),unknown=int(answer is None),correct=int(answer is used),
                      fp=int(wrong and not used),fn=int(wrong and used))
    return totals


def sum_rows(rows):
    return {k:sum(r.get(k,0) for r in rows) for k in set().union(*(r.keys() for r in rows))}


def timed(row, target):
    check(all(type(n) is int and n>=0 for n in row.values()))
    check(row['correct']+row['unknown']+row['error']==row['n'])
    check(row['error']==row['fp']+row['fn'])
    check(row['strict']<=row['timely']<=row['before']<=row['n'])
    check(row['timely']<=min(row['correct'],row['budget']))
    check(row['strict']<=row['read_strict']<=row['correct'])
    check(row['strict_error']<=row['read_strict_error']<=row['error'])
    check(row['before_start']<=row['before'])
    check(row['window']<=min(row['before'],row['budget']))
    check(0<=row['window']-row['strict']-row['strict_error']<=row['unknown'])
    check(row['gain']-row['loss']==target['strict']-row['strict'])
    check(row['gain']<=target['strict'] and row['loss']<=row['strict'])


def verify():
    doc,old = load('430b'),load('429b')
    blocks,counts,cost = doc['by_block'],doc['counts'],doc['cost']
    delta = {case:24*sum(logical(case,True,w)[0]!=logical(case,False,w)[0]
                         for w in (True,False)) for case in CASES}
    check(doc['changed']==delta)
    for arm in MODES:
        held = arm=='held'
        for rule in RULES:
            path = arm+'/'+rule
            per_case = []
            expected = Counter()
            for case in CASES:
                row = counts[path+'/'+case]
                projected = static(case,held,rule)
                expected.update(projected)
                check(all(row[k]==24*n for k,n in projected.items()))
                if path=='free/after429':
                    check(all(row[k]==old['counts']['joined/'+case][k] for k in projected))
                timed(row,counts[arm+'/joined/'+case])
                per_case.append(row)
            total = counts[path+'/all']
            check(sum_rows(per_case)==total==sum_rows([b[path] for b in blocks]))
            timed(total,counts[arm+'/joined/all'])
            for b in blocks:
                check(all(b[path][k]==n for k,n in expected.items()))
                timed(b[path],b[arm+'/joined'])
                if rule!='after429':
                    check(all(b[path][k]==b[arm+'/joined'][k] for k in
                              ('before','before_start','window','budget','issued_ns')))
        for mode in (arm,arm+'_control'):
            fees = cost[mode+'/all']
            check(sum_rows([cost[mode+'/'+c] for c in CASES])==fees==
                  sum_rows([b[mode+'/timing'] for b in blocks]))
            for case in CASES:
                row = cost[mode+'/'+case]
                check(row['n']==24 and row['updated_tasks']==counts[arm+'/joined/'+case]['applied'])
                check(0<=row['reserve_ns']<=row['applied_ns']<=row['total_ns'])
                check(row['timeout']<=24 and row.get('ack_timeout',0)<=row.get('request',0))
                check(row.get('request',0)==24*int(case in ('late','late_cancel')))
                check(row.get('delayed',0)==row.get('request',0)*held)
                for key,cell,label in (('transfer_missed','cells_old_owner','late'),
                                       ('written_after_cancel','cells_after_cancel','late_cancel')):
                    check(row.get(key,0)==24*int(held and case==label))
                    check(row.get(cell,0)==2*row.get(key,0))
            for b in blocks:
                row = b[mode+'/timing']
                check(row['n']==16 and row['request']==2 and row['delayed']==2*held)
                check(row['written_after_cancel']==row['transfer_missed']==int(held))
                check(row['updated_tasks']==b[arm+'/joined']['applied'])
    check(doc['veto'] is True and cost['held/all']['written_after_cancel']>0)
    for arm in MODES:
        for rival in ('after429','simple'):
            diff = [b[arm+'/joined']['strict']-b[arm+'/'+rival]['strict'] for b in blocks]
            print(arm,rival,'net',sum(diff),'blocks (+,=,-)',sum(x>0 for x in diff),
                  diff.count(0),sum(x<0 for x in diff))
    print('Reconciled',len(blocks),'blocks. Changed',sum(delta.values()),'veto',doc['veto'])


if __name__=='__main__':
    verify()
