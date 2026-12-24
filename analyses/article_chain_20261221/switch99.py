"""Post hoc timing audit of the slower r06 profile, using only saved decisions.

The reference at a request or model cut is its left limit. At a receipt the
new interval includes its start. "Early" means [start, start + 200 ms).
Previous request refers to the preceding 200 ms grid point and its actual
reply. Previous sample refers to the unfiltered branch 50 ms before the
decision's model cut. These are different comparisons. No phase label is
used to select, advance, or suppress any recorded decision.

An as_5 count for true q4 is a premature assignment; the next5 subset
requires an actual subsequent transition inside the record. A new error
vs control requires both receipt times in the same q4 interval. The
control is selective95 on the same request; raw refers to the current
branch before a possible deferral. No method is granted extra time.
"""
from bisect import bisect_left, bisect_right
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from audit98 import DUE, HORIZON, METHODS, MODES, RULES, check, read, records

STEP = 50_000_000
PERIOD = 4*STEP
PROFILE = 'slower_agent'
SELECTORS = RULES[3:]
COMMON = ('n hit wrong unknown late first first_wrong as_0 as_1 as_2 as_3 as_4 as_5').split()
FIVE = ('from4 from4_wrong from4_first from4_first_wrong '
          'wrong_as_previous_phase wrong_immediate wrong_deferred '
          'wrong_at_request_same_interval wrong_at_sample_same_interval '
          'wrong_correct_at_request wrong_raw_unknown '
          'wrong_prev_request_available wrong_prev_request_same_label '
          'wrong_prev_request_same_interval wrong_prev_request_same_interval_wrong '
          'wrong_prev_request_same_interval_same_label '
          'wrong_prev_sample_available wrong_prev_sample_same_label '
          'wrong_prev_sample_same_interval wrong_prev_sample_same_interval_wrong '
          'wrong_prev_sample_same_interval_same_label').split()
FOUR = ('control_same_interval control_correct control_correct_now_wrong '
          'control_correct_now_unknown control_wrong_now_correct '
          'as_5_next5 as_5_next5_within_period as_5_previous4 '
          'as_5_instant4 as_5_instant_unknown as_5_instant_other_error '
          'as_5_vs_control_same_interval as_5_vs_control_correct '
          'as_5_vs_control_unknown as_5_vs_control_other_error').split()


def blank():
    return {m:{q:Counter(dict.fromkeys(COMMON+keys,0))
               for q,keys in [('q4',FOUR),('q5',FIVE)]} for m in SELECTORS}


def history(c,kind,k,call,prev):
    if prev is None:
        return
    j,old = prev
    key = 'wrong_prev_'+kind+'_'
    c[key+'available'] += 1
    c[key+'same_label'] += old==call
    if j==k:
        c[key+'same_interval'] += 1
        c[key+'same_interval_wrong'] += old not in (5,6)
        c[key+'same_interval_same_label'] += old==call


def count(out,log,ts,qs):
    check(len(log)==477 and len(ts)==len(qs)>0 and ts[0]<PERIOD)
    check(list(ts)==sorted(set(ts)) and all(type(q) is int and q in range(6) for q in qs))
    clock = []
    end = 0
    for i,row in enumerate(log):
        check(len(row)>=5 and type(row[0]) is int and row[0]>0)
        check(all(type(q) is int and q in range(7) for q in row[1:5]))
        end = max(PERIOD+i*STEP,end)+row[0]
        clock.append(end)
    previous = {}
    for i in range(0,len(log),4):
        request = PERIOD+i*STEP
        before = bisect_left(ts,request)-1
        control = None
        for col,m in enumerate(SELECTORS,1):
            raw = log[i][col]
            offset = int(raw==6 or raw!=log[i][4])
            j = i+offset
            if j>=len(log) or clock[j]>=HORIZON:
                continue
            call = log[j][col]
            at = clock[j]
            k = bisect_right(ts,at)-1
            q = qs[k]
            prev = previous.get(m)
            previous[m] = k,call
            if col==1:
                control = k,call
            if q not in (4,5):
                continue
            c = out[m]['q'+str(q)]
            wrong = call not in (q,6)
            early = k>0 and at-ts[k]<PERIOD
            c.update(n=1,hit=int(q==call and at<=request+DUE),wrong=int(wrong),
                     unknown=int(call==6),late=int(call==q and at>request+DUE),
                     first=int(early),first_wrong=int(early and wrong))
            if call!=6:
                c['as_'+str(call)] += 1
            if q==4 and control is not None and control[0]==k:
                c['control_same_interval'] += 1
                c['control_correct'] += control[1]==4
                c['control_correct_now_wrong'] += control[1]==4 and wrong
                c['control_correct_now_unknown'] += control[1]==4 and call==6
                c['control_wrong_now_correct'] += control[1] not in (4,6) and call==4
            if q==4 and call==5:
                # The next phase is checked only after classifying the saved answer.
                if k+1<len(ts) and ts[k+1]<HORIZON and qs[k+1]==5:
                    c['as_5_next5'] += 1
                    c['as_5_next5_within_period'] += ts[k+1]-at<=PERIOD
                c['as_5_previous4'] += prev==(k,4)
                if before==k:
                    c['as_5_instant4'] += raw==4
                    c['as_5_instant_unknown'] += raw==6
                    c['as_5_instant_other_error'] += raw not in (4,5,6)
                if control is not None and control[0]==k:
                    c['as_5_vs_control_same_interval'] += 1
                    c['as_5_vs_control_correct'] += control[1]==4
                    c['as_5_vs_control_unknown'] += control[1]==6
                    c['as_5_vs_control_other_error'] += control[1] not in (4,5,6)
            if q!=5:
                continue
            if k and qs[k-1]==4:
                c.update(from4=1,from4_wrong=int(wrong),from4_first=int(early),
                         from4_first_wrong=int(early and wrong))
            if not wrong:
                continue
            sample = bisect_left(ts,request+offset*STEP)-1
            c['wrong_as_previous_phase'] += k>0 and qs[k-1]==call
            c['wrong_immediate' if not offset else 'wrong_deferred'] += 1
            c['wrong_at_request_same_interval'] += before==k
            c['wrong_at_sample_same_interval'] += sample==k
            c['wrong_correct_at_request'] += qs[before]==call
            c['wrong_raw_unknown'] += raw==6
            history(c,'request',k,call,prev)
            previous_sample = (bisect_left(ts,request+(offset-1)*STEP)-1,log[j-1][col]) if j else None
            history(c,'sample',k,call,previous_sample)


def verify(cells,saved,ref):
    for m in SELECTORS:
        for q in (4,5):
            c = cells[m]['q'+str(q)]
            check(c['n']==c['hit']+c['wrong']+c['unknown']+c['late'])
            check(c['n']==c['unknown']+sum(c['as_'+str(i)] for i in range(6)))
            check(c['wrong']==sum(c['as_'+str(i)] for i in range(6) if i!=q))
            for key in ('n','hit','wrong','unknown','late','first','first_wrong','as_0'):
                check(c[key]==saved[m][q]['use_'+key])
        c = cells[m]['q5']
        check(c['wrong']==c['wrong_immediate']+c['wrong_deferred'])
        check(c['as_4']==saved[m][5]['use_as_4']==ref[m]['use5_as4'])
        check(c['n']==ref[m]['use5'] and c['as_0']==ref[m]['use5_as0'])


def run(folder):
    data = records(folder,'r06')
    chosen = {uid:(ts,qs) for uid,(p,ts,qs,_) in data.items() if p==PROFILE}
    check(len(chosen)==72)
    audit = read('audit98_result')
    pooled = blank()
    result = dict(profile=PROFILE,distinct_runs=len(chosen),modes={},pooled=pooled)
    def transitions(ts,qs):
        return sum(t<HORIZON and q==5 and i>0 and qs[i-1]==4
                   for i,(t,q) in enumerate(zip(ts,qs,strict=True)))
    changes = [transitions(ts,qs) for ts,qs in chosen.values()]
    result.update(transitions_4_to_5=sum(changes),runs_with_4_to_5=sum(n>0 for n in changes))
    for mode in MODES:
        trace = read(mode+'98_trace')
        saved = read(mode+'98_result')
        digest = sha256((HERE/(mode+'98_trace.json')).read_bytes().replace(b'\r\n',b'\n')).hexdigest()
        check(trace['mode']==saved['mode']==mode and trace['methods']==METHODS)
        check(digest==saved['trace']==audit[mode]['trace'] and len(trace['runs'])==252)
        logs = dict(trace['runs'][36:])
        check(set(logs)==set(data))
        cells = blank()
        for uid,(ts,qs) in chosen.items():
            count(cells,logs[uid],ts,qs)
        ref = audit[mode]['r06']['profiles'][PROFILE]
        verify(cells,saved['profiles'][PROFILE],ref)
        for m in SELECTORS:
            check(ref[m]['transitions']==sum(changes))
            for q,c in cells[m].items():
                pooled[m][q].update(c)
        result['modes'][mode] = dict(trace=digest,results=cells)
    return result


if __name__=='__main__':
    root,*flags = sys.argv[1:]
    check(flags in ([],['--write']))
    result = run(Path(root))
    if flags:
        with (HERE/'switch99_result.json').open('x',encoding='utf8',newline='\n') as f:
            json.dump(result,f,indent=1,sort_keys=True)
            f.write('\n')
    else:
        check(result==read('switch99_result'))
    for name,row in result['pooled'].items():
        print(name,{q:{k:v for k,v in c.items() if v} for q,c in row.items()})
