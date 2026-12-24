"""Like-for-like archive classification. P1 has no compatible delivery clock."""
from bisect import bisect_left
from collections import Counter
import json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from audit91 import check, read, HERE, PROFILES, runs
from score96 import START, STEP, RULES, replies
from transition96 import macro

NAMES = ('P1','instant','duration','selective95')


def tally(cm, counts, q, previous, guesses, routine, change):
    check(len(guesses)==len(NAMES) and all(0<=v<=6 for v in guesses) and 0<=q<6)
    for name,guess in zip(NAMES,guesses,strict=True):
        cm[name][q][guess] += 1
        z = counts[name]
        z.update(n=1, correct=int(guess==q), unknown=int(guess==6), wrong=int(guess not in (q,6)),
                 gain=int(guess==q!=previous),loss=int(previous==q!=guess),routine=int(routine),
                 alarm=int(routine and guess not in (0,6)), undecided=int(routine and guess==6),
                 change=int(change), change_correct=int(change and guess==q),
                 change_unknown=int(change and guess==6), change_wrong=int(change and guess not in (q,6)))


def empty():
    return ({name:[[0]*7 for _ in range(6)] for name in NAMES},{m:Counter() for m in NAMES})


def summarize(root):
    from measure96 import data, sha
    records = runs(root)
    trace = read('clean96_trace')
    check(sha(HERE/'clean96_trace.json')==read('clean96_result')['trace'])
    ref = read('transition96')['clean']
    out = {p:empty() for p in PROFILES}
    by_group = {}
    seen = set()
    for r,(uid,log) in zip(data(root)[36:],trace['runs'][36:],strict=True):
        check(r['run_id']==uid and uid not in seen and len(log)==477)
        seen.add(uid)
        p,ts,qs = records[uid]
        group = by_group.setdefault((p,r['family']),Counter())
        prior = r['online']['methods']['P1-reaction']
        check(len(prior)==120)
        for k,row in enumerate(prior):
            i = k*4
            t = START+i*STEP
            check(row['window']==k and abs(row['end_s']-t*1e-9)<1e-10)
            j = bisect_left(ts,t)-1
            q = qs[j]
            old = row['prediction']
            check(old in range(-1,6))
            old = old if old!=-1 else 6
            answer = dict(zip(RULES,replies(log[i],log[i+1] if i+1<len(log) else None),strict=True))
            calls = [old]+[answer[m][1] for m in NAMES[1:]]
            tally(*out[p],q,old,calls,r['scenario']==0,j>0 and ts[j]>=t-START)
            for m,guess in zip(NAMES,calls,strict=True):
                group[m] += int(q==guess)
    check(seen==set(records))
    result = {}
    for p,(cm,counts) in out.items():
        comp = {}
        for m,c in counts.items():
            check(c['correct']==counts['P1']['correct']+c['gain']-c['loss'])
            check(c['correct']+c['unknown']+c['wrong']==c['n']==8640 and c['routine']==1440)
            if m!='P1':
                check(cm[m]==ref[p][m]['cut'])
            delta = [v[m]-v['P1'] for (profile,_),v in by_group.items() if p==profile]
            comp[m] = dict(c,macro_f1=macro(cm[m]),matrix=cm[m],
                           groups=len(delta),more=sum(d>0 for d in delta),less=sum(d<0 for d in delta),
                           same=delta.count(0))
        result[p] = comp
    return result


if __name__ == '__main__':
    root,*flags = sys.argv[1:]
    check(flags in ([],['--write']))
    result = summarize(Path(root))
    if flags:
        with (HERE/'baseline96.json').open('x',encoding='utf8',newline='\n') as f:
            json.dump(result,f,indent=1,sort_keys=True)
            f.write('\n')
    else:
        check(read('baseline96')==result)
    for p,methods in result.items():
        for m,r in methods.items():
            print(p,m,round(r['macro_f1'],6),*[r[k] for k in ('correct','wrong','unknown','alarm',
                'undecided','change','change_correct','gain','loss','more','less','same')])
