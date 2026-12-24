"""Independent replay of the saved 98 calls and two reference clocks.

Read only the historical r05 test and r06. Neither model code nor score98
is imported. The second sample shares the deadline of the original request.

first counts the first 200 ms grid point t with q(t-) = 5 after a change
from 4. late counts only correct labels with a missed deadline, phase
boundary or horizon. in_time_wrong and in_time_unknown apply that same
timing filter to mistakes and uncertain answers. first_still5 requires
the same uninterrupted interval on receipt. use5 covers all receipts
with q(receipt) = 5. Routine runs are the explicit scenario-zero runs.
"""
from collections import Counter
from decimal import Decimal
import hashlib
import json
from pathlib import Path
import sys
import tarfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from audit91 import DUE, HORIZON, PROFILES, check, read, FILE, DIGEST
from audit95 import FIELDS, GATES, gate
from horizon94 import MODES

ARCHIVES = {
    'r05':('article2_r05_20261031T203231Z.tar.gz',
           'bd095c4a9902eda6640983aefee5cfc4b9cadc57e87b62472d3b68c9ad4f99e2'),
    'r06':(FILE,DIGEST),
}
METHODS = ['recurrence','volume','constant','onset']
RULES = ('instant','volume','constant','selective95','selective_volume','selective_constant')
DETAIL = ('transitions first hit wrong unknown late as4 as0 in_time_wrong in_time_unknown '
          'first_still5 first_still5_as4 first_still5_as0 use5 use5_as4 use5_as0 '
          'routine_runs alert_runs routine_requests alerts routine_receipts use_alerts use_alert_runs').split()


def records(folder, name):
    file,digest = ARCHIVES[name]
    source = folder/file
    check(hashlib.sha256(source.read_bytes()).hexdigest()==digest)
    out = {}
    with tarfile.open(source) as arc:
        for member in arc:
            if not (member.isfile() and '/runs/' in member.name and member.name.endswith('.json')):
                continue
            row = json.load(arc.extractfile(member))
            if name=='r05' and row['split']!='test':
                continue
            uid = row['run_id']
            profile = row['profile'] if name=='r06' else 'test'
            check(uid not in out and (profile in PROFILES if name=='r06' else profile=='test'))
            ts,qs = [],[]
            for ref in row['truth']:
                if not qs or qs[-1]!=ref['state']:
                    ts.append(Decimal(str(ref['time_s']))*1_000_000_000)
                    qs.append(ref['state'])
            out[uid] = (profile,ts,qs,row['scenario']==0)
    check(len(out)==(216 if name=='r06' else 36))
    return out


def table():
    return {m:[Counter(dict.fromkeys(FIELDS,0)) for _ in range(6)] for m in RULES}


def detail():
    return {m:Counter(dict.fromkeys(DETAIL,0)) for m in RULES}


def count(cells, stats, log, ts, qs, routine):
    """Advance the request and receipt pointers separately through each run."""
    check(len(log)==477 and len(ts)==len(qs)>0 and ts[0]<200_000_000)
    check(list(ts)==sorted(set(ts)) and all(type(q) is int and q in range(6) for q in qs))
    check(not routine or set(qs)=={0})
    last_request = -1
    end = opened = received = 0
    pending = []
    alerted,delivered = set(),set()
    transitions = sum(qs[j-1]==4 and q==5 and ts[j]<HORIZON for j,q in enumerate(qs) if j)
    for i,row in enumerate(log):
        check(len(row)>=5)
        lag = row[0]
        codes = row[1:4]
        onset = row[4]
        check(type(lag) is int and lag>0)
        check(all(type(q) is int and q in range(7) for q in row[1:5]))
        cut = (4+i)*50_000_000
        # The worker processes every message, even between scored requests.
        end = max(cut,end)+lag
        if i%4==0:
            anchor = cut
            while opened+1<len(ts) and ts[opened+1]<anchor:
                opened += 1
            q = qs[opened]
            first = q==5 and opened>0 and qs[opened-1]==4 and last_request!=opened
            last_request = opened
            answers = list(enumerate(codes))
            for j,call in enumerate(codes):
                if call!=6 and call==onset:
                    answers.append((j+3,call))
                elif i==476:
                    # No later exchange before record end. This is still a request.
                    answers.append((j+3,6))
                else:
                    pending.append(j)
        elif pending:
            check(i%4==1)
            answers = [(j+3,codes[j]) for j in pending]
            pending.clear()
        else:
            continue
        while received+1<len(ts) and ts[received+1]<=end:
            received += 1
        inside = end < HORIZON
        timely = end <= anchor+DUE
        stable = inside and opened==received and timely
        for index,call in answers:
            name = RULES[index]
            c = cells[name][q]
            d = stats[name]
            mark = 'unknown' if call==6 else 'wrong' if call!=q else 'hit' if stable else 'late'
            c['n'] += 1
            if mark!='late':
                c[mark] += 1
            if first:
                d['first'] += 1
                d[mark] += 1
                d['as4'] += call==4
                d['as0'] += call==0
                d['in_time_wrong'] += stable and mark=='wrong'
                d['in_time_unknown'] += stable and mark=='unknown'
            if routine:
                d['routine_requests'] += 1
                if call not in (0,6):
                    d['alerts'] += 1
                    alerted.add(name)
                    if inside:
                        d['use_alerts'] += 1
                        delivered.add(name)
                d['routine_receipts'] += inside
            if not inside:
                continue
            actual = qs[received]
            use = cells[name][actual]
            use['use_n'] += 1
            use['use_hit'] += call==actual and timely
            use['use_wrong'] += call not in (actual,6)
            use['use_unknown'] += call==6
            if actual==5:
                d['use5'] += 1
                d['use5_as4'] += call==4
                d['use5_as0'] += call==0
                if first and received==opened:
                    d['first_still5'] += 1
                    d['first_still5_as4'] += call==4
                    d['first_still5_as0'] += call==0
    check(not pending)
    for m in RULES:
        stats[m]['transitions'] += transitions
        stats[m]['routine_runs'] += int(routine)
        stats[m]['alert_runs'] += int(m in alerted)
        stats[m]['use_alert_runs'] += int(m in delivered)


def verify(mode, tables, saved):
    totals = {m:Counter(dict.fromkeys(FIELDS+GATES,0)) for m in RULES}
    for p,cells in tables.items():
        for m in RULES:
            expected = saved[p][m]
            check(len(expected)==6)
            for q,row in enumerate(cells[m]):
                for k in FIELDS:
                    value = expected[q][k]
                    if type(value) is not int or row[k]!=value:
                        raise ValueError((mode,p,m,q,k,'recount',row[k],'saved',value))
                cut,use = gate(row,''),gate(row,'use_')
                totals[m].update(row)
                totals[m].update(pass_cut=int(cut),pass_use=int(use),pass_both=int(cut and use))
    return totals


def analyze(mode, archives):
    trace = read(mode+'98_trace')
    saved = read(mode+'98_result')
    digest = hashlib.sha256((HERE/(mode+'98_trace.json')).read_bytes().replace(b'\r\n',b'\n')).hexdigest()
    check(trace['mode']==saved['mode']==mode and trace['methods']==METHODS and len(trace['runs'])==252
          and digest==saved['trace'] and saved['selection']==trace['selection'])
    result = dict(trace=digest)
    for part,rows in archives.items():
        test = part=='r05'
        profiles = ('test',) if test else PROFILES
        logs = dict(trace['runs'][:36] if test else trace['runs'][36:])
        check(set(logs)==set(rows))
        counters = {p:table() for p in profiles}
        stats = {p:detail() for p in profiles}
        for uid,(p,ts,qs,routine) in rows.items():
            count(counters[p],stats[p],logs[uid],ts,qs,routine)
        ref = {'test':saved['r05_by_phase']} if test else saved['profiles']
        totals = verify(mode,counters,ref)
        pooled = detail()
        for m in RULES:
            check(totals[m]['n']==len(rows)*120)
            for p in profiles:
                d = stats[p][m]
                check(d['first']==sum(d[k] for k in ('hit','wrong','unknown','late'))<=d['transitions'])
                check(d['use5']==counters[p][m][5]['use_n'])
                pooled[m].update(d)
            if not test:
                check(pooled[m]['alert_runs']==saved['alert_runs'][m])
        result[part] = dict(totals=totals,profiles=stats,pooled=pooled)
    return result


def run(folder):
    archives = {name:records(folder,name) for name in ARCHIVES}
    return {mode:analyze(mode,archives) for mode in MODES}


if __name__=='__main__':
    root,*flags = sys.argv[1:]
    check(flags in ([],['--write']))
    report = run(Path(root))
    if flags:
        with (HERE/'audit98_result.json').open('x',encoding='utf8',newline='\n') as f:
            json.dump(report,f,sort_keys=True,indent=1)
            f.write('\n')
    else:
        check(report==read('audit98_result'))
    for mode,row in report.items():
        print(mode,{m:r['pass_both'] for m,r in row['r06']['totals'].items()})
    print('Both criteria at both times out of 108',
          {m:sum(r['r06']['totals'][m]['pass_both'] for r in report.values()) for m in RULES})
