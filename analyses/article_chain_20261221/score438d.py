"""Score with the same paired deadlines, measured at the service owner."""
from collections import defaultdict
import json
from pathlib import Path
from capture438 import METHODS, MODES, require
from score438 import score, quantiles

HERE = Path(__file__).resolve().parent


def costs(rows,pairs):
    by_method = {}
    for method in METHODS:
        selected = [(s,a,d,b) for m,s,a,d,b in rows if m==method]
        require(len(selected)==16*pairs)
        setup,ack,to_read,before = zip(*selected)
        require(method=='preview' or not any(before))
        require(method in METHODS[2:] or not any(setup))
        require(min(setup)>=0 and min(ack)>=0)
        by_method[method] = dict(n=len(selected),catalog=quantiles(setup),
                                 client_ack=quantiles(ack),client_ack_to_read=quantiles(to_read),
                                 preview_before_client=sum(before))
    return by_method


def summary(values):
    return dict(n=len(values),percentiles_ns=quantiles(values),sum_ns=sum(values),
                slower=sum(x>0 for x in values),tied=values.count(0),
                faster=sum(x<0 for x in values))


def paired(rows,mode):
    # Compare offsets from the first transfer, within the same pair/side,
    # route condition and loss pattern. No pairing across independent series.
    shifts = defaultdict(list)
    for _,_,block in rows:
        for i,j,case,sides in block:
            for side in sides:
                for cell,group in enumerate(side[mode]):
                    for comp,ctrl in ((2,0),(2,1),(3,0),(3,1),(1,0),(3,2)):
                        x,y = group[comp],group[ctrl]
                        read = x[0][0]+x[1] - (y[0][0]+y[1])
                        elapsed = x[3]-y[3]
                        key = METHODS[comp]+'-'+METHODS[ctrl]
                        for tag in ('all','source' if cell%2 else 'copy'):
                            shifts[key,tag,'read'].append(read)
                            shifts[key,tag,'elapsed'].append(elapsed)
    return {'/'.join(key):summary(values) for key,values in shifts.items()}


def evaluate(rows,timing):
    prior = json.loads((HERE/'results438.json').read_bytes())['results']
    cost = json.loads((HERE/'results438c.json').read_bytes())['groups']['all']
    report = score(rows)
    report['cost_ns'] = timing
    report['control_medians_ns'] = {
        '438c':{arm:{key:cost[field][arm]['quantiles'][1]
                     for key,field in [('read','read'),('elapsed','body')]}
                for arm in ('ordinary','split')}}
    for k,mode in enumerate(MODES):
        s = report['results'][mode]
        s['paired_overhead'] = paired(rows,k)
        for series,branch in (('438',prior[mode]),('438d',s)):
            clocks = branch['timing_ns']
            report['control_medians_ns'][series+'/'+mode] = {
                m:{f:clocks[m][f][1] for f in ('read','elapsed')} for m in METHODS[:2]}
        # In 438 confirmation was received at the client. Here the owner itself
        # consumes the admission. The client acknowledgement is costed separately.
        for bucket in s['timing_ns'].values():
            for old,new in (('ack_to_read','admission_to_read'),
                            ('ack_to_answer','admission_to_answer')):
                if old in bucket:
                    bucket[new] = bucket.pop(old)
        for m in METHODS[2:]:
            for counters in s[m]['calls'].values():
                counters['admission_before_read'] = counters.pop('ack_before_read')
                counters['admission_tie'] = counters.pop('ack_tie')
    return report
