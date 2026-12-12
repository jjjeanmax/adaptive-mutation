"""Reproduce the two deployed decisions, physical receipt, caller truth, and study endpoints."""
import argparse
from collections import Counter, defaultdict
from datetime import datetime
import gzip
import hashlib
import json
import math
from pathlib import Path
import random
import statistics

from workflow_queue_admission_fit.fit import examples
from workflow_queue_admission_fit.model import Sensor, Session as Fitted
from workflow_queue_admission.method import Session as Rule
from .design import BLACKOUT, CODES, MS, PERIOD, POSITIVE, SEED, TICKS, schedule


HERE = Path(__file__).resolve().parent
LAB = HERE.parent


def must(ok, why):
    if not ok:
        raise ValueError(why)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def upper_bound(errors, count, alpha):
    if errors == 0:
        return 1-alpha**(1/count)
    if errors == count:
        return 1.
    low, high = 0., 1.
    for _ in range(80):
        middle = (low+high)/2
        cumulative = sum(math.comb(count,k)*middle**k*(1-middle)**(count-k) for k in range(errors+1))
        if cumulative>alpha:
            low=middle
        else:
            high=middle
    return high


def stats(items):
    return {'n':len(items), 'median_ns':statistics.median(items) if items else None,
            'p95_ns':sorted(items)[math.ceil(.95*len(items))-1] if items else None,
            'max_ns':max(items, default=None)}


def stratum(ns):
    return 'ordinary' if ns<=BLACKOUT[0] else 'silence' if ns<=BLACKOUT[1] else 'restored'


def training_support():
    support = {code:set() for code in CODES}
    old_roster = set()
    files = sorted((LAB/'workflow_queue_admission_fit/measured').glob('*/*.json.gz'))
    must(len(files)==48,'four previous cohorts required')
    for path in files:
        with gzip.open(path,'rt',encoding='utf-8') as f:
            old = json.load(f)
        old_roster.update(old['sid'])
        if path.parent.name=='TRAIN':
            for actor,tick,code,x,label,neg in examples(old):
                support[code].add(tuple(x))
    return support, old_roster


def verify_source(g):
    history = {0:{}}
    starts = {}
    previous = {}
    stamp_prev = -1
    for stamp,rev,items in g['physical_revisions']:
        must(rev==len(history) and stamp>=stamp_prev,'physical revision or time order')
        current = {token:(code,depth) for code,token,depth in items}
        must(len(items)==len(current) and current!=previous,'invalid physical revision')
        for token,(code,depth) in current.items():
            if token not in previous:
                must(token not in starts,'reused token')
                starts[token]=[g['sid'],g['epoch'],code,token,depth,stamp,rev]
            else:
                must(previous[token][0]==code and previous[token][1]>=depth>0,'wrong depth progression')
        history[rev],previous,stamp_prev=current,current,stamp
    must(not previous,'service ended before its work')
    for src,ing,rev,items in g['source_reads']:
        must(src<=ing and stratum(src)!='silence','unexpected source publication')
        must({token:(code,depth) for code,token,depth,birth in items}==history[rev],'census not physical')
        must(all(birth==starts[token] and birth[5]<=src for _,token,_,birth in items),'wrong admission')
    return len(starts)


def score(qpc=False):
    registration = HERE/('qpc-capture-registration.json' if qpc else 'registration.json')
    measured = HERE/('measured_qpc' if qpc else 'measured')
    reg = json.loads(registration.read_bytes())
    reg_sha = digest(registration)
    reg_time = datetime.fromisoformat(reg['registered_utc']).timestamp()
    for file,h in reg['files'].items():
        must(digest(LAB/file)==h,'registration mismatch: '+file)
    frozen = json.loads((LAB/'workflow_queue_admission_fit/frozen.json').read_bytes())
    support,prior_sessions = training_support()
    if qpc:
        for path in sorted((HERE/'measured').glob('g*.json.gz')):
            with gzip.open(path,'rt',encoding='utf-8') as f:
                prior_sessions.add(json.load(f)['sid'])
        must(len(prior_sessions)==192,'prior component manifests incomplete')
    cm, cohorts, overlap, paired = (defaultdict(Counter) for _ in range(4))
    unique_features = defaultdict(set)
    lag = defaultdict(list)
    episode_counts, episode_grid, episode_delivery = defaultdict(Counter), defaultdict(list), defaultdict(list)
    pins, all_sids, all_epochs, os_names = {},set(),set(),set()
    order=list(range(96))
    random.Random(SEED+1).shuffle(order)
    before=reg_time*1e9
    total_calls=0
    for i in order:
        path=measured/f'g{i:02d}.json.gz'
        pins[path.name]=digest(path)
        with gzip.open(path,'rt',encoding='utf-8') as f:
            data=json.load(f)
        if qpc:
            att=data['timing']['clock_attestations']
            must({x['role'] for x in att}=={'caller','receiver','service'} and
                 len({x['boot_domain_sha256'] for x in att})==1 and
                 all(x['implementation']=='QueryPerformanceCounter()' and x['nominal_resolution_s']<=1e-6 for x in att),
                 'inconsistent independent process clocks')
        start,end=data['utc_bracket_ns']
        must(before<=start<end and data['group']==i and data['registered_sha256']==reg_sha,'unregistered component')
        before=end
        sid,epoch=data['sid'],data['epoch']
        must(sid not in prior_sessions|all_sids and epoch not in all_epochs,'duplicate SID or epoch')
        all_sids.add(sid)
        all_epochs.add(epoch)
        os_names.add((data['os'],data['python']))
        calls=data['calls']
        plan=Counter((k,c,len(pages),tag) for k,jobs in enumerate(schedule(i)) for _,c,pages,tag in jobs)
        must(plan==Counter(tuple(row[:4]) for row in calls),'incomplete caller roster')
        must(all(0<lo<=inner<=end0<=end1 for lane,c,n,tag,lo,inner,end0,end1 in calls),'caller bracket')
        total_calls+=len(calls)
        must(verify_source(data)==len(calls),'incorrect physical admission count')
        records={}; any_point=defaultdict(bool)
        for arrived,mode,t,emit,row in data['external']:
            must((mode,t) not in records and mode in ('fit','rule') and t<=emit<=arrived,'bad physical output')
            records[mode,t]=(arrived,row)
            lag[mode].append(arrived-t)
        must(len(records)==2*TICKS,'missing physical responses')
        models={'fit':Fitted(sid,epoch,frozen), 'rule':Rule(sid,epoch)}
        sensor=Sensor(sid,epoch)
        idx=0
        for k in range(1,TICKS+1):
            t=k*PERIOD
            while idx<len(data['source_reads']) and data['source_reads'][idx][1]<t:
                src,ing,rev,items=data['source_reads'][idx]
                for m in [*models.values(),sensor]:
                    must(m.receive(sid,epoch,rev,src,ing,items)=='queued','invalid registered input')
                idx+=1
            vectors=sensor.features(t)
            for mode,m in models.items():
                physical=records[mode,t][1]
                replay=m.decide(t)
                must(physical['point']==replay['point'] and physical['basis']==replay['basis'],'replay mismatch')
                if mode=='fit':
                    must(all(abs(physical['probability'][c]-replay['probability'][c])<1e-12 for c in CODES),'score replay')
            for c in CODES:
                x=tuple(vectors[c])
                unique_features[c].add(x)
                overlap[c]['in_train' if x in support[c] else 'outside_train']+=1
                targets=[row for row in calls if row[1]==c and row[2]==3]
                y=(1 if any(row[5]<=t<row[6] for row in targets) else
                   None if any(row[4]<=t<row[7] for row in targets) else 0)
                a,b=(records[m,t][1]['point'][c] for m in ('fit','rule'))
                paired[c]['agree' if a==b else 'disagree']+=1
                for mode,z in (('fit',a),('rule',b)):
                    any_point[mode,c]|=bool(z)
                    result='unknown' if y is None else ('TP' if y and z else 'TN' if not y and not z else 'FN' if y else 'FP')
                    strata=['all',stratum(t)]
                    if strata[-1]!='silence': strata.append('available')
                    for s in strata: cm[f'{mode}/{c}/{s}'][result]+=1
        for c in CODES:
            targets=[row for row in calls if row[1]==c and row[2]==3]
            must(bool(targets)==(i in POSITIVE),'positive assignment differs')
            for mode in models:
                tab=cohorts[f'{mode}/{c}']
                tab['positive_sessions' if targets else 'negative_sessions']+=1
                if not targets and any_point[mode,c]: tab['false_negative_session_alarm']+=1
            for _,_,_,tag,lo,inner,finish,outer in targets:
                label=('contained' if lo>BLACKOUT[0] and outer<=BLACKOUT[1] else
                       'spans_restore' if BLACKOUT[0]<lo<=BLACKOUT[1]<finish else
                       'ordinary' if outer<=BLACKOUT[0] else 'restored' if lo>BLACKOUT[1] else 'other')
                row=episode_counts[f'{c}/{label}']
                row['total']+=1
                row['assigned_'+tag]+=1
                eligible=[t for mode,t in records if mode=='fit' and inner<=t<finish]
                found=sorted(t for t in eligible if records['fit',t][1]['point'][c])
                row['known_active_ticks']+=len(eligible)
                row['no_grid_tick']+=int(not eligible)
                row['positive_on_any_tick']+=bool(found)
                row['positive_delivered_before_return']+=any(records['fit',t][0]<finish for t in found)
                if found:
                    episode_grid[f'{c}/{label}'].append(found[0]-inner)
                    episode_delivery[f'{c}/{label}'].append(min(records['fit',t][0] for t in found)-inner)
    must(len(all_sids)==96,'incomplete study')
    incidence={}
    for key,tab in cohorts.items():
        n,x=tab['negative_sessions'],tab['false_negative_session_alarm']
        incidence[key]={'false_alarms':x,'wholly_negative':n,'positive':tab['positive_sessions'],
                        'upper_95_one_code':upper_bound(x,n,.05),'upper_95_two_codes_bonferroni':upper_bound(x,n,.025)}
    primary=all(cm[f'fit/{c}/available']['TP']>=9*cm[f'fit/{c}/available']['FN']
                and incidence['fit/'+c]['false_alarms']==0 for c in CODES) and len(lag['fit'])==96*TICKS
    return {'profile':reg['profile'],'registration_sha256':reg_sha,'input_sha256':pins,'environments':sorted(map(list,os_names)),
            'components':len(all_sids),'successful_calls':total_calls,'primary_criterion_met':primary,
            'receiver':{m:{**stats(times),'over_15ms':sum(d>PERIOD for d in times)} for m,times in lag.items()},
            'confusion':{k:{m:v[m] for m in ('TP','FN','FP','TN','unknown')} for k,v in cm.items()},
            'session_false_alarm':incidence,'paired_points':dict(paired),
            'support':{c:{**overlap[c],'distinct':len(unique_features[c]),'distinct_in_train':len(unique_features[c]&support[c]),
                          'distinct_train':len(support[c])} for c in CODES},
            'episodes':{k:{**v,'first_original_tick_delay_if_detected':stats(episode_grid[k]),
                           'first_received_delay_if_detected':stats(episode_delivery[k])} for k,v in episode_counts.items()}}


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--save',action='store_true')
    parser.add_argument('--qpc',action='store_true')
    args=parser.parse_args()
    result=score(args.qpc)
    dest=HERE/('measured_qpc' if args.qpc else 'measured')/'result.json'
    if args.save:
        with dest.open('x',encoding='utf-8',newline='\n') as f:
            json.dump(result,f,indent=2,sort_keys=True,allow_nan=False)
            f.write('\n')
    else:
        must(result==json.loads(dest.read_bytes()),'stored report differs')
    print(json.dumps({k:v for k,v in result.items() if k not in ('input_sha256','confusion')},sort_keys=True))
