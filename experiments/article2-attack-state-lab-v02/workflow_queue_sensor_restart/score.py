"""Recompute source evidence, decisions, receipts and independent call-level ground truth."""
import argparse
from collections import Counter, defaultdict
import gzip
import hashlib
import json

from workflow_queue_admission.method import Session as Rule
from workflow_queue_admission_fit.model import Session as Fitted
from workflow_queue_transfer_review.score import must,stats
from .collect import HERE,LAB,pins
from .design import BOUNDS,CODES,MS,PERIOD,TICKS,assignment,order,schedule


def verify_sensor(g, low, high):
    history = {0:{}}
    births = {}
    previous = {}
    last = -1
    for stamp,rev,rows in g['physical_revisions']:
        must(stamp>=last and rev==len(history),'time/revision sequence')
        current={token:(code,depth) for code,token,depth in rows}
        must(len(current)==len(rows) and current!=previous,'invalid physical change')
        for token,(code,depth) in current.items():
            if token not in previous:
                must(token not in births,'token reused')
                births[token]=[g['sid'],g['epoch'],code,token,depth,stamp,rev]
        history[rev]=current
        last,previous=stamp,current
    must(len(births)==len(g['calls']) and not previous,'unfinished requests')
    life=g['lifecycle']
    if g['arm']=='sensor_restart':
        must([s for s,_ in life]==['stopped','new_sensor'] and low<life[0][1]<=high<life[1][1],'observer lifecycle')
    else:
        must(not life,'unexpected sensor loss')
    missing=0
    for src,ing,rev,items in g['source_reads']:
        must(src<=ing and not low<src<=high,'invalid published timestamp')
        must({token:(code,d) for code,token,d,p in items}==history[rev],'wrong service census')
        for code,token,depth,proof in items:
            birth=births[token]
            # At the first observation of a new instance, the inventory is left-censored.
            lost=bool(life and src>=life[1][1] and birth[5]<=life[1][1])
            expected=None if lost else birth
            must(proof==expected,'admission absent or reconstructed contrary to physical trace')
            missing+=int(proof is None)
    return missing


def score():
    measured=HERE/'measured'
    reg_sha=pins()
    model=json.loads((LAB/'workflow_queue_admission_fit/frozen.json').read_bytes())
    cm,ep,sessions=defaultdict(Counter),defaultdict(Counter),defaultdict(Counter)
    arrival_delays=defaultdict(list)
    episode_delays=defaultdict(list)
    rows_published=Counter()
    missed_receipts=Counter()
    components=Counter()
    archive_hashes={}
    identities,epochs,publications=set(),set(),set()
    prev_stop=0
    count_calls=0
    for i in order():
        path=measured/f'g{i:02d}.json.gz'
        archive_hashes[path.name]=hashlib.sha256(path.read_bytes()).hexdigest()
        with gzip.open(path,'rt',encoding='utf-8') as file:
            g=json.load(file)
        profile,block,arm=assignment(i); low,high=(x*MS for x in BOUNDS[profile])
        prefix=f'{profile}/{arm}'
        sid,epoch=g['sid'],g['epoch']
        must((g['profile'],g['block'],g['arm'])==(profile,block,arm) and g['group']==i and
             sid not in identities and epoch not in epochs and g['registration_sha256']==reg_sha,'incorrect assignment')
        open_ns,close_ns=g['utc_bracket_ns'];must(prev_stop<=open_ns<close_ns,'invalid acquisition order')
        prev_stop=close_ns
        att=g['clocks']
        must({c['role'] for c in att}=={'caller','receiver','service'} and
             len({c['boot_domain_sha256'] for c in att})==1 and
             all('QueryPerformanceCounter' in c['implementation'] and c['nominal_resolution_s']<=1e-6 for c in att),'clocks')
        identities.add(sid);epochs.add(epoch);publications.add(g['publication_commit']);components[prefix]+=1
        missed_receipts[prefix]+=verify_sensor(g,low,high)
        roster=Counter((k,c,len(pages),tag) for k,l in enumerate(schedule(i)) for _,c,pages,tag in l)
        calls=g['calls'];count_calls+=len(calls)
        must(roster==Counter(tuple(r[:4]) for r in calls) and
             all(0<lo<=inner<=finish<=hi for _,_,_,_,lo,inner,finish,hi in calls),'client roster')
        models={'fit':Fitted(sid,epoch,model),'rule':Rule(sid,epoch)}
        receiver={}
        for arrived,m,t,emit,row in g['external']:
            must(m in models and t<=emit<=arrived and (m,t) not in receiver,'unmatched delivery')
            receiver[m,t]=(arrived,row)
            arrival_delays[prefix+'/'+m].append(arrived-t)
        must(len(receiver)==2*TICKS,'missing receiver row')
        k=0
        for tick in range(PERIOD,(TICKS+1)*PERIOD,PERIOD):
            while k<len(g['source_reads']) and g['source_reads'][k][1]<tick:
                src,ing,rev,items=g['source_reads'][k]
                for estimator in models.values():
                    must(estimator.receive(sid,epoch,rev,src,ing,items)=='queued','invalid accepted census')
                k+=1
            period='before' if tick<=low else 'outage' if tick<=high else 'after'
            for m,estimator in models.items():
                actual=receiver[m,tick][1]; replay=estimator.decide(tick)
                must(actual['point']==replay['point'] and actual['basis']==replay['basis'],'binary replay failed')
                if m=='fit':
                    must(all(abs(actual['probability'][c]-replay['probability'][c])<1e-12 for c in CODES),'probability replay failed')
                rows_published[prefix+'/'+m]+=1
                for c in CODES:
                    targets=[r for r in calls if r[1]==c and r[2]==3]
                    y=1 if any(r[5]<=tick<r[6] for r in targets) else None if any(r[4]<=tick<r[7] for r in targets) else 0
                    z=actual['point'][c]; result='unknown' if y is None else ('TP' if z and y else 'FP' if z else 'FN' if y else 'TN')
                    for phase in ('all',period):
                        cm[f'{prefix}/{m}/{c}/{phase}'][result]+=1
        for m in models:
            for c in CODES:
                key=f'{prefix}/{m}/{c}'
                targets=[r for r in calls if r[1]==c and r[2]==3]
                if not targets:
                    sessions[key]['negative']+=1
                    sessions[key]['any_false_alarm']+=int(any(r['point'][c] for (mode,t),(arr,r) in receiver.items() if mode==m))
                for _,_,_,tag,lo,inner,finish,hi in targets:
                    actual='inside' if low<lo<=hi<=high else 'cross' if low<lo<=high<finish else 'ordinary' if hi<=low else 'restored' if lo>high else 'other'
                    # Preserve every call even if scheduling moves it to a different stratum.
                    name=f'{key}/{actual}';ep[name]['assigned_'+tag]+=1
                    ep[name]['calls']+=1
                    eligible=[(t,arr,r) for (mode,t),(arr,r) in receiver.items() if mode==m and inner<=t<finish]
                    positives=[arr for t,arr,r in eligible if r['point'][c]]
                    ep[name]['known_active_ticks']+=len(eligible)
                    ep[name]['on_any_tick']+=bool(positives)
                    timely=[arr for arr in positives if arr<finish]
                    ep[name]['detected_before_return']+=bool(timely)
                    if positives: episode_delays[name].append(min(positives)-inner)
    must(len(publications)==1 and len(identities)==48,'incomplete acquisition')
    return {'registration_sha256':reg_sha,'publication_commit':next(iter(publications)),'archive_sha256':archive_hashes,
            'components':components,'calls':count_calls,'missing_receipt_items':missed_receipts,
            'confusion':{k:{m:v[m] for m in ('TP','FN','FP','TN','unknown')} for k,v in cm.items()},
            'episodes':{k:{**v,'first_received_delay_ns_if_detected':stats(episode_delays[k])} for k,v in ep.items()},
            'negative_sessions':dict(sessions),'delivered_pairs':rows_published,
            'receiving_delay':{k:{**stats(v),'over_15ms':sum(x>PERIOD for x in v)} for k,v in arrival_delays.items()}}


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--save',action='store_true')
    args=parser.parse_args()
    out=score()
    path=HERE/'measured'/'result.json'
    if args.save:
        with path.open('x',encoding='utf-8',newline='\n') as f:
            json.dump(out,f,sort_keys=True,indent=2,allow_nan=False);f.write('\n')
    else:
        must(out==json.loads(path.read_bytes()),'stored summary differs')
    print(json.dumps({k:out[k] for k in ('components','calls','missing_receipt_items','delivered_pairs')}))
