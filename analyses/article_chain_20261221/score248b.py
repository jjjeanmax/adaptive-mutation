"""Cross-check early binding with the unchanged and paired 248 inputs."""
from collections import Counter, defaultdict
import json
import random
import sys
import live248b as trial
import score248 as s
from live248b import x,m,check,HERE

OUT = HERE/'score248b.json'


def ordered(*t):
    return all(a<b for a,b in zip(t,t[1:]))


def verify_row(row,mode,doc,truth,baseline):
    start,read,computed,use,finish = (row[k] for k in ('start','read','computed','use','finish'))
    before = row['pre']
    check(0<before<=start<=read<=computed<=use<=finish and row['output']==[185,555])
    check(len(row['stamps'])==3)
    for created,receipt,end in row['stamps']:
        check(0<created<=receipt<=before and end==created+x.TTL)
    if mode=='control':
        check(row['reply'] is None and not row['valid'])
        return
    cut,value,issued,received,at,decision,done = row['reply']
    check(start<=cut<=issued<=received<=read and computed<=at<=done<=use)
    docs = tuple(m.Observation(orig[0],*stamp,orig[4]) for orig,stamp in
                 zip(doc,row['stamps'],strict=True))
    key = docs[0].key
    value,decision = m.Answer(*value),m.Answer(*decision)
    if mode=='direct':
        check(value==m.estimate(key,start,cut,*docs,teaching=True))
    else:
        latest = max(d.received for d in docs)
        expected = m.estimate(key,latest,before,*docs,teaching=True)
        check(expected.until>0)
        check(value==(expected if before<start<cut<expected.until else m.EMPTY))
    consumed = value if ordered(start,cut,issued,received,at,value.until) else m.EMPTY
    check(decision==consumed)
    check(row['valid'] is bool(ordered(at,done,use,decision.until) and decision.agreement))
    correct = value.compatible==truth
    timely = correct and row['valid'] and use<finish and use-start<m.MAX_AGE
    counters = Counter(n=1,correct=int(correct),excluded=int(not value.compatible&truth),
        applied=int(row['valid']),timely=int(timely),
        fits_receipt=int(timely and received-start<baseline),
        fits_check=int(timely and done-start<baseline),
        fits_use=int(timely and use-start<baseline),
        fits_pre_receipt=int(timely and received-before<baseline),
        fits_pre_check=int(timely and done-before<baseline),
        fits_pre_use=int(timely and use-before<baseline),
        tied_start=int(cut==start),tied_cut=int(cut==issued),
        tied_receipt=int(issued==received),tied_check=int(at==done),tied_use=int(done==use),
        tied_end=int(use==finish))
    times = dict(pre=start-before,receipt=received-start,check=done-start,
                 use=use-start,total_to_use=use-before,total=finish-before,
                 spare=baseline-(done-before))
    return counters,times


def faults(ledger,doc,truth,report):
    check(len(ledger)==4)
    for i,rec in enumerate(ledger):
        original,last,actual,value,result,review,marks = s.freeze(rec)
        check(last-original==(0,6,12,1)[i])
        check(actual==x.PLANS[x.PLANS.index(doc[1][4])^int(i==1)])
        start,cut,issued,received,at = marks
        check(start<=cut<=issued<=received<=at)
        v,r,w = m.Answer(*value),m.Answer(*result),m.Answer(*review)
        check(v.compatible in (truth,63))
        valid = ordered(*marks,v.until) and v.compatible==truth
        check(r==(v if valid and i==0 else m.EMPTY))
        check(w==(v if valid and i!=1 else m.EMPTY))
        report[('intact','replace','restore','elsewhere')[i]].update(
            n=1,chronology=int(valid),generation=int(r.compatible==truth),
            equality=int(w.compatible==truth),wrong=int(r.compatible not in (63,truth)))


def audit(data,probe=False):
    check(data['pins']==trial.pins() and data['corporate'] is data['acceptance'] is None)
    old = x.read(x.RECORDS)
    originals = x.read(x.OWNER)
    check(originals['forecasts']==x.digest(x.RECORDS))
    counts = defaultdict(Counter)
    rates = defaultdict(lambda:defaultdict(list))
    generations = defaultdict(Counter)
    comparisons = defaultdict(Counter)
    pairs = defaultdict(list)
    orders = Counter()
    rng = random.Random(248021)
    size = 24 if probe else 960
    check(len(data['rows'])==size)
    previous = 0
    for j,(r,archive,office,spec,ledger) in enumerate(zip(data['rows'],old['rows'][:size],
            originals['rows'][:size],list(x.design())[:size],data['faults'],strict=True)):
        check(r['index']==j and r['order']==rng.sample(trial.MODES,3))
        key,group,rank,pair,plan,h,n,_ = spec
        k,_,grant = s.freeze(office)
        doc = s.freeze(archive['contract'])
        check(k==key==doc[0][0]==doc[1][0]==doc[2][0] and grant==doc[2][4])
        check(archive['n']==n and archive['history']==h)
        truth = s.class_of(pair[plan],grant)
        check(archive['measured']['reply'][1][4]==truth)
        arms = r['arms']
        check(set(arms)==set(trial.MODES))
        for mode in r['order']:
            a = arms[mode]
            check(previous<=a['pre'])
            previous = a['finish']
        base = arms['control']
        limit = base['use']-base['start']
        keyn = str(n)
        orders[keyn+'/'+''.join(k[0] for k in r['order'])]+=1
        segment = f'{h}/{n}/q{truth.bit_length()-1}'
        results = {}
        for mode in trial.MODES:
            a = arms[mode]
            result = verify_row(a,mode,doc,truth,limit)
            if mode=='control':
                rates['control/'+keyn]['use'].append(limit)
                continue
            tally,times = result
            results[mode]=tally
            for cell in ('all',keyn,segment,f'h{h}',keyn+'/q'+str(truth.bit_length()-1),
                         keyn+'/position'+str(r['order'].index(mode))):
                counts[mode+'/'+cell].update(tally)
            times['extra'] = times['total']-(base['finish']-base['pre'])
            for name,val in times.items():
                rates[mode+'/'+keyn][name].append(val)
        for tag in ('timely','fits_check','fits_pre_check','fits_use','fits_pre_use'):
            delta = results['prepared'][tag]-results['direct'][tag]
            comparisons[keyn+'/'+tag].update(n=1,gain=int(delta>0),loss=int(delta<0))
        pairs[(pair,h,n,grant)].append((truth,results))
        faults(ledger,doc,truth,generations)
    joint = defaultdict(Counter)
    if not probe:
        check(len(pairs)==480)
        for (_,h,n,_),rows in pairs.items():
            (a,left),(b,right) = rows
            if a==b:
                continue
            kind = ''.join(str(v.bit_length()-1) for v in sorted((a,b)))
            for mode in ('direct','prepared'):
                for segment in ('all',kind,f'{h}/{n}/{kind}'):
                    out = joint[mode+'/'+segment]
                    out['n']+=1
                    for tag in ('correct','timely','fits_check','fits_pre_check','fits_use','fits_pre_use'):
                        out[tag]+=left[mode][tag]*right[mode][tag]
    return dict(n=size,counts=counts,orders=orders,pairs=joint,comparisons=comparisons,
                generations=generations,corporate=None,acceptance=None,
                nanoseconds={k:{field:s.distribution(t) for field,t in group.items()}
                             for k,group in rates.items()})


def run(write):
    check(json.loads(trial.LOCK.read_bytes())==trial.pins())
    d = audit(x.read(trial.OUT))
    d['records'] = x.digest(trial.OUT)
    d['lock'] = x.digest(trial.LOCK)
    if write:
        with OUT.open('xb') as f:
            f.write(x.pack(d))
    check(OUT.read_bytes()==x.pack(d))
    print(x.digest(OUT))


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--write']))
    run(bool(sys.argv[1:]))
