"""Scoring only, after the alert-level forecast hashes have been sealed."""
from bisect import bisect_right
from collections import defaultdict
from capture393d import KEY, LABELS, np, require
from phase_case_frontier457 import HOUR, WINDOWS, prior_index, target
from score393d import paired_interval

NAMES = ('constant','activity','profile','transition')
CUT = (0.05,0.50,0.95)


def known(cases):
    positives,unknown = defaultdict(list),defaultdict(list)
    for org,user,t,grade,shared in cases:
        if user is not None and (grade is None or grade==LABELS[0]):
            (unknown if grade is None else positives)[org,user].append(t)
    for groups in positives,unknown:
        for v in groups.values():
            v.sort()
    return positives,unknown


def stats(table, y, org):
    ids,inv = np.unique(org,return_inverse=True)
    total = np.bincount(inv)
    out,errors = {},{}
    for name,p in zip(NAMES,table.T,strict=True):
        bs = (p-y)**2
        by_org = np.bincount(inv,weights=bs)/total
        bucket = np.minimum((10*p).astype(int),9)
        count = np.bincount(bucket,minlength=10)
        values = np.bincount(bucket,weights=p,minlength=10)
        actual = np.bincount(bucket,weights=y,minlength=10)
        hits = [[int((p>=u).sum()),int(y[p>=u].sum())] for u in CUT]
        out[name] = dict(brier=float(bs.mean()),org_brier=float(by_org.mean()),
                         ece=float(np.abs(values-actual).sum()/len(p)),mean_p=float(p.mean()),
                         predictions_hits=hits,
                         calibration=[[int(a),float(b),int(c)] for a,b,c in zip(count,values,actual)])
        errors[name] = by_org
    for name in ('constant','activity','profile'):
        delta = errors['transition']-errors[name]
        out[name]['transition_minus_this'] = dict(mean=float(delta.mean()),ci=paired_interval(delta),
                                                  wins=int((delta < -1e-12).sum()),
                                                  losses=int((delta > 1e-12).sum()))
    return dict(n=len(y),positive=int(y.sum()),orgs=len(ids),methods=out)


def measure(points, probs, ends, cases):
    tp,unknown = known(cases)
    require(not unknown,'unexpected unknown grade')
    times = defaultdict(list)
    ids = defaultdict(list)
    for i,(org,user,t) in enumerate(points):
        u = times[org,user]
        require(not u or u[-1]<t,'duplicate second')
        u.append(t)
        ids[org,user].append(i)
    y = np.array([target(t,tp.get((org,user),())) for org,user,t in points])
    orgs = np.array([org for org,user,t in points])
    valid = np.array([t+HOUR<=ends[org] for org,user,t in points])
    alerts = dict(complete=stats(probs[valid],y[valid],orgs[valid]),
                  all_end_as_negative=stats(probs,y,orgs))
    counts = np.zeros((2,3,2+len(WINDOWS)),dtype=int)
    flags = np.zeros((2,3,len(NAMES),len(CUT)),dtype=int)
    prior = np.zeros((2,3,len(CUT)),dtype=int)
    intervals = [[],[],[]]
    for org,user,sec,grade,shared in cases:
        j = LABELS.index(grade)
        end = 1 if shared else 2
        counts[:end,j,0] += 1
        if user is None:
            continue
        counts[:end,j,1] += 1
        stamps = times.get((org,user),())
        k = prior_index(stamps,sec,None)
        if k is None:
            continue
        delta = sec-stamps[k]
        require(delta>0,'nonpositive lead')
        for w,h in enumerate(WINDOWS,2):
            counts[:end,j,w] += h is None or delta <= h
        if delta>HOUR:
            continue
        intervals[j].append(delta)
        indices = ids[org,user]
        # A warning remains valid for one hour even if a newer alert arrives.
        start = bisect_right(stamps,sec-HOUR-1)
        require(0<=start<=k,'range')
        for q,u in enumerate(CUT):
            flags[:end,j,:,q] += probs[indices[start:k+1],:].max(axis=0)>=u
            prior[:end,j,q] += int(probs[indices[k],-1]>=u)
    result = dict(alerts=alerts,coverage=counts.tolist(),any_warning=flags.tolist(),
                  latest_transition=prior.tolist(),
                  lead_quantiles=[np.quantile(v,[.05,.5,.95]).tolist() if v else [] for v in intervals])
    return result


def audit(data):
    for mode,s in data.items():
        a = np.array(s['coverage'])
        f = np.array(s['any_warning'])
        latest = np.array(s['latest_transition'])
        require(a.shape==(2,3,7) and a[:,:,0].tolist()==
                [[11300,19293,16057],[8794,16407,14450]],'test totals')
        require((a[:,:,1]<=a[:,:,0]).all() and (a[:,:,-1]<=a[:,:,1]).all()
                and (np.diff(a[:,:,2:],axis=-1)>=0).all(),'horizon order')
        require((a[1]<=a[0]).all() and (f[1]<=f[0]).all() and
                (f<=a[:,:,4,None,None]).all() and (np.diff(f,axis=-1)<=0).all()
                and (latest<=f[:,:,-1]).all(),'warning order')
        for stats_ in s['alerts'].values():
            for z in stats_['methods'].values():
                cal = np.array(z['calibration'])
                n,t = stats_['n'],stats_['positive']
                require(cal[:,0].sum()==n and cal[:,2].sum()==t and
                        abs(np.abs(cal[:,1]-cal[:,2]).sum()/n-z['ece'])<1e-11,'calibration')
                require(all(0<=b<=min(a,t) and a<=n for a,b in z['predictions_hits']),'hits')
        if mode=='loss':
            require((a<=np.array(data['full']['coverage'])).all(),'monotonic input loss')
