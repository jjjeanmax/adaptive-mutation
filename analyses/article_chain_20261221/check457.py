"""Cross-check the stream boundaries by enumeration, without using GUIDE."""
from random import Random
from capture457 import forecast, measure, pl, np, require, LABELS, CUT, WINDOWS


def oracle():
    rng = Random(457)
    rows, cases = [], []
    for org in (1, 2):
        for t in (0, 1, 60, 300, 3600, 3601, 7200, 86401):
            for user in (None, 0, 1, 2):
                if rng.randrange(3):
                    rows.append((org,t,len(rows),['A'],[str(rng.randrange(2))],user))
                cases.append((org,user,t,rng.choice(LABELS),bool(rng.randrange(2))))
    table = pl.DataFrame(rows,orient='row')
    ends = {1:86401,2:86401}
    for mode in ('full','loss','delay'):
        stream = list(forecast(table,mode))
        prefix = list(forecast(table.filter(pl.col('column_1')<=3600),mode))
        lag = 60 if mode=='delay' else 0
        require(prefix==[s for s in stream if s[0][2]<=3600+lag],'future leakage')
        points = [s[0] for s in stream]
        require(len(points)==len(set(points)),'duplicate')
        p = np.array([[rng.choice([0,.05,.49,.5,.95,1]) for _ in range(4)] for _ in points])
        result = measure(points,p,ends,cases)
        for subset in range(2):
            for k,grade in enumerate(LABELS):
                members = [r for r in cases if r[3]==grade and not (r[4] and subset)]
                prior = [[i for i,(a,b,c) in enumerate(points)
                          if a==org and b==user and c<t] for org,user,t,_,_ in members]
                dist = [[t-points[i][2] for i in ix] for ix,(_,_,t,*_) in zip(prior,members)]
                counts = [len(members),sum(r[1] is not None for r in members)]
                counts.extend(sum(any(w is None or d<=w for d in a) for a in dist) for w in WINDOWS)
                require(counts==result['coverage'][subset][k],'eligibility')
                groups = [[i for i,d in zip(ix,ds) if d<=3600] for ix,ds in zip(prior,dist)]
                for m in range(4):
                    for j,cut in enumerate(CUT):
                        total = sum(any(p[i,m]>=cut for i in group) for group in groups)
                        require(total==result['any_warning'][subset][k][m][j],'warning')
                        if m==3:
                            recent = sum(int(bool(g) and p[g[-1],m]>=cut) for g in groups)
                            require(recent==result['latest_transition'][subset][k][j],'latest')
        for category,stats in result['alerts'].items():
            mask = [i for i,(org,_,t) in enumerate(points)
                    if category!='complete' or t+3600<=ends[org]]
            y = [int(any(o==org and u==user and 0<v-t<=3600 and g==LABELS[0]
                         for o,u,v,g,_ in cases)) for org,user,t in points]
            require(len(mask)==stats['n'] and sum(y[i] for i in mask)==stats['positive'],'targets')
            for j,name in enumerate(('constant','activity','profile','transition')):
                b = sum((p[i,j]-y[i])**2 for i in mask)/len(mask)
                require(abs(b-stats['methods'][name]['brier'])<1e-12,'score')
    print('Three streams, two organizations, exhaustive warnings and scores agree')


if __name__=='__main__':
    oracle()
