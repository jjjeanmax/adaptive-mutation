"""Independent recheck of P2 sample-size numbers (own code, no P2 imports)."""
import json, math, sys
import numpy as np
from scipy.stats import binom, betabinom

def pass_bin(n, p):            # P(X >= 0.8 n)
    k = math.ceil(0.8*n - 1e-12)
    return float(binom.sf(k-1, n, p))

def pass_exc(n, e):            # P(Y <= 0.05 n)
    return float(binom.cdf(math.floor(0.05*n + 1e-12), n, e))

def smallest(pred, lo=1, hi=2000, run=20):
    for n in range(lo, hi):
        if all(pred(m) for m in range(n, n+run+1)):
            return n

def sum_bb(K, m, p, rho):
    a = p*(1/rho-1); b = (1-p)*(1/rho-1)
    one = betabinom.pmf(np.arange(m+1), m, a, b)
    dist = np.array([1.0])
    for _ in range(K):
        dist = np.convolve(dist, one)
    return dist

def pass_bb(K, m, p, rho, upper=False):
    d = sum_bb(K, m, p, rho); n = K*m
    if upper:   # errors <= 5 %
        return float(d[:math.floor(0.05*n+1e-12)+1].sum())
    return float(d[math.ceil(0.8*n-1e-12):].sum())

out = {}
out['n100'] = [pass_bin(100, p) for p in (.85, .90, .75)]
out['n200'] = [pass_bin(200, p) for p in (.85, .90, .75)]
out['exc200'] = [pass_exc(200, e) for e in (.02, .03, .04, .05)]
out['smallest'] = {
 'p85>=.90': smallest(lambda n: pass_bin(n,.85) >= .90),
 'p85>=.99': smallest(lambda n: pass_bin(n,.85) >= .99),
 'p875>=.99': smallest(lambda n: pass_bin(n,.875) >= .99),
 'p90>=.99': smallest(lambda n: pass_bin(n,.90) >= .99),
 'p75<=.20': smallest(lambda n: pass_bin(n,.75) <= .20),
 'p75<=.10': smallest(lambda n: pass_bin(n,.75) <= .10),
 'p75<=.05': smallest(lambda n: pass_bin(n,.75) <= .05),
}
rows = []
for rho, m, K in ((.3,10,120),(.3,20,140),(.5,20,140),(.5,20,200),(.7,20,200),(.7,20,300)):
    rows.append(dict(rho=rho, m=m, K=K, eff=K*m/(1+(m-1)*rho),
        p85=pass_bb(K,m,.85,rho), p90=pass_bb(K,m,.90,rho), p75=pass_bb(K,m,.75,rho),
        e03=pass_bb(K,m,.03,rho,upper=True), e02=pass_bb(K,m,.02,rho,upper=True)))
out['bb'] = rows
# sensitivity: false pass at p just below threshold
out['false_pass_near'] = {str(p): [pass_bb(200,20,p,.5), pass_bb(300,20,p,.7)] for p in (.76,.78,.79)}
json.dump(out, open(sys.argv[1],'w'), indent=1)
print(json.dumps(out, indent=1))
