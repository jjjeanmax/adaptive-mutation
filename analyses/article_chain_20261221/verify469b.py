"""Cross-check 469B from its protocol, aggregate tables and immutable Git objects.

No replay data, imports of the estimator, environment credentials or network.
"""
from collections import Counter, defaultdict
from copy import deepcopy
from hashlib import sha256
from pathlib import Path
from itertools import product
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from verify462 import source, require
from verify_memory457 import read, FOLDER

SEAL = 'aa84df1897744079057581ba1ea370dd137cee3a'
# Each pair has the same history. Each two-bit string records whether
# an ordinary subtotal exists before dispatch and then at actual use.
SIGNALS = dict(stable=('11','00'), moved=('10','01'), both=('11','11'),
               absent=('01','00'), later=('01','10'))
RULES = ('open','phase','need','joint','refresh')


def reference():
    by = defaultdict(Counter)
    pairs = defaultdict(Counter)
    for name,pair in SIGNALS.items():
        for phase in (1,32):
            for r in RULES:
                good, useful = True, True
                for truth,bits in zip((1,32),pair):
                    first,last = map(int,bits)
                    initial = 1 if first else 32
                    final = 1 if last else 32
                    mask = dict(open=0,phase=phase,need=initial,
                                joint=phase|initial,refresh=final)[r]
                    got = int(mask!=32)
                    ok = int(got==(truth==1))
                    hit = int(mask==truth)
                    err = int(mask!=0 and (mask & truth)==0)
                    good &= bool(ok)
                    useful &= bool(ok and (truth==32 or last))
                    for s in (name,'all'):
                        key = f'{s}/{r}/q{0 if truth==1 else 5}'
                        by[key].update(n=12,h=12*hit,e=12*err,demand=12*first,
                                       final=12*last,changed=12*(first!=last),
                                       delivered=12*got,used=12*got*last,ok=12*ok)
                for s in (name,'all'):
                    pairs[s+'/'+r].update(n=12,both=12*good,useful=12*useful)
    return by,pairs


def bounds():
    # Exploratory. No slot ids or paired oracle. Enumerate a common
    # deterministic function of profile and the two demand bits.
    hist = Counter(SIGNALS.values())
    frequencies = [Counter(pair[q] for pair in hist.elements()) for q in (0,1)]
    require(all(frequencies[0][b]<=2*frequencies[1][b]
                for b in ('00','01','10','11')), 'H0 <= 2 E5')
    # A successful pair needs an actual q0 sum and no q5 delivery.
    rows = []
    for answers in product((1,32,33),repeat=4):
        rule = dict(zip(('00','01','10','11'),answers))
        h,e = [0,0],[0,0]
        saved = 0
        for a,b in hist.elements():
            saved += int(a[1]=='1' and rule[a]!=32 and rule[b]==32)
            for i,t in enumerate((a,b)):
                wanted = (1,32)[i]
                h[i] += int(rule[t]==wanted)
                e[i] += int(rule[t]&wanted==0)
        rows.append((saved,h,e))
    best = exact = 0
    for (a,x,y),(b,z,w) in product(rows,repeat=2):
        best = max(best,12*(a+b))
        if max(y[0]+w[0],y[1]+w[1])*12<=6:
            exact = max(exact,12*min(x[0]+z[0],x[1]+z[1]))
    require((best,exact)==(72,0),'deterministic ceiling')
    print(len(rows)**2,'rules, pair max',best,'of 120, worst-phase max',exact,
          'at E<=6 per role, relaxed expected H0 <= 12')


def check(doc):
    by,pairs = reference()
    require(doc['pairs']==pairs,'outcome pairs')
    require(set(doc['by'])==set(by),'roles')
    for key,expected in by.items():
        # Valid only because the archived maxima are below 250 ms.
        require(doc['by'][key]==dict(expected,local=expected['h']),key)
    ends, sizes = {},{}
    for r in RULES:
        sizes['apply/'+r] = sizes['finish/'+r] = 240
    for ch in ('both','ack_lost','reader_down','neither'):
        if ch!='neither':
            sizes['end/'+ch] = 1440
        for kind,n in (('read',1200),('cancel',240)):
            got = 0 if ch=='neither' else n
            ends[ch+'/'+kind] = dict(n=n,active=n,closed=got,timely=got)
    require(doc['end']==ends,'retirement')
    require(set(sizes)==set(doc['elapsed']),'clocks')
    for k,n in sizes.items():
        x = doc['elapsed'][k]
        a,b,c = x['p50'],x['p95'],x['peak']
        require(x['n']==n and 0<=a<=b<=c<=250000000,k)
        i,j = (n-1)//2,(95*n-1)//100
        require((j-i)*a+(n-1-j)*b+c<=x['total']<=(i+1)*a+(j-i)*b+(n-1-j)*c,k)
    for r in RULES:
        for f in ('total','p50','p95','peak'):
            require(doc['elapsed']['apply/'+r][f]<=doc['elapsed']['finish/'+r][f],r)


def main():
    d=source('469b',SEAL,'bridge',('capture467.py','@phase_pending467b.py',
                                   '@phase_handoff469.py','@phase_scope467.py'))
    require(sha256(read(FOLDER+'results469b.json').encode()).hexdigest()==
            '59f9c5a2e304d7f91216e8a8b24f7ebaf49754f177c7621538492032c0735463','aggregate')
    require(d['seal']['blocks']==12 and d['seal']['rules']==list(RULES),'series')
    check(d)
    for section,key,field in [('by','all/need/q0','h'),('pairs','moved/need','useful'),
                              ('end','neither/read','closed'),('elapsed','end/ack_lost','n')]:
        copy=deepcopy(d)
        copy[section][key][field]+=1
        try:
            check(copy)
        except ValueError:
            continue
        raise ValueError(('accepted altered aggregate',key))
    print('469b passed, 60 role rows, 30 pair rows, 8 end rows, 4 altered tables rejected')
    bounds()


if __name__=='__main__':
    main()
