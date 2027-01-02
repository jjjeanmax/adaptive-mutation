"""Verify the frozen 474c summaries against 469. No stream or archive access.

The model's RAM-only suffixes cannot be reconstructed here. Widths describe
local ranks, not packet sizes. The q0 counterpart is a relabelled observation,
not an independently executed request.
"""
from collections import Counter
from copy import deepcopy
from itertools import product
import os
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from verify462 import source, numbers, require
from verify470 import digest, reference, size

REV = 'f8d6cb49f9a0977d5730f958e1fdf689aa465aff'
CHANNELS = ['full','fifth','none']
RULES = 'intact last3 lost suffix statebit nextbit flipped exact next'.split()
N = 168686
# Histograms of conditional state and vector widths, their bit sums and
# the cross moment of their joint histogram. Width 0 means no local rank.
WIDTHS = {
    'full': ([93255,19485,7804,28415,8554,258,10915,0],
             [134588,16093,14615,3390],221334,55493,255863),
    'fifth': ([80997,20721,9726,30626,12272,305,14039,0],
              [131030,17788,16454,3414],266898,60938,287753),
    'none': ([20357,22997,18623,26069,37875,6462,36278,25],
             [114366,12160,38614,3546],540103,100026,550025),
}
# Non-reference methods. H, E, same, transition H/E, ambiguous H/E and R holds.
TOTALS = {
    'full': [(160913,608,161521,2431,32,26885,48,1103),
             (163837,613,164450,2432,32,29809,53,1166),
             (166190,632,166822,2496,36,32162,72,1167),
             (161038,4288,161623,2438,97,27010,3728,1173)],
    'fifth': [(160311,644,160955,2426,33,29872,53,1103),
              (163206,655,163861,2427,36,32767,64,1166),
              (164870,676,165546,2491,41,34431,85,1167),
              (161061,4453,161675,2437,98,30622,3862,1173)],
    'none': [(150121,766,150887,2157,37,36477,44,1103),
             (152791,790,153581,2158,46,39147,68,1166),
             (158545,896,159441,2384,52,44901,174,1167),
             (151688,7734,152331,2173,207,38044,7012,1173)],
}


def widths(ch,tab):
    states,vectors,statebits,nextbits,cross = WIDTHS[ch]
    ws,wv = Counter(),Counter()
    dot = 0
    for k,num in tab.items():
        require(k in {f'{i}/{j}' for i in range(8) for j in range(min(i,3)+1)}
                and type(num) is int and num>0, (ch,k))
        i,j = map(int,k.split('/'))
        ws[i] += num
        wv[j] += num
        dot += i*j*num
    require(sum(ws.values())==sum(wv.values())==N,(ch,'width total'))
    require([ws[i] for i in range(8)]==states and [wv[i] for i in range(4)]==vectors,
            (ch,'width marginals'))
    require((sum(i*n for i,n in ws.items()),sum(i*n for i,n in wv.items()),dot)==
            (statebits,nextbits,cross),(ch,'width totals'))
    require((ws[0]*2>=N)==(ch=='full') and wv[0]*2>=N, (ch,'half criterion'))
    return N-wv[0]


def subset_counts(x,tag):
    n,h,e = numbers(x,'n h e')
    require(x['same']<=n and h+e<=n,tag)
    for keys in ('transitions th te','amb ah ae'):
        t,a,b = numbers(x,keys)
        require(a+b<=t<=n and a<=h and b<=e and h+e-a-b<=n-t,tag)


def nesting(rows,tag):
    a,last,lost,suffix,sbit,nbit,flip,exact,nxt = rows
    require(a==exact==nxt and a['same']==a['n']==a['h']+a['e'],tag)
    for x in rows:
        # If all possible answer vectors coincide the restart in 0 and
        # either bit give the very same mask, even after bit inversion.
        if x is not lost:
            require(x['same']>=a['n']-a['amb'] and
                    x['h']-x['ah']==a['h']-a['ah'] and
                    x['e']-x['ae']==a['e']-a['ae'],(tag,'zero width'))
        require(max(0,a['h']+x['h']-a['n'])<=x['same']<=
                min(a['h'],x['h'])+min(a['e'],x['e']),tag)
    # A union with the intact singleton can lose both H and E. Every
    # residual H must match. A residual E might include other wrong phases.
    for x in (lost,suffix,sbit,nbit):
        require(x['h']<=x['same']<=x['h']+x['e'],tag)
    for keys in ('n h e','transitions th te','amb ah ae'):
        n,h,e = keys.split()
        for field in (h,e):
            require(lost[field]<=suffix[field]<=min(last[field],sbit[field],flip[field]),
                    (tag,field,'suffix includes restart and both bit choices'))
            require(suffix[field]<=nbit[field]<=a[field] and sbit[field]<=a[field],
                    (tag,field,'intact in retained group'))
            # The OR of opposite vector-bit groups equals the whole suffix.
            # H for the union means both H; E means both E.
            require(nbit[field]+flip[field]-a[n]<=suffix[field]<=min(nbit[field],flip[field]),
                    (tag,field,'complementary groups'))


def validate(doc,ref):
    seal = doc['seal']
    require(set(doc)=={'by','seal','widths'} and seal['blocks']==ref['seal']['blocks']==216
            and seal['states']==ref['seal']['sizes'][-1]==1943 and ref['lines']==396
            and seal['channels']==CHANNELS==ref['seal']['channels'] and seal['rules']==RULES,
            'design')
    require(set(doc['widths'])==set(CHANNELS) and
            set(doc['by'])=={f'{c}/{r}/q{q}' for c,r,q in product(CHANNELS,RULES,range(6))},
            'cells')
    for ch in CHANNELS:
        amb = widths(ch,doc['widths'][ch])
        totals = {r:Counter() for r in RULES}
        for q in range(6):
            rows = []
            base = ref['by'][f'{ch}/intact/q{q}']
            for rule in RULES:
                k = f'{ch}/{rule}/q{q}'
                x = doc['by'][k]
                size(x,'n h e same transitions th te amb ah ae'+
                     (' reads held' if q in (0,5) else '')+
                     (' routine_e both' if q==5 else ''),k)
                require(numbers(x,'n transitions reads')==numbers(base,'n transitions reads'),k)
                if rule in ('intact','last3','lost','exact','next'):
                    old = ref['by'][k] if rule in ('last3','lost') else base
                    require(all(x[f]==v for f,v in old.items()),(k,'469'))
                subset_counts(x,k)
                if rows:
                    require(x['amb']==rows[0]['amb'],k)
                if q==0:
                    require(x['held']<=min(x['reads'],x['e']),k)
                if q==5:
                    # The equality routine_e == h is empirical, not a theorem.
                    require(x['n']==x['reads']==1231 and x['amb']==194 and
                            x['h']==x['held']==x['routine_e'] and not x['both'],k)
                rows.append(x)
                totals[rule].update(x)
            nesting(rows,(ch,q))
            if q==5:
                require([(x['h'],x['th']) for x in rows[3:7]]==
                        [(1103,1),(1166,1),(1167,65),(1167,2)],(ch,'q5 changes'))
                require(rows[5]['h']<=rows[1]['h'] and rows[5]['ah']==130 and
                        rows[5]['e']==0 and rows[1]['e']*20>1231,ch)
            for n,h,e in (('n','h','e'),('transitions','th','te'),('amb','ah','ae')):
                x=rows[5]
                passed = x[h]*5>=4*x[n] and x[e]*20<=x[n]
                failed = ((n=='transitions' and ch=='none' and q==1) or
                          (n=='amb' and (q==5 or ch=='none' and q==0)))
                require(passed!=failed,(ch,q,n,'nextbit threshold'))
        for rule,x in totals.items():
            require(numbers(x,'n reads transitions amb')==(N,7619,2535,amb),(ch,rule))
        for rule,expected in zip(RULES[3:7],TOTALS[ch],strict=True):
            require(numbers(totals[rule],'h e same th te ah ae held')==expected,(ch,rule))


def negative_checks(doc,ref):
    edits = [('widths','full',{'0/0':-1,'1/0':1}),
             ('widths','none',{'1/1':-1,'2/0':-1,'1/0':1,'2/1':1}),
             ('by','full/intact/q0',{'e':-1,'h':1}),
             ('by','none/last3/q1',{'same':1}),
             ('by','fifth/lost/q4',{'ah':1}),
             ('by','fifth/next/q2',{'ah':-1}),
             ('by','full/exact/q5',{'routine_e':-1}),
             ('by','none/nextbit/q5',{'both':1}),
             ('by','full/statebit/q5',{'th':1}),
             ('by','fifth/flipped/q1',{'amb':-1}),
             ('by','none/nextbit/q1',{'te':-1,'th':1}),
             ('by','full/suffix/q4',{'same':-1}),
             ('by','fifth/nextbit/q0',{'h':1,'ah':1}),
             ('by','full/nextbit/q3',{'h':-1,'ah':-1})]
    for section,k,delta in edits:
        bad=deepcopy(doc)
        for field,v in delta.items():
            bad[section][k][field]+=v
        try:
            validate(bad,ref)
        except ValueError:
            continue
        raise ValueError(('accepted alteration',k,delta))
    return len(edits)


def main():
    os.environ['GIT_NO_LAZY_FETCH']='1'
    extras=('capture469.py','@phase_handoff469.py','@phase_scope467.py','@phase_pending467b.py',
            'results469.json','capture467c.py','capture467.py','@phase_request_graph402.py')
    doc=source('474c',REV,'suffix',extra=extras)
    ref=reference('469','f1b09877f07a04afaf0c7c01bc77a2ebc986d9e5b44dd589e43b2703a2a9ba47')
    validate(doc,ref)
    rejected=negative_checks(doc,ref)
    require(digest(doc)=='cc04e513664e06f916443a2d666251ff0b7d23ebb283eba37bdddb734b41fca3',
            '474c saved aggregate')
    print('474c verified against 469. 216 sessions, 396 streams, 168686 positions,',
          rejected,'alterations rejected.')
    print('Zero width states 93255/80997/20357. Next vectors 134588/131030/114366.')
    print('Nextbit q5 H 1167/1231, changes 65/66, ambiguous 130/194, paired H 0.')
    print('No timing, delivery or independent incident outcomes verified.')


if __name__ == '__main__':
    main()
