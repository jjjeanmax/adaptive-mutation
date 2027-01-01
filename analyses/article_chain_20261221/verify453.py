"""Cross-check published aggregate tables only, without rerunning the replays."""
import json
from pathlib import Path
from math import isclose

HERE = Path(__file__).resolve().parent


def read(name):
    with (HERE/(name+'.json')).open(encoding='utf8') as f:
        return json.load(f)


def check(condition):
    if not condition:
        raise ValueError('inconsistent aggregate')


def external():
    guide = read('results453')
    seal = read('seal453')
    check(seal['blocks'] == guide['held']['n'] == 46650)
    check(seal['training_pairs'] == [[1572,185],[900,131]])
    for key, n in [('held',338),('clean_fit_clean_test',243)]:
        g = guide[key]
        check(sum(g['grades']) == g['n'])
        m = g['matches']['org_account_full']
        check(m['disjoint_pairs'] == n)
        scores = {}
        for label, t in m['methods'].items():
            check(sum(t[k] for k in ('correct','reverse','tie')) == n)
            scores[label] = (t['correct'] + .5*t['tie']) / n
        check(not m['methods']['pair']['both_correct_confident'])
        for label, ref in [('pair','bounded'),('loss','loss_ref'),('delay','delay_ref')]:
            _, lo, hi = m['bootstrap'][label+'-base']
            check(isclose(m['bootstrap'][label][0],scores[label]))
            check(isclose(m['bootstrap'][label+'-base'][0],scores[label]-scores[ref]))
            check(lo <= 0 <= hi)
        diff = g['diffs']['pair-bounded']
        check(isclose(g['scores']['pair']['org_brier3'] -
                      g['scores']['bounded']['org_brier3'], diff['mean']))
        check(diff['ci'][0] > 0 and not diff['meets'])
    check(read('external453')['calculation']['action_upper_if_handoff_only']==12)


def stream():
    b,c,d = [read('results453'+s) for s in 'bcd']
    for suffix, doc in zip('bcd', (b,c,d), strict=True):
        seal = read('seal453'+suffix)
        check(seal == doc['seal'] and seal['blocks']==276)
        for k in seal['methods']:
            total = doc['archive']['total'][k]
            check(total['all']['n'] == [204786]*2)
            for tag,v in total.items():
                for field, a in v.items():
                    for i,t in enumerate(a):
                        check(t == sum(doc['archive'][src][k][tag][field][i]
                                       for src in ('r04','r05','r06')))
                for j in (0,1):
                    check(v['union'][j] <= v['bound'][j] <= v['available'][j] <= v['n'][j])
                    check(v['miss_union'][j] <= v['miss_bound'][j] <= v['available'][j])
            check(total['first_q0']['available']==[0,0])
        check(doc['cuts']['total']['disputed_pairs']['n']==1160)
    for src, t in d['archive'].items():
        for k in ('joint','gap'):
            check(b['archive'][src][k]==c['archive'][src][k])
        for k in ('joint','one','double','fifth'):
            check(c['archive'][src][k]==t[k])
    s = d['seal']['stream']
    for k in ('fifth','compact'):
        check(s[k+'_same']+s[k+'_stopped']==s['scored']==204889)
    check(s['wide_stopped']==s['wide_overflow']==0)
    check(0 < s['compact_overflow'] < s['fifth_overflow'])
    check(s['wide_removed']-s['wide_inferred']==42)
    a = d['archive']['total']
    for k in ('one','double','fifth','compact','wide'):
        for tag,v in a[k].items():
            for field in ('bound','union','miss_bound','miss_union'):
                check(all(x<=y for x,y in zip(v[field],a['joint'][tag][field],strict=True)))
    def h(k):
        return a[k]['all']['bound'][0]
    check(b['archive']['total']['gap']['all']['bound'][0] < h('one') < h('joint'))
    check(h('fifth') < h('compact') < h('wide') < h('double'))
    print('H conditional on a bound caller', {k:h(k) for k in a})


if __name__ == '__main__':
    external()
    stream()
    print('453 aggregate checks OK')
