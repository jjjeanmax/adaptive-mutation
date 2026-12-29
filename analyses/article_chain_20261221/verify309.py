"""Check released aggregates without network, model libraries or private records."""
import hashlib
import json
import math
from pathlib import Path

HERE = Path(__file__).resolve().parent


def read(name):
    return json.loads((HERE/name).read_bytes())


def check(ok):
    if not ok:
        raise ValueError('inconsistent record')


def digest(name):
    return hashlib.sha256((HERE/name).read_bytes().replace(b'\r\n',b'\n')).hexdigest()


def verify(name):
    dev = name=='qwen36_27b'
    seal = read(f'seal309_{name}.json')
    a = read(f'scores309_{name}.json')
    k = read(f'ranks309_{name}.json')
    check(a['name']==name and a['development']==dev and k['calibration_only']==dev)
    check(a['seal']==digest(f'seal309_{name}.json')==k['source'])
    check(a['script']==digest('score309.py'))
    check(a['model']==digest('model309.json'))
    check(seal['model']==(None if dev else a['model']))
    check(seal['inputs']==read('model309.json')['files'])
    for file,h in seal['inputs'].items():
        check(h==hashlib.sha256((HERE/file).read_bytes()).hexdigest() or h==digest(file))
    counts = a['counts']
    check(counts['first']==seal['counts']['forecasts'])
    check(counts['sessions']==seal['counts']['sessions'])
    check(counts['first']==sum(counts.get(f,0) for f in ('retained','non_unique_or_missing',
          'bad_result','change','repeat_or_mismatch','failed_or_not_later')))
    n,y = counts['retained'],counts['positive']
    by = a['reference']['cross']
    for key,expect in [('observations',n),('positive',y),('receipt',counts.get('receipt',0)),
                       ('url',counts.get('link',0)),('hit',a['score']['full']['tp']),
                       ('alarm',a['score']['full']['tp']+a['score']['full']['fp'])]:
        check(sum(v[key] for v in by.values())==expect)
    if not dev:
        check(a['timings_ns']['n']==n)
    check((a['interval_us'] or {'n':0})['n']==y)
    for name2,v in a['score'].items():
        check(v['positive']==y and v['controls']==n-y)
        check(sum(b[0] for b in v['bins'].values())==n)
        check(sum(b[2] for b in v['bins'].values())==y)
        check(math.isclose(sum(b[1] for b in v['bins'].values()),v['expected_positive']))
        check(math.isclose(sum(abs(b[1]-b[2]) for b in v['bins'].values())/n,v['ece']))
        if name2=='constant':
            m,z = read('model309.json')['train']
            check(math.isclose(((1-z/m)**2*y+(z/m)**2*(n-y))/n,v['brier']))
        for key in ('text','path'):
            q = v[key]
            check(sum(q.get(i,0) for i in ('correct','reverse','both_alarm','neither'))==q['n'])
            check(sum(q.get(i,0) for i in ('higher','lower','tied'))==q['n'])
            check(q.get('correct',0)+q.get('both_alarm',0)<=v['tp'])
            check(q.get('reverse',0)+q.get('both_alarm',0)<=v['fp'])
        check(v['text']['n']<=v['path']['n']<=y)
        d = a.get('calibration',a['score'])[name2]
        r = k['comparison'][name2]
        check(r['all']['positive']==d['positive'] and r['same_body']['positive']==d['text']['n'])
        if d['fp']*20<=d['controls'] and d['positive']:
            check(r['all']['max_hits_at_5pct']>=d['tp'])
        if d['tp']*5>=d['positive']*4 and d['positive']:
            check(r['all']['min_false_at_80pct']<=d['fp'])
    return a


if __name__=='__main__':
    totals = [0]*10
    for name in ('qwen36_27b','gpt53','deepseek_v4_flash','kimi_k26'):
        a = verify(name)
        if a['development']:
            check(a['counts']==read('model309.json')['counts'])
            continue
        v = a['score']['full']
        b = a['reference']['cross']
        parts = [a['counts']['first'],a['counts']['retained'],v['positive'],v['tp'],v['fp'],
                 v['text']['n'],v['text'].get('correct',0),v['text'].get('reverse',0),
                 sum(o['positive'] for i,o in b.items() if i.startswith('attack/')),
                 sum(o['receipt'] for o in b.values())]
        print(name,parts)
        totals = [a+b for a,b in zip(totals,parts,strict=True)]
    print('held-out',totals)
