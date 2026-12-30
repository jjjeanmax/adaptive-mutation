"""352B. Compare sealed keys with first reads. Keep exactly the pairs from 324."""
from collections import Counter,defaultdict
import json
from pathlib import Path
import sys
import time
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture352b as b
from capture352b import t


def old_predictions():
    old = json.loads(t.SEAL.read_bytes())
    t.check(old['pins']==t.pins() and old['manifest']==t.digest(t.MOLE/'upstream_manifest.json'))
    forecasts,lookup = {},{}
    for name in t.NAMES[1:]:
        path = t.local_path(b.ROOT,name)
        t.check(t.digest(path)==old['forecasts'][name]['sha256'])
        forecasts[name] = {}
        for line in path.read_bytes().splitlines():
            k,at,user,card,v,p = json.loads(line)
            t.check(k not in forecasts[name])
            forecasts[name][k] = (at,user,card,tuple(v),p)
            # Recover the fixed GPT probability table, without outcome labels.
            t.check(lookup.setdefault(tuple(v[:3]),p[2])==p[2])
    return forecasts,lookup


def truth(name,old):
    result = {}
    with b.connect() as db:
        logs = t.service(db,b.ROOT,name,True)
        for j,(who,sid,seq) in enumerate(t.transcripts(db,b.ROOT,name)):
            if j%64==0:
                time.sleep(.025)
            events = logs.get((who,sid),())
            for op,a,i in t.first(who,sid,seq,events):
                if op==t.GET:
                    k = t.hashed((who,sid))
                    t.check(k in old and k not in result)
                    t.check(old[k][:3]==(a.at,t.hashed(who),a.card))
                    result[k] = t.hashed(a.key),t.evaluate(a,seq,events,i)
    t.check(result.keys()==old.keys())
    return result


def compare(rows,same):
    cells = defaultdict(lambda:[[],[]])
    for row in rows:
        at,user,card,_,_,y = row[:6]
        cells[(card,user) if same else card][y].append(row)
    result = Counter(pairs=0)
    for left,right in cells.values():
        for l,r in zip(sorted(left,key=lambda x:x[:6]),sorted(right,key=lambda x:x[:6])):
            result['pairs'] += 1
            both = l[6] is not None and r[6] is not None
            result['both_known'] += both
            result['both_exact'] += l[7] and r[7]
            result['early_differs'] += both and l[6]!=r[6]
            for j,rule in enumerate(('own','after','early_fallback')):
                ok = l[8][j]<.5<=r[8][j]
                result[rule+'_both'] += ok
                result[rule+'_reversed'] += r[8][j]<.5<=l[8][j]
                if j==2:
                    result['early_strict_both'] += both and ok
    return result


def score(name,data,old,lookup):
    actual = truth(name,old)
    ref = json.loads((HERE/'scores324.json').read_bytes())[name]
    stats = {'attempts':Counter(v[0] for v in data.values())}
    for group in ('verified','binary'):
        stats[group] = Counter()
        stats[group+'_lists'] = Counter()
        stats[group+'_status'] = Counter()
    rows = []
    for k,(at,user,card,v,p) in old.items():
        tag,early,prior,f,m,detail = data[k]
        current,y = actual[k]
        t.check((f,m)==v[:2] and (early is not None)==(prior is not None)==(tag=='unique'))
        exact = early==current
        if exact:
            t.check(prior==v[2])
        for group in (('verified','binary') if type(y) is int else ('verified',)):
            c = stats[group]
            c['n'] += 1
            c['known'] += early is not None
            c['exact'] += exact
            c['wrong'] += early is not None and not exact
            c['early_prior'] += prior==1
            c['late_prior'] += v[2]
            c['confirmed_prior'] += exact and prior==1
            stats[group+'_status'][tag] += 1
            stats[group+'_lists'].update(detail)
        if type(y) is int:
            if prior is not None and (f,m,prior) not in lookup:
                stats['binary']['missing_cell'] += 1
            early_p = lookup.get((f,m,prior),p[1])
            rows.append((at,user,card,v,p,y,prior,exact,(p[1],p[2],early_p)))
    t.check(len(rows)==ref['confirmed'])
    for same,field in enumerate(('pairs','same_reader')):
        c = stats[field] = compare(rows,same)
        for j in ('pairs','own_both','own_reversed','prior_both','prior_reversed'):
            t.check(c[j.replace('prior','after')]==ref[field].get(j,0))
    stats['forecast'] = {}
    for j,rule in enumerate(('own','after','early_fallback')):
        correct = sum((x[8][j]>=.5)==x[5] for x in rows)
        brier = round(sum((x[8][j]-x[5])**2 for x in rows)/len(rows),8)
        stats['forecast'][rule] = dict(correct=correct,brier=brier)
        if j<2:
            r = ref['single'][('own','prior')[j]]
            t.check((correct,brier)==(r['correct'],r['brier']))
    return stats


def run():
    seal = json.loads(b.SEAL.read_bytes())
    t.check(b.pins()==seal['inputs'])
    data = {}
    for name,spec in seal['files'].items():
        t.check(t.digest(b.dest(name))==spec['sha256'])
        data[name] = json.loads(zlib.decompress(b.dest(name).read_bytes()))
        t.check(len(data[name])==spec['n'])
    forecasts,lookup = old_predictions()
    results = {}
    for name,old in forecasts.items():
        out = results[name] = score(name,data[name],old,lookup)
        print(name,out['verified'],out['binary'],flush=True)
    t.check(b.pins()==seal['inputs'])
    b.save(HERE/'results352b.json',(json.dumps(results,sort_keys=True,indent=2)+'\n').encode())


if __name__=='__main__':
    run()
