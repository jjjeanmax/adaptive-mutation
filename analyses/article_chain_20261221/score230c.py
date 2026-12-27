"""Audit 230C without loading a native module or executing a classifier."""
from base64 import b64decode
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import zlib

import live230c as live
import score230 as old
from score230 import HERE, a, check, c, t, prior, Q

LOCK = '018f0cbfbd0bedab3bef98aa6efa17571c9f2e2a08c323584ceade4f34ae9467'


def load():
    src = HERE/'records230c.zb64'
    check(a.c.digest(src)==LOCK)
    doc = json.loads(zlib.decompress(b64decode(src.read_bytes().strip(),validate=True)))
    check(doc['pins']==live.pins())
    check(doc['compressed']=={str(n):len(zlib.compress(live.PAYLOAD[:n])) for n in live.SIZES})
    before = old.load()['records']
    expected = {k.rsplit('/',1)[0]+'/'+arm for k in before for arm in live.ARMS}
    check(set(doc['records']) == expected)
    for k, (rows,bins,setup,tail,fast,single) in doc['records'].items():
        block, arm = k.rsplit('/',1)
        ref = before[block+('/control' if arm in ('control','ordered') else '/transfer')]
        check([fast,single]==ref[4:] and bins==ref[1])
        check(all(type(x) is int and x>=0 for x in (setup,tail)))
        for row, original in zip(rows, ref[0], strict=True):
            check(row[:3]==original[:3] and row[1]==row[2])
    return doc


def deadlines(ts,control,ordered):
    early = prior.timing(ts,control)[1]
    nearer = prior.timing(ts,ordered)[1]
    return early and nearer, early


def quality(out,refs,first,pairs,idx,stats):
    run = [[0,0,0] for _ in Q]
    for pos, (entry,ref) in enumerate(zip(out,refs,strict=True)):
        mask, good, legacy = entry
        ok = good if idx==0 else legacy
        q = ref[3]
        right = mask==1<<q
        excluded = not mask & (1<<q)
        values = dict(n=1, correct=int(right), common=int(right and ok),
                      late=int(right and not ok), excluded=int(excluded),
                      ambiguous=int(mask.bit_count()>1), edge_excluded=int(excluded and ref[5]))
        stats['all'].update(values)
        stats[f'q{q}'].update(values)
        if pos in first:
            stats['first'].update(values)
        run[q][0] += 1
        run[q][1] += int(right and ok)
        run[q][2] += int(excluded)
    for q,l,h,_ in pairs:
        check(refs[l][3]==0 and refs[h][3]==q)
        right = out[l][0]==1 and out[h][0]==1<<q
        stats['pairs'].update(n=1, correct=int(right),
                              common=int(right and out[l][1+idx] and out[h][1+idx]))
    return run


def score(root):
    doc = load()
    stats = defaultdict(lambda:defaultdict(Counter))
    delays, finish, runs = defaultdict(list), defaultdict(list), defaultdict(list)
    for i,rec in enumerate(live.f.m.source(root)):
        refs = t.prior.reference(rec)
        pairs, first = t.prior.groups(refs)
        for mode in t.frozen.MODES:
            for repeat in range(2):
                for size in live.SIZES:
                    part = f'{i}/{mode}/{repeat}/{size}/'
                    controls = [doc['records'][part+name][0] for name in ('control','ordered')]
                    for arm in live.ARMS:
                        log = doc['records'][part+arm][0]
                        prefix = f'{mode}/{repeat}/{size}/{arm}'
                        out = []
                        for row,original,other in zip(log,*controls,strict=True):
                            ts = row[3]
                            strict, legacy = deadlines(ts,original[3],other[3])
                            for mask in row[1]:
                                out.append((mask[0],strict,legacy))
                                delays[prefix].append(ts[4])
                                finish[prefix].append(ts[6])
                        check(len(refs)==len(out))
                        if arm in ('ordered','control'):
                            continue
                        for idx,cut in enumerate(('earlier','legacy')):
                            key = f'{prefix}/{cut}'
                            runs[key].append(quality(out,refs,first,pairs,idx,stats[key]))
    check(len(stats)==len(delays)==32)
    baseline = json.loads((HERE/'score230.json').read_bytes())['stats']
    for k,cell in stats.items():
        check(cell['all']['n']==6088 and cell['first']['n']==93 and cell['pairs']['n']==524)
        cell['passed'] = [q for q in Q if prior.prev.passed(cell[f'q{q}'],'common')]
        full = [rows for rows in runs[k] if all(n for n,_,_ in rows)]
        check(len(full)==4 and len(runs[k])==12)
        cell['full_pass'] = sum(all(5*r>=4*n and 20*e<=n for n,r,e in rows) for rows in full)
        ref = baseline[k.rsplit('/',2)[0]+'/transfer/common']
        for field in ('n','excluded','correct','ambiguous'):
            for q in Q:
                check(cell[f'q{q}'][field]==ref[f'q{q}'][field])
    comparisons = {}
    for key,cell in stats.items():
        if not key.endswith('direct/earlier'):
            continue
        prev = key.replace('/direct/','/transfer/')
        result = {k:cell[k]['common']-stats[prev][k]['common'] for k in ('all','pairs','first')}
        result['faster'] = prior.summary(delays[key.rsplit('/',1)[0]])['median2'] < prior.summary(
            delays[prev.rsplit('/',1)[0]])['median2']
        result['passes_speed'] = result['faster'] and min(result['all'],result['pairs'])>=0
        comparisons[key] = result
    check(len(comparisons)==8)
    return dict(records=LOCK, previous=old.LOCK, script=a.c.digest(Path(__file__)),
                corporate=None, original_delivery=None, stats=stats, runs=runs,
                comparisons=comparisons, binary=doc['binary'],python=doc['python'],
                choice_ns={k:prior.summary(v) for k,v in delays.items()},
                end_ns={k:prior.summary(v) for k,v in finish.items()})


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    result = score(Path(sys.argv[1]))
    print(c.verify_or_write(HERE/'score230c.json',result,len(sys.argv)==3))
