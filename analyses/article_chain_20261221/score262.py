"""Reconcile frozen decisions, keeping 261 and new placements separate."""
from base64 import b64encode,b64decode
from collections import Counter,defaultdict
import json
from pathlib import Path
import sys
import zlib

import capture262 as live
import score261e
from capture262 import MODES, EXTRA, HERE, a, ARMS, check
from score259 import groups,reference,tally,intervals,opportunities
from score260c import compare
from score261b import digest

LOCK = '6d4d7a1cd036f514d2fe054826be4acfb1281aa149c87606f6566572ed44162a'
DEST = HERE/'score262.zb64'
INDEX = HERE/'overview262.json'


def batch(mode):
    return 'clean' if mode=='clean' else 'additional' if mode in EXTRA else 'initial'


def detail(refs,values,prior,current,clean,control,pairs,first,spans):
    counts,old = defaultdict(Counter),defaultdict(Counter)
    tally(counts,refs,values,prior,control,pairs,first)
    tally(old,refs,values,current,control,pairs,first)
    against = compare(refs,prior,values)['all']
    full = compare(refs,clean,values)['all']
    lost = [old[t]['loss'] for t in ('first','pairs')]
    transitions = Counter()
    for _,q,start,end,indices in spans:
        transitions.update(opportunities(refs,values,indices,q,start,end,False))
    return counts,against,full,lost,transitions


def passes(row):
    return all(5*h>=4*n and n>=20*lost for n,h,lost in row)


def score(root):
    check(a.c.digest(live.DEST)==LOCK)
    saved = json.loads(live.DEST.read_bytes())
    check(saved['pins']==live.pins() and saved['arms']==list(ARMS))
    previous = json.loads(score261e.DEST.read_bytes())
    counts = defaultdict(lambda:defaultdict(Counter))
    changes = defaultdict(Counter)
    per_run = defaultdict(list)
    unique = defaultdict(Counter)
    for i,rec in enumerate(a.ARCH.m.source(root)):
        refs = reference(rec)
        pairs,first = groups(refs)
        spans = [s for s in intervals(rec,refs) if s[0]=='change']
        control = live.unpack(saved['records'][f'{i}/clean'])
        clean = [r[0] for r in control]
        seen = defaultdict(set)
        for mode in MODES:
            rows = live.unpack(saved['records'].pop(f'{i}/{mode}'))
            check(len(refs)==len(rows)==len(control))
            current = tuple(r[0] for r in rows)
            prior = tuple(r[1] for r in rows)
            cache = {}
            for arm,values in zip(ARMS,zip(*rows,strict=True),strict=True):
                key = mode+'/'+arm
                if values not in cache:
                    cache[values] = detail(refs,values,prior,current,clean,control,pairs,first,spans)
                part,against,full,lost,trans = cache[values]
                cell = changes[key]
                cell.update(new_clean=full['new_exclusion'],new_previous=against['new_exclusion'],
                            first_lost_259=lost[0],pairs_lost_259=lost[1])
                cell.update(trans)
                for tag,numbers in part.items():
                    if tag not in ('last','before_last'):
                        counts[key][tag].update(numbers)
                phase = [[part[f'q{q}'][k] for k in ('n','correct','excluded')] for q in range(6)]
                if all(n for n,_,_ in phase):
                    per_run[key].append(phase)
                for j,(x,y) in enumerate(zip(prior,values,strict=True)):
                    if x==y:
                        continue
                    u = seen[batch(mode)+'/'+arm]
                    truth = 1<<refs[j][3]
                    u.add(('changed',j))
                    if y==truth and x!=truth:
                        u.add(('gain',j))
                    if x==truth and y!=truth:
                        u.add(('loss',j))
                    if x&truth and not y&truth:
                        u.add(('new_exclusion',j))
        for name,cases in seen.items():
            unique[name].update(k for k,_ in cases)
    check(not saved['records'])
    gates = {}
    for key,c in counts.items():
        changeset = changes[key]
        full = per_run[key]
        check(len(full)==4 and c['all']['n']==6088 and c['first']['n']==93)
        check(c['pairs']['n']==524 and c['pair_q3']['n']==3 and changeset['n']==108)
        if key.endswith('/previous') and batch(key.rsplit('/',1)[0])!='additional':
            older = previous['calls'][key.rsplit('/',1)[0]+'/scoped']
            for tag in ('all','first','pairs','pair_q3'):
                check(c[tag]['correct']==older[tag]['correct'])
        success = sum(map(passes,full))
        basic = (success==4 and not changeset['new_clean'] and
                 not changeset['first_lost_259'] and not changeset['pairs_lost_259'])
        strict = (basic and not c['all']['loss'] and not changeset['new_previous']
                  and not c['pairs']['loss'] and not c['first']['loss'])
        gates[key] = [success,int(basic),int(strict)]
    return dict(calls=counts,changes=changes,per_run=per_run,gates=gates,unique=unique,
                seal=LOCK,script=a.c.digest(Path(__file__)),corporate=None,delivery=None)


def summary(s):
    totals = defaultdict(Counter)
    examples = {}
    for mode in MODES:
        for arm in ARMS:
            key = mode+'/'+arm
            c,t = s['calls'][key],s['changes'][key]
            h = c['all']
            full,basic,strict = s['gates'][key]
            totals[batch(mode)+'/'+arm].update(n=1,full=full,basic=basic,strict=strict,
                gain=h['gain'],loss=h['loss'],new=t['new_previous'],lost_pairs=c['pairs']['loss'])
            if mode in ('clean','both_single/0','both_bursts/0','both_single/500','both_bursts/600'):
                examples[key] = [h['correct'],h['excluded'],h['gain'],h['loss'],t['new_clean'],
                    c['first']['correct'],c['pairs']['correct'],c['pair_q3']['correct'],
                    t['first_correct'],t['positive_correct'],full,basic,strict]
    return dict(seal=LOCK,sha256=digest(s),totals=totals,examples=examples,
                columns=['correct','excluded','gain','loss','new_vs_clean','first','pairs',
                         'q3_pairs','first_before','room','full','basic','strict'],
                unique=s['unique'],corporate=None,delivery=None)


def read():
    raw = zlib.decompress(b64decode(DEST.read_bytes().strip(),validate=True))
    s = json.loads(raw)
    check(s['seal']==LOCK and summary(s)==json.loads(INDEX.read_bytes()))
    return s


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    result = score(Path(sys.argv[1]))
    if len(sys.argv)==3:
        check(not DEST.exists() and not INDEX.exists())
        blob = json.dumps(result,sort_keys=True,separators=(',',':')).encode('ascii')
        DEST.write_bytes(b64encode(zlib.compress(blob,9))+b'\n')
        INDEX.write_bytes((json.dumps(summary(result),sort_keys=True,indent=2)+'\n').encode())
    check(result==read())
    print(digest(result))
