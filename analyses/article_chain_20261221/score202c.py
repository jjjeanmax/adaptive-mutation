"""Audit precomputed idle cuts against the separate episode clock."""
import base64
from collections import Counter, defaultdict
from pathlib import Path
import sys
import zlib
import predict202c as trial
from score200c import SEAL as PRIOR, unpack
from score202b import SEAL as EARLY
from score138 import clock
from score202 import check,c,HERE,b,digest,MODES,archives,save

SEAL = '32b6dc21a0b0d40a4031eb303be451d804649964cea46f003f9f869e87349034'
NAMES = ('base','two','split_base','split_two')


def cuts(rec,raw,refs,marked):
    starts = [clock(x['started_s']) for x in rec['episodes']]
    prev = {}
    counts = Counter()
    for t,batch in c.r.batches(raw):
        seen = set()
        for j,x,_ in batch:
            k = x.query.before
            gap = k in prev and t-prev[k][0]>250_000_000
            check(marked[j]==int(gap))
            if k in seen:
                continue
            seen.add(k)
            if k not in prev:
                continue
            kind = refs[j][2]
            crossed = kind=='agent' and any(prev[k][1]<v<=refs[j][0] for v in starts)
            counts.update(cuts=int(gap),routine=int(gap and kind=='legit'),
                          episode=int(crossed),hit=int(gap and crossed),
                          within=int(gap and not crossed and kind=='agent'))
        for j,_,link in batch:
            prev[link.after] = t,refs[j][0]
    return counts


def report(root):
    for stem,chk in (('stream200',PRIOR),('sealed202b',EARLY),('sealed202c',SEAL)):
        check(digest(HERE/(stem+'.json'))==chk)
    initial = c.read('stream200')['records']
    flags = c.read('sealed202b')['records']
    data = c.read('sealed202c')
    check(data['pins']==trial.pins())
    counts = defaultdict(lambda:defaultdict(Counter))
    breaks = Counter()
    for i,rec in enumerate(archives.m.source(root)):
        raw = archives.m.incoming(rec)
        refs = b.reference(rec)
        first = b.firsts(rec,refs)
        pairs,_ = b.groups(refs)
        n,rows = flags[f'r08b/{i}']
        check(n==len(raw)==len(refs))
        marks = dict(rows)
        for mode in MODES:
            columns = data['records'].pop(f'{mode}/{i}')
            gap = zlib.decompress(base64.b64decode(columns.pop(2),validate=True))
            check(len(gap)==n)
            cut = cuts(rec,raw,refs,gap)
            if mode==MODES[0]:
                breaks.update(cut)
                previous_gap = gap
            else:
                check(gap==previous_gap)
            values = [unpack({'masks':v},n) for v in columns]
            original = unpack({'masks':initial[f'{mode}/{i}/true']['columns'][1]},n)
            check(original==values[0])
            check(all(values[1][j]==(3 if a==2 and marks[j]&4 else a)
                      for j,a in enumerate(original)))
            for k,(name,masks) in enumerate(zip(NAMES,values,strict=True)):
                cells = counts[mode+'/'+name]
                prior = values[k%2]
                for j,(a,x) in enumerate(zip(masks,prior,strict=True)):
                    q = refs[j][3]
                    target = 1<<q
                    keys = ['all',f'q{q}']
                    if j in first:
                        keys.extend(['first',f'first_q{q}'])
                    for key in keys:
                        cells[key].update(n=1,correct=int(a==target),excluded=int(not a&target),
                            changed=int(x!=a),new=int(bool(x&target) and not a&target),
                            lost=int(x==target and a!=target),added=int(a==target and x!=target),
                            restored=int(not x&target and bool(a&target)))
                for q,left,right,_ in pairs:
                    for key in ('pairs',f'pair_q{q}'):
                        cells[key].update(n=1,correct=int(masks[left]==1 and masks[right]==1<<q))
    check(not data['records'])
    return dict(seal=SEAL,groups=breaks,counts=counts,external_incidents=None,live_delivery=None)


if __name__ == '__main__':
    save('score202c',report(Path(sys.argv[1])),sys.argv[2:])
