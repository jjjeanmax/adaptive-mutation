"""Recompute the evidence lookup and compare public captures without raw logs.

This checks arithmetic and the forecasts, not the independent truth of labels.
"""
from collections import Counter
import json
from pathlib import Path
import controls299
import capture299 as c
import combine299b as b
from verify298c import load, unpack, check

HERE = Path(__file__).resolve().parent


def solve(table, key, src):
    if key[-1]=='?':
        return [63,src,src,63],0
    pat = key
    while pat and pat not in table:
        pat = pat[2:]
    vote = table[pat][-1]
    supported = sum(1<<j for j in range(6) if vote[j]>0)
    mode = sum(1<<j for j in range(6) if vote[j]==max(vote))
    wider = src
    if not src & supported:
        wider |= supported
    if len(key)>1 and key[-3:] not in table:
        wider |= 1
    narrow = wider
    if (len(pat)>=5 and pat==key and supported & src and src!=63 and
            src & (src-1) and not supported & (supported-1)):
        narrow = supported
    return [supported,wider,narrow,mode],len(pat)//2+1


def verify():
    hashes = c.pins()
    src = load(c.DEST.name,b.PIN)
    check(hashes==src['pins'])
    tab = load(c.MODEL.name,c.PIN)['tables']
    previous = load(c.cap.DEST.name,c.d.BASE_SHA)
    stats = load('scores299.json','99ba86dbb9af99b8a6095e01e03e9995db16501be8351e61d004f3b106a06528')
    follow = load('checks299b.json','2a042aaefc9c4d4b2f77a080dc35534a5629ff5822043384fa54e65f0767e7d0')
    check(stats['forecast']==b.PIN and len(src['archive'])==588)
    for result in (stats['scripts'],follow['pins']):
        for name,value in result.items():
            check(c.a.c.digest(HERE/name)==value)
    counts,changed,unique = 0,Counter(),set()
    cache = {}
    for key,entry in src['archive'].items():
        base = unpack(previous['archive'].pop(key),len(previous['arms']))[0]
        columns = unpack(entry,18)
        check(columns[0]==base)
        for i,row in enumerate(zip(*columns,strict=True)):
            counts += 1
            ix = row[16]+256*row[17]
            if (ix,row[0]) not in cache:
                full = src['book'][ix]
                merged = full.replace('J','F').replace('H','F')
                vals,levels = [row[0]],[]
                for view,pat in [('kind',full[-1]),('merged',merged),('split',full)]:
                    result,level = solve(tab[view],pat,row[0])
                    vals.extend(result)
                    levels.append(level)
                cache[ix,row[0]] = tuple(vals+levels)
            check(row[:16]==cache[ix,row[0]])
            if row[2]!=row[0]:
                unique.add((key.split('/')[0],i))
            for j in range(1,13):
                if row[j]!=row[0]:
                    changed[j] += 1
    check(counts==298312 and not previous['archive'] and len(unique)==1)
    for j,name in enumerate(src['arms']):
        for view in ('primary','ordered'):
            rec = stats['totals'][name+'/'+view]
            check(rec.get('changed',0)==changed[j])
            check(rec['n']==counts and rec['full']==196)
            check(rec['correct']==stats['totals']['base/'+view]['correct']
                  +rec.get('gained',0)-rec.get('lost',0))
            check(sum(r['n'] for r in stats['phase'][name+'/'+view])==counts)
    check(json.loads(json.dumps(controls299.compute(tab)))==stats['control'])
    for k,v in b.summarize(tab).items():
        check(json.loads(json.dumps(v))==follow[k])
    print(counts,'rows, all 13 outputs, controls replayed. Labels require R08B.')


if __name__=='__main__':
    verify()
