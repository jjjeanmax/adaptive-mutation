"""Locate paired residuals by reference boundary and participant, only after sealing."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import json
from capture288 import HERE,a,b,check,unpack,verify_or_write
import score267b as labels
import score288 as s
import score288m as m
from phase_guarded_copy import combine


def audit(root):
    doc = s.load()
    check(a.c.digest(m.m.DEST)==m.LOCK)
    flags = json.loads(m.m.DEST.read_bytes())['flags']
    guard = HERE/'scores288g.json'
    check(a.c.digest(guard)=='7b545dbf88657a286a35ce57fe97e4902eee90ff930e2823d361b279b22c7f8f')
    target = json.loads(guard.read_bytes())['counts']['primary/all_192']
    labels.order.provenance(root)
    counts, unique, clients, windows = Counter(),defaultdict(set),defaultdict(Counter),defaultdict(Counter)
    examples = {}
    for i,rec in enumerate(a.ARCH.m.source(root)):
        refs = labels.reference(rec)
        tags = labels.order.ordering(rec)
        for j,row in enumerate(refs):
            w = windows[f'q{row[3]}']
            w['n']+=1
            w['positive']+=row[0]<row[1]
        for mode in b.MODES:
            if '/' not in mode:
                continue
            key = f'{i}/{mode}'
            base,opened,_ = unpack(doc['records'][key])
            bits = m.m.unpack(flags[key])
            for j,(row,x,y,f,tag) in enumerate(zip(refs,base,opened,bits,tags,strict=True)):
                q,who = row[3],row[2]
                z = combine(x,y,bool(f))
                if q==0:
                    g = clients[who]
                    g['n'] += 1
                    g['baseline_correct'] += x==1
                    g['guard_correct'] += z==1
                    g['baseline_excluded'] += not x&1
                    g['guard_excluded'] += not z&1
                if x & (1<<q) and not z & (1<<q):
                    label = f'{who}/q{q}/{tag}/mask{z}'
                    counts[label] += 1
                    unique[label].add((i,j))
                    if who == 'legit':
                        examples[f'{i}/{j}'] = dict(method=row[8][2], phase_mask=z,
                                                   positive_window=row[1]>row[0])
    check(sum(counts.values())==target['all']['new_exclusions'])
    check(sum(q['guard_excluded'] for q in clients.values())==target['q0']['excluded'])
    return dict(counts=counts, distinct={k:len(u) for k,u in unique.items()},
                q0_by_participant=clients, window_counts=windows, routine_changes=examples,
                guard=a.c.digest(guard), audit=a.c.digest(Path(__file__)))


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(HERE/'residuals288g.json',audit(Path(sys.argv[1])),len(sys.argv)>2))
