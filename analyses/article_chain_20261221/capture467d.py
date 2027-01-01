"""Post-selection countercheck against the direct preparation rule from 462.

Same service and independent receiver as in 467c. No new incident labels.
"""
from collections import Counter
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture467c import tasks, train, sources, require, Guard, load, seal_digest
from phase_projection462 import Prior
from capture467 import coarse


class PriorGate:
    def __init__(self, retained):
        self.vote = Prior(retained)

    def begin(self, op):
        x = coarse(op)
        # 462 uses the state established by previous completions.
        if x == 'R':
            mask = 32 if self.vote.prepare()[1] else 1
        else:
            mask = 63
        # The direct rule uses no predicted phases.
        self.vote.begin(x)
        return mask, mask == 32

    def finish(self, code):
        self.vote.finish(code)


def run(rows, rule, tables, retained, censored):
    # Re-enact the source decision and an independent SQLite receiver with
    # actual values, without modifying or timing the 467c implementation.
    from contextlib import closing
    import sqlite3
    states = [PriorGate(retained) if rule == 'prior' else Guard(tables, rule)
              for _ in range(2)]
    out = []
    with closing(sqlite3.connect(':memory:')) as db, closing(sqlite3.connect(':memory:')) as sink:
        db.executescript('create table source(slot primary key, v); insert into source values(0,2187),(1,2187);')
        sink.executescript('''
          create table inbox(id integer primary key,slot integer,v integer);
          create table receipt(id integer primary key,slot integer,v integer);
          create trigger delivered after insert on inbox begin
            insert into receipt values(new.id,new.slot,new.v);
          end;
        ''')
        count = [0,0]
        for j,(i,o,k) in enumerate(rows):
            lane = states[i]
            _, deny = lane.begin(o)
            out.append(deny)
            if not deny and o=='R' and k==200:
                value = db.execute('select v from source where slot=?',(i,)).fetchone()[0]
                sink.execute('insert into inbox values(?,?,?)',(j,i,value))
            count[i] += 1
            hidden = censored == 'fifth' and count[i]%5 == 0 or censored == 'none'
            lane.finish(None if hidden or deny else k)
        sink.commit()
        receipt = sink.execute('select * from receipt order by id').fetchall()
    require(receipt == [(j,i,2187) for j,(i,o,k) in enumerate(rows)
                        if not out[j] and o=='R' and k==200])
    return out, [j for j,i,v in receipt]


def measure():
    from collections import defaultdict
    lines = [line for _,line in sources()]
    tables, _ = train(lines)
    # The direct branch in Prior is a separate automaton driven only by
    # observed codes and symbols, independent of all phase predictions.
    empty = lambda h,o: 63
    by = defaultdict(Counter)
    paired = defaultdict(Counter)
    index = []
    for key, rows, labels, _ in tasks(False):
        group = key[0]
        wanted = {q:[j for j,(i,o,k) in enumerate(rows) if o=='R' and k==200 and labels[j]==q]
                  for q in (0,5)}
        for mode in ('full','fifth','none'):
            decisions = {}
            for r in ('prior','six','suffix'):
                flags, got = run(rows, r, tables, empty, mode)
                decisions[r] = flags, set(got)
                index.append(seal_digest((key, mode, r, flags, got)))
            for q, ids in wanted.items():
                if not ids:
                    continue
                wins = {}
                for r, (flags, got) in decisions.items():
                    lost = sum(j not in got for j in ids)
                    wins[r] = int(lost == len(ids) if q==5 else lost==0)
                    by[f'{group}/{mode}/{r}/q{q}'].update(
                        n=1,requests=len(ids),lost=lost,good=wins[r],
                        first_lost=int(flags[ids[0]]),
                        changed=sum(flags[j]!=decisions['six'][0][j] for j in ids))
                for r in ('prior','suffix'):
                    diff = wins['six']-wins[r]
                    paired[f'{group}/{mode}/{r}/q{q}'].update(n=1,up=int(diff>0),down=int(diff<0))
    return dict(by=by,pairs=paired,outputs=seal_digest(index))


def check(doc):
    before = load('results467c.json')
    for key,row in doc['by'].items():
        group, mode, r, q = key.split('/')
        if mode=='full' and r!='prior' or mode=='none' and r=='six' or r=='suffix':
            old = before['targets']['/'.join((group,'no_codes' if r=='six' and mode=='none' else r,q))]
            require(all(old[s] == row[s] for s in ('n','requests','lost','good','first_lost')))
        if r!='six':
            a = doc['by'][f'{group}/{mode}/six/{q}']
            delta = doc['pairs'][key]
            require(delta['up']-delta['down']==a['good']-row['good'])
        require(row['lost']<=row['requests'] and row['good']<=row['n'])
        if mode=='none' and r=='prior':
            require(row['lost']==0)
    require(len(doc['by'])==72 and len(doc['pairs'])==48)


if __name__ == '__main__':
    require(sys.argv[1:] in (['--audit'],['--collect'],['--verify']))
    result = HERE/'results467d.json'
    if sys.argv[1]!='--audit':
        doc = measure()
        check(doc)
        if sys.argv[1]=='--collect':
            with result.open('x',encoding='utf8',newline='\n') as f:
                json.dump(doc,f,sort_keys=True,separators=(',',':'))
                f.write('\n')
        require(doc == load(result.name))
    check(load(result.name))
    print('467d direct preparation and feedback verified')
