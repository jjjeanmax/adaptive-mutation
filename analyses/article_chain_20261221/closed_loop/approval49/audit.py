"""Reconstruct every observer input from the frozen journal and receiver database."""
from collections import Counter
import json
from types import SimpleNamespace
from contrast26.run import isolated
from ledger48 import audit as previous, observer as base, layout
from approval49 import observer, run
from reservation.sink import check

OBS = run.BASE/'observed'
load = isolated(previous.load,run=run)


def reconcile(data,before,after):
    for table,n in (('decisions',4*layout.N),('head',layout.N)):
        sql = 'SELECT * FROM '+table+' ORDER BY rowid'
        rows = before.execute(sql).fetchall()
        check(len(rows)==n and rows==after.execute(sql).fetchall())
    positions = previous.inventory(before,after,data['allocation'])
    packets, seen, endings = {},set(),{}
    for item in data['truth'][1:]:
        box, who = item['job']['target'],item['identity']
        ref, version = before.execute(
            'SELECT ref,version FROM positions JOIN head USING(ref) WHERE box=?',(box,)).fetchone()
        check(ref not in seen and version==4)
        seen.add(ref)
        events = before.execute('SELECT seq,parent,event,destination FROM decisions '
                                'WHERE ref=? ORDER BY seq',(ref,)).fetchall()
        pair = [k for k, in before.execute(
            'SELECT box FROM positions WHERE ref=? ORDER BY box',(ref,))]
        g = data['allocation'][item['block']*len(layout.CASES)+layout.CASES.index(item['case'])]
        a,b = next(p for p in g['pairs'] if box in p)
        check(sorted((a,b))==pair and g['link']==item['link'])
        end = events[-1][2]
        check(endings.setdefault((item['block'],item['case']),end)==end)
        check(end in {'missing':('close',),'aligned':('close','cancel'),
                      'rerouted':('confirm',)}[g['link']])
        check(events==[(1,0,'issue',a),(2,1,'propose',b),
                       (3,2,'reject' if end=='close' else 'accept',b),(4,3,end,b)])
        check(item['expected']==(b if end=='confirm' else a))
        packets[box] = dict(movements=positions[box],history=dict(
            pair=pair, ref=ref, version=version, events=list(map(list,events)), box=box,binding=who))
    for kind in layout.KINDS:
        for case in layout.CASES:
            check(Counter(endings[i,case] for i,v in enumerate(layout.BLOCKS) if v[0]==kind)
                  == Counter(close=2,cancel=1,confirm=1))
    adapter = SimpleNamespace(view=base.view,action=base.action,estimate=observer.estimate)
    replay = isolated(previous.reconcile,observer=adapter,inventory=lambda *args:packets)
    return replay(data,before,after)


report = isolated(previous.report,load=load,reconcile=reconcile)


if __name__=='__main__':
    expected = json.loads((run.BASE/'result.json').read_bytes())
    actual = report(OBS,expected['pin'],expected['index'])
    check(actual==expected)
    print('Verified', actual['episodes'], 'episodes,', actual['calls'], 'exchanges,',
          actual['sqlite_rows'], 'recipient rows')
