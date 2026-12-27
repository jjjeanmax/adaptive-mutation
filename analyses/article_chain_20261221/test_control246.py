"""Пересчёт основного опыта и отдельная проверка длинной истории."""
from collections import Counter
import json
from itertools import product
import sys
import unittest

import control246 as q
from control246 import check,cap,OPEN,CATALOG,Call,Result

def cycles():
    conn=q.database()
    model=cap.local.h.model()
    tables={k:cap.Evidence(v) for k,v in q.s.sealed()['models'].items()}
    summaries=Counter()
    for previous,length,width in product(range(1,9),range(1,6),range(1,4)):
        base,scope=q.AttemptHistory(model),cap.Attempt()
        at,before=0,'start'
        per=Counter()
        for cycle in range(previous+1):
            at+=1
            call=Call(str(at),before,'POST',0,OPEN)
            base.estimate(at,[call],None)
            row=conn.execute('INSERT INTO jobs(approved) VALUES(1)').lastrowid
            before='k'+str(row)
            base.close(at,[(call,Result(call.token,before,200,False),True)])
            scope.closed(at,[('POST',cap.Access(0,OPEN,99),200)])
            final=cycle==previous
            for i in range(5 if final else length):
                at+=1
                book=i%(width if final else 3)
                call=Call(str(at),before,'GET',0,CATALOG)
                event=cap.Access(0,CATALOG,book)
                (mask,answers),=q.prediction(base,scope,at,[call],[event],tables,False)
                values=conn.execute('SELECT sum(amount) FROM line WHERE book=?',(book,)).fetchone()
                check(values==(40*(book+1)+10,))
                base.close(at,[(call,Result(call.token,before,200,False),None)])
                scope.closed(at,[('GET',event,200)])
                if final:
                    per['n']+=1
                    per['eligible']+=int(mask&9==9)
                    per[f'base_{mask}']+=1
                    for mode,row in answers.items():
                        for arm,m in zip(cap.ARMS,row,strict=True):
                            per[f'{mode}/{arm}/new_q3']+=int(m==8 and mask!=8)
                            per[f'{mode}/{arm}/changed']+=int(m!=mask)
        summaries.update(per)
    conn.close()
    return dict(summaries)


class Control(unittest.TestCase):
    def test_exact(self):
        check(q.cap.verify_or_write(q.OUT,q.run(),False))

    def test_sealed(self):
        d=json.loads(q.OUT.read_bytes())
        self.assertEqual(q.s.LOCK,d['tables'])
        self.assertIsNone(d['corporate'])
        self.assertIsNone(d['delivery'])
        for k,r in d['results'].items():
            self.assertEqual(r['jobs'],243)
            self.assertEqual(r['n'],1215)
            self.assertEqual(r['eligible'],0)
            self.assertEqual(r['changed'],0)
            self.assertEqual(r['mask_2'],729 if k.startswith('tied/') else 972)

    def test_repeated(self):
        stats=cycles()
        self.assertEqual(stats['n'],600)
        self.assertEqual({k:v for k,v in stats.items() if k.startswith('base_')},
                         {'base_1':18,'base_32':42,'base_8':540})
        self.assertEqual(stats['eligible'],0)
        self.assertFalse(any(v for k,v in stats.items() if k.endswith(('changed','new_q3'))))


if __name__=='__main__':
    if sys.argv[1:]==['--cycles']:
        print(json.dumps(cycles(),sort_keys=True))
    else:
        unittest.main()
