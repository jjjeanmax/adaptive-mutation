"""Causal identification and archive accounting, using no private data."""
import unittest
import reuse169 as m


def get(obj, host=0, status=200):
    return 'GET',host,obj,status


def match(library, seq, view='relative'):
    return list(m.infer(m.build(library, view), seq, view))


class Reuse(unittest.TestCase):
    def test_order_and_current_reply_hidden(self):
        library = {1:[get(3),get(7)], 2:[get(3,status=202),get(7)]}
        seen = []
        def stream():
            for e in library[1]:
                seen.append(e)
                yield e
        pred = m.infer(m.build(library,'relative_status'),stream(),'relative_status')
        self.assertEqual(next(pred), {1,2})
        self.assertEqual(len(seen),1)
        self.assertEqual(next(pred),{1})
        self.assertEqual(match(library,library[1]),[{1,2},{1,2}])

    def test_hidden_label_is_not_used_for_matching(self):
        library = {1:[get(3),get(7)], 2:[get(3),get(3)]}
        rename = {1:9, 2:8}
        renamed = {rename[k]:v for k,v in library.items()}
        for view in m.VIEWS:
            got = match(library,library[1],view)
            self.assertEqual(match(renamed,library[1],view),
                             [{rename[k] for k in row} for row in got])

    def test_no_hint_from_final_length(self):
        library = {0:[get(3)], 1:[get(3),get(7)]}
        self.assertEqual(match(library,library[0]),[{0,1}])
        self.assertEqual(match(library,library[1]),[{0,1},{1}])

    def test_stable_and_renamed(self):
        library = {1:[get(5),get(1)],2:[get(5),get(5)]}
        changed = [get(2,7),get(8,7)]
        self.assertEqual(match(library,changed),[{1,2},{1}])
        self.assertEqual(match(library,changed,'stable'),[set(),set()])
        self.assertEqual(match(library,[get(2,7),get(2,9)]),[{1,2},set()])

    def test_false_unique_and_missing_catalogue_item(self):
        self.assertEqual(m.outcomes({3},2,True)['wrong'],1)
        self.assertEqual(m.outcomes({3},2,True)['lost'],1)
        self.assertEqual(m.outcomes({3},2,False)['wrong'],1)
        self.assertEqual(m.outcomes({3},2,False)['lost'],0)
        self.assertEqual(m.outcomes({1,3},2,True)['lost'],1)
        self.assertEqual(m.outcomes({1,3},2,True)['multiple'],1)
        with self.assertRaises(ValueError):
            m.outcomes({2},2,False)

    def test_counterfactual_without_real_entry(self):
        self.assertEqual(m.outcomes({2,3},2,True)['alternative'],1)
        self.assertEqual(m.outcomes({1,2,3},2,True)['alternative'],0)
        self.assertEqual(m.outcomes({2},2,True)['alternative'],0)
        self.assertEqual(m.outcomes({1},2,False)['alternative'],0)

    def test_exhaustive_prefix_matches(self):
        from itertools import product
        rows = [get(1),get(2),get(1,status=502),('POST',2,3,200)]
        lib = dict(enumerate(product(rows,repeat=2)))
        for view in m.VIEWS:
            index = m.build(lib,view)
            for seq in lib.values():
                for j,actual in enumerate(m.infer(index,seq,view)):
                    def prefix(x):
                        return list(m.signals(x,view))[:2*j+1]
                    self.assertEqual(actual,{k for k,s in lib.items() if prefix(s)==prefix(seq)})

    def test_archived_partitions(self):
        data = m.read('reuse169')
        self.assertEqual(data['pins'],m.PINS)
        self.assertIsNone(data['verified_task_purpose'])
        self.assertIsNone(data['incident_validation'])
        for group in ('usage','identification','forecasts'):
            for key,cell in data[group].items():
                segments = key.split('/')
                j = 0 if group=='usage' else 1
                if len(segments)<=j or segments[j]!='all':
                    continue
                def piece(kind):
                    return data[group]['/'.join(segments[:j]+[kind]+segments[j+1:])]
                for k,v in cell.items():
                    self.assertEqual(sum(piece(s)[k] for s in m.KINDS),v)
                    self.assertEqual(piece('same')[k]+piece('nonidentical')[k],v)
        for view in m.VIEWS:
            rows = data['identification']
            for cat in (*m.KINDS,'all','nonidentical'):
                base = view+'/'+cat+'/'
                whole = rows[base+'all']
                for k,v in whole.items():
                    self.assertEqual(rows[base+'first'][k]+rows[base+'later'][k],v)
                self.assertEqual(whole['n'],data['usage'][cat]['n'])
                self.assertEqual(whole['known'],whole['lost']+whole['retained'])


if __name__ == '__main__':
    unittest.main()
