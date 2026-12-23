from copy import deepcopy
from unittest import TestCase
from verify import archives, deadline_stage, HERE, load, pins, SEALS, summary, verify_events


class FileAudit(TestCase):
    def test_reproduction(self):
        for node,correct,late in [('observed',1500,0), ('observed_mtd',1476,48)]:
            out = summary(load(node))
            self.assertEqual(out['current']['both']['total'], [correct,0,2400-correct])
            self.assertEqual(out['current']['both']['scenario']['collision'], [0,0,600])
            self.assertEqual(out['current']['both']['passed'], [])
            self.assertEqual(out['late'],late)
            self.assertEqual(out['packets']['timely'],1200-late//2)
            self.assertEqual(out['final']['both']['total'][1],300 if late == 0 else 288)

    @classmethod
    def setUpClass(cls):
        sessions,tables = archives('observed', base=HERE, seals=SEALS, sources=pins)
        cls.products = tables[2]
        cls.session = next(s for s in sessions if s[0][3]=='collision')

    def test_omitted_same_size(self):
        spec,frames,refs,_ = deepcopy(self.session)
        sizes = frames[0]['rows'][0]['witness']['sizes']
        sizes[next(iter(sizes))] = 0
        with self.assertRaisesRegex(ValueError, 'size'):
            verify_events(spec[3], frames[0], refs[0], self.products)

    def test_reinsert_hidden_change(self):
        spec,frames,refs,_ = deepcopy(self.session)
        frames[0]['rows'][0]['witness']['changed'].extend(refs[0]['first'])
        with self.assertRaisesRegex(ValueError, 'event stream'):
            verify_events(spec[3], frames[0], refs[0], self.products)

    def test_start_after_write(self):
        spec,frames,refs,_ = deepcopy(self.session)
        frames[0]['rows'][0]['witness']['armed'] = frames[0]['tick']
        with self.assertRaisesRegex(ValueError, 'time'):
            verify_events(spec[3], frames[0], refs[0], self.products)

    def test_consumer_deadline(self):
        _,frames,_,acks = deepcopy(self.session)
        acks[0]['applied'] = frames[0]['begin'] + 250_000_000
        self.assertEqual(deadline_stage(frames[0],acks[0]), 'consumer')

    def test_isolated_and_common_relabelling(self):
        from sensitivity import sensitivity
        for node,n in [('observed',600),('observed_mtd',590)]:
            data = sensitivity(node)
            for name in ('event','size'):
                self.assertEqual(data[name]['both']['open'],n)
            self.assertEqual(data['size']['size']['excluded'],n)
            self.assertEqual(data['event']['size']['right'],n)
            self.assertEqual(data['shared']['both']['excluded'],n)
            self.assertEqual(data['shared']['both']['late'],600-n)
