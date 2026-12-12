import unittest

from .journal import classify_source, clocks, number_children


class JournalBindings(unittest.TestCase):
    def test_identifiers_do_not_cross_parent_or_roles(self):
        used=set()
        self.assertEqual(number_children('s','p','e',['1','2','3','4'],used)['2'],2)
        with self.assertRaises(ValueError):
            number_children('p','q','x',['a','b','c','d'],used)
        with self.assertRaises(ValueError):
            number_children('j','j','k',['u','v','w','z'],set())

    def test_clock_attestations_must_cover_all_roles_and_boot(self):
        boot='a'*64
        names=['coordinator','worker','observer','receiver']
        rows=[dict(role=r,implementation='QueryPerformanceCounter()',boot_domain_sha256=boot,
                   nominal_resolution_s=1e-7,sample_ns=10) for r in names]
        meta={'clock_attestations':rows,'clock_domain':'QPC/'+boot,'origin_ns':20}
        clocks(meta)
        rows[0]['role']='receiver'
        with self.assertRaises(ValueError):
            clocks(meta)

    def test_wrong_epoch_child_or_end_cannot_cross_the_queues(self):
        group=('s','p','epoch')
        stage=[{'resource':'shelf','worker':{'begin_ns':10,'end_ns':18}}]
        ev=dict(sid='s',parent_task='p',child='c',kind='enroll',source_ns=8)
        snap=dict(ev,kind='snapshot',source_ns=11,revision=1,items=[['A','c',3,['s','epoch','A','c',3,10,1]]])
        end=dict(ev,kind='finish',source_ns=18)
        self.assertEqual(classify_source([ev,snap,end],group,stage,{'c':1})[2]['c'],1)
        for invalid in [dict(end,source_ns=19),dict(snap,child='foreign'),dict(snap,items=[['A','c',3,['s','other','A','c',3,10,1]]])]:
            with self.assertRaises(ValueError):
                classify_source([ev,invalid],group,stage,{'c':1})


if __name__=='__main__':
    unittest.main()
