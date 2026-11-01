import contextlib,copy,io,json,tempfile,unittest
from pathlib import Path
import article1_final_plan as m

class PlanTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.src=Path(m.__file__).with_name('ARTICLE1_FINAL_PROTOCOL.json')
        cls.p=m.load_protocol(cls.src);cls.plan=m.make_plan(cls.p)
    def test_protocol_hash(self):
        self.assertEqual(m.digest(self.src.read_bytes()),m.EXPECTED_PROTOCOL_SHA256)
    def test_240_unique(self):
        self.assertEqual(len(self.plan),240);self.assertEqual(len({x['run_id'] for x in self.plan}),240)
    def test_validation(self):m.validate_plan(self.plan,self.p)
    def test_deterministic(self):self.assertEqual(m.encode_plan(self.plan),m.encode_plan(m.make_plan(self.p)))
    def test_each_condition_30(self):
        for s in self.p['strategies']:
            for mode in self.p['infrastructure_conditions']:
                self.assertEqual(sum(x['strategy']==s and x['mode']==mode for x in self.plan),30)
    def test_switch_count(self):self.assertEqual(sum(x['actual_network_switch'] for x in self.plan),120)
    def test_only_two_clients(self):self.assertEqual(self.p['workload']['concurrent_legitimate_clients'],1)
    def test_blocks_different_order(self):
        orders=[tuple(x['strategy']+'/'+x['mode'] for x in self.plan if x['block']==b) for b in range(1,31)]
        self.assertGreater(len(set(orders)),25)
    def test_same_phases(self):
        for b in range(1,31):
            self.assertEqual(len({x['probe_phase_s'] for x in self.plan if x['block']==b}),1)
            self.assertEqual(len({x['legitimate_phase_s'] for x in self.plan if x['block']==b}),1)
    def test_grid_denominator(self):
        for row in self.plan:
            for field in ['probe_phase_s','legitimate_phase_s']:
                grid=[row[field]+.5*k for k in range(60)]
                self.assertEqual(sum(10<=t<30 for t in grid),40)
                self.assertTrue(all(0<=t<30 for t in grid))
    def test_changed_protocol_refused(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/'p.json';p.write_bytes(self.src.read_bytes()+b' ')
            with self.assertRaises(ValueError):m.load_protocol(p)
    def test_missing_run_refused(self):
        with self.assertRaises(ValueError):m.validate_plan(self.plan[:-1],self.p)
    def test_duplicate_refused(self):
        x=copy.deepcopy(self.plan);x[1]=x[0]
        with self.assertRaises(ValueError):m.validate_plan(x,self.p)
    def test_bad_phase_refused(self):
        x=copy.deepcopy(self.plan);x[0]['probe_phase_s']=.5
        with self.assertRaises(ValueError):m.validate_plan(x,self.p)
    def test_export_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as td,contextlib.redirect_stdout(io.StringIO()):
            p=Path(td)/'new'
            self.assertEqual(m.main(['--protocol',str(self.src),'--output',str(p)]),0)
            before={x.name:x.read_bytes() for x in p.iterdir()}
            self.assertEqual(m.main(['--protocol',str(self.src),'--output',str(p)]),2)
            self.assertEqual(before,{x.name:x.read_bytes() for x in p.iterdir()})
    def test_check_no_output_directory(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(m.main(['--protocol',str(self.src),'--check']),0)
        self.assertFalse(json.loads(out.getvalue())['new_network_experiments_started'])

if __name__=='__main__':unittest.main()
