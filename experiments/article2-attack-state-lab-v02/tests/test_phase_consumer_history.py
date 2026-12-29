import unittest

from phase_consumer_history import (ConsumerIndex, Task, Previous, Product, UNKNOWN,
    latest, active_version, estimate, product_context, repeated)


class TestReceiver(unittest.TestCase):
    def setUp(self):
        self.t=Task('receiver','v3','amd64',100)
        self.p=Previous('receiver','v2','amd64',51,50,53,True,('libevent-dev','liblzma5'))
        self.parts=(('core',100,'a'*64),('data',200,'b'*64))
        self.idx=ConsumerIndex('receiver','v2','amd64',70,tuple(
            Product(*p,i==0) for i,p in enumerate(self.parts)))

    def test_require_exact_product(self):
        self.assertEqual(product_context(self.t,self.p,self.parts,self.idx,'event'),'event')
        self.assertEqual(product_context(self.t,self.p,self.parts,self.idx,'unknown'),'unknown')

    def test_metadata_sibling(self):
        for subset in [(),self.idx.products[1:],self.idx.products[:1]]:
            self.assertEqual(product_context(self.t,self.p,self.parts,
                self.idx._replace(products=subset),'event'),'unknown')

    def test_exact_only(self):
        for mismatch in [dict(length=99),dict(checksum='b'*64),dict(unit='wrong')]:
            first=self.idx.products[0]._replace(**mismatch)
            self.assertEqual(product_context(self.t,self.p,self.parts,
                self.idx._replace(products=(first,self.idx.products[1])),'sound'),'unknown')

    def test_conflicting_versions(self):
        repeated_unit=self.idx.products[0]._replace(requires_legacy=False)
        self.assertEqual(product_context(self.t,self.p,self.parts,
            self.idx._replace(products=self.idx.products+(repeated_unit,)),'event'),'unknown')

    def test_wrong_revision_arch_and_late(self):
        for mismatch in [dict(consumer='other'),dict(architecture='other'),
                         dict(revision='v1'),dict(available=50),dict(available=100)]:
            self.assertEqual(product_context(self.t,self.p,self.parts,
                self.idx._replace(**mismatch),'event'),'unknown')

    def test_history(self):
        self.assertEqual(estimate(self.t,'v2',self.p),('event','xz'))
        self.assertEqual(estimate(self.t,'v2',self.p._replace(installed=('libevent-2.1-7t64',))),
                         ('event','xz'))
        self.assertEqual(estimate(self.t,'v2',self.p._replace(installed=('libevent-core-2.1-7',))),
                         ('event','event'))

    def test_advisory_must_be_available(self):
        self.assertEqual(repeated(self.t,'v2',self.p,'5.6.0-0.2',advisory_visible=False)[2],'unknown')
        self.assertEqual(repeated(self.t,'v2',self.p,'5.6.0-0.2',advisory_visible=True)[2],'xz')
        self.assertEqual(repeated(self.t,'v2',self.p,None,advisory_visible=True)[2],'unknown')

    def test_missing(self):
        for p in (None,False,self.p._replace(complete=False),self.p._replace(installed=()),
                  self.p._replace(received=50),self.p._replace(received=100),
                  self.p._replace(consumer='second'),self.p._replace(architecture='arm64'),
                  self.p._replace(revision='other')):
            self.assertEqual(estimate(self.t,'v2',p),UNKNOWN)

    def test_own_revision(self):
        self.assertEqual(estimate(self.t,'v3',self.p._replace(revision='v3')),UNKNOWN)

    def test_wrong_clock(self):
        self.assertIsNone(latest(None,()))
        self.assertIsNone(latest(4,[(1,0,'version')]))
        self.assertIsNone(latest(4,[(1,5,'version')]))
        self.assertIsNone(latest(4,[(1,1,'version')],complete=False))

    def test_refresh(self):
        calendar=[(2,None,'one'),(4,9,'two'),(20,None,'three')]
        self.assertEqual(active_version(3,calendar),'one')
        self.assertEqual(active_version(8,calendar),'two')
        self.assertIsNone(active_version(9,calendar))
        self.assertEqual(active_version(10,calendar),'one')
        self.assertEqual(active_version(10,calendar,lost_end=True),'two')
        self.assertIsNone(active_version(10,[(4,9,'two')]))

    def test_ties_and_reordering(self):
        self.assertIsNone(latest(5,[(1,1,'one'),(1,1,'two')]))
        self.assertEqual(latest(5,[(4,4,'new'),(2,3,'old'),(3,4,'later')]),'new')
        self.assertIsNone(latest(5,[(1,5,'old')]))
        self.assertEqual(latest(5,[(1,1,'old'),(5,5,'new')]),'old')


    def test_require_both_installation_and_declaration(self):
        from phase_consumer_history import joint_requirement
        for family in ('event', 'sound'):
            for installed in ('xz', family):
                for declared in ('xz', family):
                    result = joint_requirement(installed, declared, family=family, fallback=True)
                    self.assertEqual(result, family if installed == declared == family else 'xz')

    def test_missing_receiver_state(self):
        from phase_consumer_history import joint_requirement
        for fallback in (True, False):
            self.assertEqual(joint_requirement('unknown', 'event', family='event',
                                               fallback=fallback), 'unknown')
            self.assertEqual(joint_requirement('sound', 'unknown', family='sound',
                                               fallback=fallback), 'sound' if fallback else 'unknown')
            self.assertEqual(joint_requirement('sound', 'event', family='event',
                                               fallback=fallback), 'unknown')
        self.assertEqual(joint_requirement('xz', 'xz', family='other', fallback=True), 'unknown')
        self.assertEqual(joint_requirement('xz', 'xz', family='event', fallback=1), 'unknown')
