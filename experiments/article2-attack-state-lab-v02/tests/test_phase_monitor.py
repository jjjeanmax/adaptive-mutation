"""Passive monitor and receiver contracts using synthetic task-local records."""
from io import BytesIO
import unittest

from phase_monitor import Monitor, Receiver, View, observations, serve
from phase_replay.blind_windows import pack, parse


KEY = dict(session='012345678901',task='012345678912')
OTHER = dict(KEY,task='098765432101')
ELSEWHERE = dict(KEY,session='998877665544')
SOURCES = dict(http=True,auth=True,flow=True)
ALL = tuple(range(6))
STEP = 50_000_000
CUT = 200_000_000
LIMIT = CUT+250_000_000


def event(ns):
    return dict(source='auth',success=True,occurred_ns=ns,received_ns=ns)


def row(i=4,scope=KEY,**fields):
    item = dict(scope,tick=i,sources=SOURCES,events=[event(i*STEP-1)],final=False)
    return dict(item,**fields)


def packet(i,*replies,scope=KEY,source='observed',final=False):
    return dict(scope,tick=i,mode='agree',source=source,final=final,responses=list(replies))


class ReceiverTests(unittest.TestCase):
    def test_expiry_from_requested_cut_even_after_delayed_reply_and_heartbeat(self):
        r = Receiver()
        self.assertEqual(r.current(**KEY,now_ns=0),View(ALL,'no_reply'))
        r.receive(packet(4),CUT)
        view = r.receive(packet(5,[4,3,'observed']),LIMIT-2)
        self.assertEqual(view,View((3,),'observed',CUT,LIMIT-2,LIMIT))
        self.assertEqual(r.receive(packet(6),LIMIT-1),view)
        expired = View(ALL,'expired',CUT,LIMIT-2,LIMIT)
        for now in (LIMIT,LIMIT+1):
            self.assertEqual(r.current(**KEY,now_ns=now),expired)
        for now in (LIMIT-1,LIMIT,LIMIT+1):
            late = Receiver().receive(packet(4,[4,5,'observed']),now)
            self.assertEqual(late.possible,(5,) if now<LIMIT else ALL)
            self.assertEqual(late.expires_ns,LIMIT)

    def test_newest_request_wins_even_with_simultaneous_or_reversed_delivery(self):
        r = Receiver()
        r.receive(packet(4),CUT)
        first = r.receive(packet(5,[5,1,'observed']),300_000_000)
        self.assertEqual(r.receive(packet(6,[4,3,'observed']),300_000_000),first)
        second = r.receive(packet(7,[7,4,'observed'],[6,6,'uncertain']),350_000_000)
        self.assertEqual(second,View((4,),'observed',350_000_000,350_000_000,600_000_000))
        self.assertEqual(r.receive(packet(8),400_000_000),second)
        uncertain = r.receive(packet(9,[8,6,'uncertain']),450_000_000)
        self.assertEqual(uncertain,View(ALL,'uncertain',400_000_000,450_000_000,650_000_000))

    def test_final_discards_even_a_last_definite_answer_and_cannot_reopen(self):
        r = Receiver()
        r.receive(packet(4,[4,1,'observed']),CUT)
        r.receive(packet(5),5*STEP)
        msg = packet(6,[5,0,'observed'],[6,6,'no_followup'],final=True)
        ended = r.receive(msg,6*STEP)
        self.assertEqual(ended,View(ALL,'observation_ended',received_ns=6*STEP))
        self.assertEqual(r.current(**KEY,now_ns=20*STEP),ended)
        for i in (4,7):
            with self.assertRaises(ValueError):
                r.receive(packet(i),20*STEP)

    def test_lost_packet_invalidates_only_affected_scope(self):
        r = Receiver()
        for scope,q in [(KEY,3),(OTHER,0),(ELSEWHERE,5)]:
            r.receive(packet(4,[4,q,'observed'],scope=scope),CUT)
        gap = r.receive(packet(6,[6,2,'observed']),6*STEP)
        self.assertEqual((gap.possible,gap.reason),(ALL,'delivery_gap'))
        self.assertEqual(r.current(**KEY,now_ns=6*STEP),gap)
        for scope,q in [(OTHER,0),(ELSEWHERE,5)]:
            self.assertEqual(r.receive(packet(5,scope=scope),5*STEP).possible,(q,))
        self.assertEqual(Receiver().receive(packet(5),5*STEP).reason,'delivery_gap')

    def test_only_a_request_strictly_after_gap_can_restore_decision(self):
        r = Receiver()
        r.receive(packet(4,[4,5,'observed']),CUT)
        gap = r.receive(packet(6),6*STEP)
        self.assertEqual(r.receive(packet(7,[5,1,'observed']),7*STEP),gap)
        self.assertEqual(r.receive(packet(8,[6,2,'observed']),8*STEP),gap)
        view = r.receive(packet(9,[7,3,'observed']),9*STEP)
        self.assertEqual(view,View((3,),'observed',7*STEP,9*STEP,12*STEP))

    def test_retired_replies_are_optional_bounded_and_validated_once(self):
        r = Receiver()
        r.receive(packet(4,[4,0,'observed']),CUT)
        for bad in (packet(6,[4,3,'observed']),packet(6,[5,2,'uncertain']),
                    packet(6,[6,2,'observed'],[6,1,'observed'])):
            with self.assertRaises(ValueError):
                r.receive(bad,6*STEP)
        r.receive(packet(6),6*STEP)
        for bad in (packet(7,[6,1,'observed'],[6,0,'observed']),
                    packet(7,[6,6,'observed']),packet(7,[7,6,'uncertain'])):
            with self.assertRaises(ValueError):
                r.receive(bad,7*STEP)
        current = r.receive(packet(7,[7,3,'observed'],[6,2,'observed']),7*STEP)
        self.assertEqual(current.possible,(3,))
        for i in (5,6):
            with self.assertRaises(ValueError):
                r.receive(packet(8,[i,1,'observed']),8*STEP)
        self.assertEqual(r.receive(packet(8),8*STEP),current)
        r.receive(packet(9),9*STEP)
        with self.assertRaises(ValueError):
            r.receive(packet(10),10*STEP)
        self.assertEqual(r.receive(packet(10,[8,6,'uncertain']),10*STEP).possible,ALL)

    def test_repeated_gap_and_final_after_gap(self):
        r = Receiver()
        self.assertEqual(r.receive(packet(50),50*STEP).reason,'delivery_gap')
        self.assertEqual(r.receive(packet(51,[51,4,'observed']),51*STEP).possible,(4,))
        self.assertEqual(r.receive(packet(53,[53,5,'observed']),53*STEP).reason,'delivery_gap')
        self.assertEqual(r.receive(packet(55),55*STEP).reason,'delivery_gap')
        with self.assertRaises(ValueError):
            r.receive(packet(56,[55,6,'no_followup'],final=True),56*STEP)
        closed = r.receive(packet(56,[55,6,'no_followup'],[56,6,'no_followup'],final=True),56*STEP)
        self.assertEqual(closed.reason,'observation_ended')
        with self.assertRaises(ValueError):
            r.receive(packet(57),57*STEP)
        last = packet(6,[4,6,'uncertain'],[6,6,'no_followup'],final=True)
        self.assertEqual(Receiver().receive(last,6*STEP).reason,'observation_ended')

    def test_delayed_reply_from_seen_pending_request_at_gap(self):
        r = Receiver()
        r.receive(packet(4),4*STEP)
        gap = r.receive(packet(6,[4,3,'observed'],[5,3,'observed']),6*STEP)
        self.assertEqual(gap.possible,ALL)
        with self.assertRaises(ValueError):
            r.receive(packet(7,[5,3,'observed']),7*STEP)
        self.assertEqual(r.receive(packet(7,[6,3,'observed']),7*STEP),gap)
        self.assertEqual(r.receive(packet(8,[7,2,'observed']),8*STEP).possible,(2,))

    def test_rejected_envelope_or_reply_does_not_consume_request(self):
        r = Receiver()
        r.receive(packet(4),6*STEP)
        valid = packet(5,[4,0,'observed'])
        for bad in (dict(valid,mode='three'),dict(valid,phase=1),packet(4),
                    packet(5,[3,0,'observed']),packet(5,[4,True,'observed']),
                    packet(5,[4,0,'observed'],[4,1,'observed']),
                    packet(5,[4,6,'no_followup']),packet(5,[5,6,'uncertain']),
                    packet(5,[4,1,'observed'],source='empty_window'),
                    packet(5,[4,6,'missing_source'],source='missing_source'),
                    packet(5,[4,0,'observed'],final=True)):
            with self.subTest(message=bad), self.assertRaises(ValueError):
                r.receive(bad,6*STEP)
        for at in (6*STEP-1, float(6*STEP),True):
            with self.assertRaises(ValueError):
                r.receive(valid,at)
            with self.assertRaises(ValueError):
                r.current(**KEY,now_ns=at)
        with self.assertRaises(ValueError):
            Receiver().receive(packet(4),CUT-1)
        self.assertEqual(r.receive(valid,6*STEP).possible,(0,))
        with self.assertRaises(ValueError):
            r.receive(packet(6,[4,0,'observed']),6*STEP)

    def test_pending_requires_reply_within_two_further_ticks(self):
        r = Receiver()
        r.receive(packet(4),CUT)
        r.receive(packet(5),5*STEP)
        with self.assertRaises(ValueError):
            r.receive(packet(6),6*STEP)
        self.assertEqual(r.receive(packet(6,[4,6,'uncertain']),6*STEP).reason,'uncertain')


class MonitorTests(unittest.TestCase):
    def test_all_delivery_subsets_of_a_short_monitor_stream(self):
        m = Monitor()
        packets = [m.update(row(i,final=i==12)) for i in range(4,13)]
        for mask in range(1<<len(packets)):
            r = Receiver()
            last,barrier = 3,3
            for index,msg in enumerate(packets):
                if not mask & (1<<index):
                    continue
                i = msg['tick']
                if i!=last+1:
                    barrier = i
                view = r.receive(msg,i*STEP)
                if msg['final']:
                    self.assertEqual(view.reason,'observation_ended')
                elif len(view.possible)==1:
                    self.assertGreater(view.request_ns,barrier*STEP)
                last = i

    def test_half_open_receipt_window_and_order_in_integer_ns(self):
        observations(row(events=[event(0),event(CUT-1)]))
        observations(row(5,events=[dict(event(CUT),occurred_ns=1),event(CUT)]))
        observations(row(8,events=[event(7*STEP),event(8*STEP-1)]))
        for events in ([event(CUT-1)],[event(5*STEP)],[event(CUT+1),event(CUT)],
                       [dict(event(CUT),occurred_ns=CUT+1)],[event(float(CUT))],
                       [dict(event(CUT),occurred_ns=False)]):
            with self.subTest(events=events), self.assertRaises(ValueError):
                observations(row(5,events=events))

    def test_no_labels_or_unverified_event_fields(self):
        http = dict(source='http',method='GET',status=200,bytes=25,local_ref=[1,4],
                    occurred_ns=0,received_ns=CUT-1)
        observations(row(events=[http]))
        for bad in (row(phase=3),row(incident=True),row(events=[dict(http,purpose='task')]),
                    row(events=[dict(http,local_ref=[1,True])]),row(events=[dict(event(1),task=2)]),
                    row(sources=dict(SOURCES,label=False)),row(sources=dict(SOURCES,auth=False)),
                    row(sources=dict(SOURCES,http=0)),row(task=''),row(3),row(final=1)):
            with self.subTest(record=bad), self.assertRaises(ValueError):
                observations(bad)

    def test_interruption_flushes_pending_and_recovery_is_task_local(self):
        m = Monitor()
        r = Receiver()
        observed = []
        for i in range(4,27):
            sources = dict(SOURCES,http=False) if i==7 else SOURCES
            msg = m.update(row(i,sources=sources,final=i==26))
            view = r.receive(msg,i*STEP)
            observed.append(view)
            if i==7:
                self.assertEqual(msg['responses'],[[6,6,'missing_source'],[7,6,'missing_source']])
                self.assertEqual(view,View(ALL,'missing_source',7*STEP,7*STEP))
            if 7<i<23:
                self.assertEqual(msg['source'],'recovering')
                self.assertEqual((view.possible,view.reason),(ALL,'recovering'))
            if i>=23:
                self.assertEqual(msg['source'],'observed')
            other = m.update(row(i,OTHER,final=i==26))
            self.assertEqual(other['source'],'observed')
            same = r.receive(other,i*STEP)
            if 7<=i<26:
                self.assertEqual(same.possible,(0,))
        self.assertEqual(observed[2].possible,(0,))
        self.assertEqual(observed[-2].possible,(0,))
        self.assertEqual(observed[-1].reason,'observation_ended')
        for i in (4,27):
            with self.assertRaises(ValueError):
                m.update(row(i))

    def test_serve_rejects_bad_rows_and_accepts_replacement_without_advancing(self):
        duplicate = pack(row()).replace(b'"tick":4',b'"tick":4,"tick":4')
        invalid = [pack(row(phase=0)),duplicate,b'\xff\n',pack(row(5))]
        good = [row(),row(5,final=True)]
        output = BytesIO()
        truncated = pack(row(4,OTHER,final=True))[:-1]
        serve(BytesIO(b''.join(invalid+list(map(pack,good)))+truncated),output,'both')
        rows = list(map(parse,output.getvalue().splitlines()))
        error = dict(status='invalid_record',possible=list(ALL))
        self.assertEqual(rows[:4],[error]*4)
        self.assertEqual(rows[-1],error)
        self.assertEqual(len(rows),7)
        r = Receiver('both')
        for i,msg in enumerate(rows[4:6],4):
            self.assertEqual((msg['tick'],msg['mode']),(i,'both'))
            view = r.receive(msg,i*STEP)
        self.assertEqual(view.reason,'observation_ended')

    def test_eof_with_one_open_task_is_not_completion(self):
        src = BytesIO(pack(row())+pack(row(4,OTHER,final=True)))
        with self.assertRaisesRegex(ValueError,'incomplete task stream'):
            serve(src,BytesIO())
