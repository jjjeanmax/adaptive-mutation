import sqlite3
import unittest

from phase_outputs418 import compile_outputs


_SWAP = """SELECT
    CASE WHEN ?4 THEN (?1+?2)-?2 ELSE (?3+?1)-?1 END,
    CASE WHEN ?4 THEN (?3+?2)-?2 ELSE (?1+?3)-?3 END,
    CASE WHEN ?4 THEN (?1+?1)-?3 ELSE (?3+?1)-?2 END"""

_CANCEL = """SELECT
    CASE WHEN ?4 THEN (?1+?2)-(?2+?1) ELSE (?2-?1)+?1 END,
    CASE WHEN ?4 THEN ?3*3-2*?3 ELSE (?3-?2)-(?1-?2) END,
    CASE WHEN ?4 THEN (?1-?2)+(?2-?3) ELSE 0*?3 END"""


class Outputs418(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(':memory:')
        self.addCleanup(self.db.close)

    def plan(self, sql=_SWAP, count=4):
        return list(self.db.execute('EXPLAIN ' + sql, (0,)*count))

    def test_flag_is_shared(self):
        model = compile_outputs(tuple(self.plan()))
        self.assertEqual(model.exact, ((4, 1, 7), (1, 4, 5)))
        self.assertEqual(model.syntax, ((5, 5, 7), (3, 6, 5)))
        # The first two outputs exchange inputs. Neither (1,1) nor (4,4)
        # is feasible. A joint answer preserves their combined support.
        self.assertEqual({a | b for a,b,_ in model.exact}, {5})

    def test_constant_multipliers_and_zero(self):
        model = compile_outputs(self.plan(_CANCEL))
        self.assertEqual(model.exact, ((2, 5, 0), (0, 4, 5)))
        self.assertEqual(model.syntax, ((3, 7, 4), (3, 4, 7)))

    def test_effects_in_sqlite(self):
        for sql in (_SWAP, _CANCEL):
            model = compile_outputs(self.plan(sql))
            for flag in (0, 1):
                for base in ((0, 0, 0), (-1_000_000, 1_000_000, 0)):
                    ref = self.db.execute(sql, base+(flag,)).fetchone()
                    masks = [0]*3
                    for i in range(3):
                        x = list(base)
                        x[i] += -1 if x[i]>0 else 1
                        row = self.db.execute(sql, (*x,flag)).fetchone()
                        for k in range(3):
                            if row[k] != ref[k]:
                                masks[k] |= 1 << i
                    self.assertEqual(tuple(masks), model.exact[flag])

    def test_unsupported_programs(self):
        for sql, count in (
                ('SELECT ?1*?2, ?3, 1', 3),
                ('SELECT ?1/2, ?2, ?3', 3),
                ('SELECT 1.25*?1, ?2, ?3', 3),
                ('SELECT CASE WHEN ?2 THEN ?1 ELSE ?3 END, ?1, ?2', 3),
                ('SELECT ?1, ?2, ?4', 4),
                ('SELECT ?1, ?2, ?4+?3', 4),
                ('SELECT ?1, ?2, ?5', 5),
                ('SELECT ?1, ?2', 2),
                ('SELECT ?1, ?2, ?3, 1', 3),
                ('SELECT ?1, ?2, ?3 UNION ALL SELECT ?1, ?2, ?3', 3)):
            with self.subTest(sql=sql):
                self.assertIsNone(compile_outputs(self.plan(sql, count)))

    def test_overflow_before_cancellation(self):
        sql = '''SELECT CASE WHEN ?4 THEN ?1 ELSE
            ((?1*10000000)*10000000)-((?1*10000000)*10000000) END,
            ?2, ?3'''
        self.assertIsNone(compile_outputs(self.plan(sql)))
        ok = 'SELECT ((?1*1000000)*1000000)+?2, ?2, ?3'
        self.assertEqual(compile_outputs(self.plan(ok, 3)).exact, ((3,2,4),)*2)

    def test_invalid_stream(self):
        rows = self.plan()
        for bad in (None, (), rows[:-1], rows[1:], [None], [rows[0][:-1]],
                    rows+[tuple([len(rows), 'Halt', 0, 0, 0, None, 0, None])],
                    rows*257):
            self.assertIsNone(compile_outputs(bad))

    def test_bad_operands(self):
        rows = self.plan()
        for op, index, value in (
                ('Init',0,False), ('Init',3,0), ('Init',3,9999),
                ('Init',6,False), ('Init',1,'Noop'),
                ('Goto',3,0), ('IfNot',2,1), ('IfNot',3,9999),
                ('Add',2,False), ('Add',3,2.0), ('Add',2,1<<32),
                ('Add',4,0), ('Add',5,'bad'), ('Add',6,1),
                ('Subtract',1,'Divide'), ('Subtract',3,9999),
                ('Variable',2,0), ('Variable',3,-1), ('Variable',5,'?9'),
                ('Halt',2,1), ('ResultRow',2,9999), ('ResultRow',3,2)):
            with self.subTest(op=op, index=index, value=value):
                data = [list(row) for row in rows]
                next(row for row in data if row[1]==op)[index] = value
                self.assertIsNone(compile_outputs(data))

    def test_repeated_offset_or_backward_jump(self):
        rows = [list(row) for row in self.plan()]
        jump = next(r for r in rows if r[1]=='Goto')
        jump[3] = jump[0]
        self.assertIsNone(compile_outputs(rows))
        rows = [list(row) for row in self.plan()]
        rows[-1][0] -= 1
        self.assertIsNone(compile_outputs(rows))
