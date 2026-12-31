"""Paired, in-process observation on two in-memory databases. Fixed SQL only."""
from itertools import permutations, product
from pathlib import Path
from random import Random
import sqlite3
import sys
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parents[1] / 'experiments' / 'article2-attack-state-lab-v02')]
from channel368 import commit, digest, require
from anonymous365 import verify_or_write
import sql358 as z
from phase_outputs418 import compile_outputs, Outputs
from phase_delivery418 import Projection, UNKNOWN


ARMS = ('control', 'joint', 'direct', 'blind', 'direct_blind', 'independent',
        'syntax', 'proposed', 'missing', 'replaced')
explain = z.api('stmt_explain', z.I, z.P, z.I)
coltext = z.api('column_text', z.S, z.P, z.I)
status = z.api('stmt_status', z.I, z.P, z.I, z.I)


def fixtures(limit=48):
    rng = Random(418)
    blocks = list(product(permutations(range(3)), range(8)))
    rng.shuffle(blocks)
    for block, ((a, b, c), repeat) in enumerate(blocks[:limit]):
        v = 7 + 3 * block
        values = (v, v, v) if repeat % 2 == 0 else (v, -v, v+1)
        # Each identical set of statements is crossed with BOTH registry entries.
        field = 1 << (b if repeat & 4 else c)
        first = b if repeat & 2 else c
        routes = [(first, a, b), (first, a, c)]
        printer = Random(4000 + 100*a + 10*b + (repeat % 4))
        programs = []
        for kind in range(4):
            i = kind % 2
            left = routes[i]
            right = routes[1-i] if kind >= 2 else left
            right = (right[0], right[2], right[1])
            if repeat & 2:
                left, right = right, left
            def term(target):
                terms = [1, 2, 3]
                printer.shuffle(terms)
                expr = '(' + '+'.join(f'?{q}' for q in terms) + ')'
                terms.remove(target + 1)
                printer.shuffle(terms)
                return expr + ''.join(f'-?{q}' for q in terms)
            command = 'SELECT ' + ','.join(
                f'CASE WHEN ?4 THEN {term(x)} ELSE {term(y)} END' for x, y in zip(right, left))
            cases = list(product((0, 1), repeat=3))
            rng.shuffle(cases)
            programs.append((kind, command, cases))
        rng.shuffle(programs)
        for kind, command, cases in programs:
            yield block, values, field, kind, command, cases


def inspect_plan(stmt):
    ptr = stmt.ptr
    z.check(explain(ptr, 1))
    rows = []
    while (rc := z.step(ptr)) == z.ROW:
        rows.append(tuple((coltext(ptr, i) or b'').decode() if i in (1, 5, 7)
                          else z.integer(ptr, i) for i in range(8)))
    z.check(rc, z.DONE)
    stmt.finish()
    z.check(explain(ptr, 0))
    return compile_outputs(rows)


def fetch(stmt):
    z.check(z.step(stmt.ptr), z.ROW)
    row = tuple(z.integer(stmt.ptr, i) for i in range(3))
    z.check(z.step(stmt.ptr), z.DONE)
    stmt.finish()
    return row


def probe(stmt):
    def at(mask, flag):
        for i in range(3):
            z.check(z.number(stmt.ptr, i+1, int(i == mask)))
        z.check(z.number(stmt.ptr, 4, flag))
        return fetch(stmt)
    rows = []
    for flag in (0, 1):
        base = at(-1, flag)
        probes = [at(i, flag) for i in range(3)]
        rows.append(tuple(sum(1 << i for i in range(3) if probes[i][j] != base[j])
                          for j in range(3)))
    return Outputs(tuple(rows), ((7, 7, 7),) * 2)


def install(db, cmd, field, arm, keep):
    stmt = z.Statement(db, cmd)
    keep.append(stmt)
    require(stmt.shape() == (True, 3))
    if arm in ('control', 'missing'):
        return stmt, None
    model = probe(stmt) if arm.startswith('direct') else inspect_plan(stmt)
    p = Projection(stmt, 1, model, field, syntax=arm == 'syntax',
                   independent=arm == 'independent')
    if arm == 'replaced':
        stmt = z.Statement(db, cmd)
        keep.append(stmt)
    return stmt, p


def measure(db, source, sink, case, arm, installed, keep):
    cmd, field, flag, proposed, later = case
    begin = now()
    if arm not in installed:
        installed[arm] = install(db, cmd, field, arm, keep)
    stmt, p = installed[arm]
    revision = status(stmt.ptr, 5, 0)
    z.check(z.number(stmt.ptr, 4, flag))
    accept = now()
    if arm == 'control':
        issued, answer = None, None
    else:
        visible = None if arm in ('blind', 'direct_blind', 'independent') else flag
        answer = UNKNOWN if p is None else p.observe(
            stmt, 1, proposed if arm == 'proposed' else visible)
        issued = now()
    read = now()
    values = fetch(source)
    for i, value in enumerate(values, 1):
        z.check(z.number(stmt.ptr, i, value))
    use = now()
    out = fetch(stmt)
    require(revision == status(stmt.ptr, 5, 0))
    sink.execute('INSERT INTO first VALUES (?)', out[:1])
    sink.execute('INSERT INTO second VALUES (?,?)', out[1:])
    if later:
        sink.execute('INSERT INTO third VALUES (?,?)', out[1:])
    return (begin, accept, issued, read, use, answer), values

def collect(limit=48):
    require(z.version() == b'3.49.1' and sqlite3.sqlite_version == '3.49.1')
    rng = Random(418001)
    db = z.P()
    z.check(z.connect(b':memory:', z.C.byref(db)))
    sink = sqlite3.connect(':memory:')
    z.check(z.sql(db, b'create table source(x,y,z);insert into source values(0,0,0)',
                  None, None, None))
    source = z.Statement(db, b'SELECT x,y,z FROM source')
    update = z.Statement(db, b'UPDATE source SET x=?1,y=?2,z=?3')
    sink.executescript('CREATE TABLE first(x); CREATE TABLE second(y,z); CREATE TABLE third(y,z)')
    rows, outcomes = [], []
    try:
        for block, values, field, kind, cmd, cases in fixtures(limit):
            for i, v in enumerate(values, 1):
                z.check(z.number(update.ptr, i, v))
            z.check(z.step(update.ptr), z.DONE)
            update.finish()
            installed, keep = {}, []
            try:
                registered = tuple(initial for initial, _, _ in cases)
                for k, (_, changed, later) in enumerate(cases):
                    flag = registered[k] ^ changed
                    ordered = list(ARMS)
                    rng.shuffle(ordered)
                    stamps = {}
                    case = cmd.encode('ascii'), field, flag, registered[k], later
                    for arm in ordered:
                        stamps[arm], actual = measure(db, source, sink, case, arm, installed, keep)
                        require(actual == values)
                    rows.append((block, kind, k, flag, changed, ordered, stamps))
                    outputs = tuple(tuple(sink.execute('SELECT * FROM ' + name + ' ORDER BY rowid'))
                                    for name in ('first', 'second', 'third'))
                    outcomes.append((values, field, cmd, later, outputs))
                    for name in ('first', 'second', 'third'):
                        sink.execute('DELETE FROM ' + name)
            finally:
                for stmt in keep:
                    stmt.retire()
    finally:
        source.retire()
        update.retire()
        sink.close()
        z.check(z.close(db))
    return rows, outcomes


if __name__ == '__main__':
    require(not (HERE/'seal418.json').exists())
    rows, results = collect()
    seal = commit(rows, dict(outcomes=digest(results), arms=list(ARMS),
                             sqlite=z.version().decode(), python=sys.version.split()[0]), 'seal418.json')
    require(digest(results) == seal['outcomes'])
    from score418 import evaluate
    report = evaluate(rows, results, seal)
    verify_or_write('results418.json', report)
    print(report['pairs'], report['cases'])
