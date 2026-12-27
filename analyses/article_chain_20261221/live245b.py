"""245Б. Локальные измерения по истории сложений SQLite."""
from base64 import b64encode
from hashlib import sha256
from itertools import product
import json
from multiprocessing import get_context
from pathlib import Path
import random
import sqlite3
import sys
from time import perf_counter_ns as tick
import zlib

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / 'experiments/article2-attack-state-lab-v02/workflow_phase_review'
sys.path.insert(0, str(LAB))
import task_composed_use as model

REPEATS = 2
SIZES = (1, 4096)
STATES = range(11)
FIELDS = range(1, 6)
LIMIT = 250_000_000
LOCK = HERE / 'pins245b_run.json'
DEST = HERE / 'records245b.zb64'
COLUMNS = tuple(f'x{i}' for i in FIELDS)
READ = 'SELECT max(x1+x2+x3+x4+x5) FROM items WHERE n<=?'


def require(cond):
    if not cond:
        raise ValueError('Нарушена проверка 245Б')


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def pack(data):
    return (json.dumps(data, sort_keys=True, separators=(',', ':'), allow_nan=False)
            + '\n').encode()


def pins():
    paths = [HERE / p for p in ('PLAN245B.md', 'live245b.py', 'score245b.py',
                                 'test_live245b.py')]
    return {p.name: digest(p) for p in paths + [LAB / 'task_composed_use.py']}


def design(probe=False):
    items = list(product(range(REPEATS), SIZES, STATES, FIELDS, FIELDS, (0, 1)))
    random.Random(245055).shuffle(items)
    return items[:44] if probe else items


def make_db():
    db = sqlite3.connect(':memory:', cached_statements=0, isolation_level=None)
    db.executescript("""
        CREATE TABLE fields(x1 INTEGER,x2 INTEGER,x3 INTEGER,x4 INTEGER,x5 INTEGER);
        INSERT INTO fields VALUES (0,0,0,0,0);
        CREATE TABLE grid(n INTEGER PRIMARY KEY);
        WITH RECURSIVE seq(k) AS
           (VALUES(1) UNION ALL SELECT k+1 FROM seq WHERE k<4096)
        INSERT INTO grid SELECT k FROM seq;
        CREATE VIEW items AS SELECT grid.n,fields.* FROM fields CROSS JOIN grid;
        CREATE TABLE balances(slot INTEGER PRIMARY KEY,amount INTEGER);
    """)
    return db


def load(db, vec):
    db.execute('UPDATE fields SET x1=?,x2=?,x3=?,x4=?,x5=?', vec)
    db.execute('DELETE FROM balances')


def accrual(db, pair, slot, monitor=False):
    # Регистрируются фактические обращения к столбцам при подготовке сложения.
    touches = []
    def auth(code, table, column, schema, view):
        if code == sqlite3.SQLITE_READ and table == 'fields':
            touches.append(COLUMNS.index(column) + 1)
        return sqlite3.SQLITE_OK
    if monitor:
        db.set_authorizer(auth)
    try:
        cols = '+'.join(COLUMNS[j - 1] for j in pair)
        db.execute(f'INSERT INTO balances SELECT ?,{cols} FROM fields', (slot,))
    finally:
        if monitor:
            db.set_authorizer(None)
    amount, = db.execute('SELECT amount FROM balances WHERE slot=?', (slot,)).fetchone()
    return amount, touches


def read(db, n):
    return db.execute(READ, (n,)).fetchone()[0]


def check(db, values, n, pairs):
    # Другой экземпляр базы. Без наблюдателя и без использования его оценок.
    out = []
    for index, shift in product(range(5), (-1, 1)):
        vec = list(values)
        vec[index] += shift
        load(db, vec)
        for slot, pair in enumerate(pairs, 1):
            accrual(db, pair, slot)
        a, b = [v for v, in db.execute('SELECT amount FROM balances ORDER BY slot')]
        out.append(read(db, n) - a - b)
    return out


def shift(i):
    return i % 5 + 1


def observe(events, document, state):
    # Искажения применяются к копиям уже полученных сообщений.
    adds = [[list(k), s, list(cols)] for k, s, cols in events]
    key, authorized = document
    doc = [list(key), authorized]
    if state == 1:
        adds.pop()
    elif state == 2:
        adds[0][0][-1] -= 1
    elif state == 3:
        adds[0][0][1] += 1
    elif state == 4:
        adds[1][2][0] = adds[0][2][0]
    elif state == 5:
        doc = []
    elif state == 6:
        doc[0][-1] -= 1
    elif state == 8:
        doc[1] = shift(authorized)
    elif state in (7, 9, 10):
        mapping = {i: shift(i) for i in FIELDS}
        if state == 10:
            recorded = set(i for _, _, pair in adds for i in pair)
            # Во всех наблюдаемых копиях выполнена одна перестановка.
            # Если разрешение не соответствует работе, ошибочный согласованный
            # указатель дополнительно подменяет запись владельца.
            target = next(i for i in FIELDS if i in recorded and i != authorized)
            missing, = set(FIELDS) - recorded
            mapping = {i: i for i in FIELDS}
            mapping[missing], mapping[target] = target, missing
            doc[1] = target
        if state == 9:
            doc[1] = mapping[authorized]
        for entry in adds:
            entry[2] = [mapping[i] for i in entry[2]]
    return adds, doc


def serve(pipe):
    with pipe:
        pipe.send(True)
        while True:
            work = pipe.recv()
            if work is None:
                return
            recv = tick()
            answer = model.predict(*work)
            pipe.send((answer, recv, tick()))


def arm(label, pipe, db, n, amounts, request):
    reply = None
    start = tick()
    polled = None
    if label == 'direct':
        recv = tick()
        answer = model.predict(*request)
        issued = tick()
        got = tick()
    elif label == 'remote':
        pipe.send(request)
    begin = tick()
    total = read(db, n)
    ready = tick()
    if label == 'remote':
        polled = pipe.poll(0)
        if polled:
            answer, recv, issued = pipe.recv()
            got = tick()
    use = tick()
    base = total - amounts[0] - amounts[1]
    finish = tick()
    if label == 'remote' and not polled:
        # Единственное ожидание разрешено после окончания численной работы.
        answer, recv, issued = pipe.recv()
        got = tick()
    if label != 'control':
        reply = dict(answer=answer, recv=recv, issued=issued, got=got, polled=polled)
    return dict(start=start, begin=begin, ready=ready, use=use, finish=finish,
                total=total, base=base, reply=reply)


def seal(arms):
    return sha256(pack({k: v['reply'] for k, v in arms.items()})).hexdigest()


def permissions(pipe):
    # Владельцу недоступны состав сумм, данные, условия и ответы.
    rng = random.Random(245882)
    closed, groups = {}, {}
    with pipe:
        pipe.send(True)
        while True:
            row = pipe.recv()
            if row is None:
                return
            if len(row) == 1:
                pipe.send(closed.pop(row[0]))
                continue
            key, group, rank = row
            if group not in groups:
                groups[group] = rng.sample(list(FIELDS), 5)
            permit = groups[group][rank - 1]
            closed[key] = (key, permit, tick())
            pipe.send((key, permit))


def run(entry, key, group, office, pipe, db, checker):
    rep, n, state, actual, rank, role = entry
    office.send((key, group, rank))
    document = office.recv()
    values = (37,) * 5
    rest = [i for i in FIELDS if i != actual]
    if rep:
        rest = rest[::2] + rest[1::2]
    pairs = [rest[:2], rest[2:]]
    origin = tick()
    load(db, values)
    amounts, raw, stamps = [], [], []
    for slot, pair in enumerate(pairs, 1):
        amount, cols = accrual(db, pair, slot, True)
        amounts.append(amount)
        raw.append((key, slot, cols))
        stamps.append(tick())
    adds, approval = observe(raw, document, state)
    request = (key, adds, approval)
    available = tick()
    order = ['control', 'direct', 'remote']
    if rep:
        order.reverse()
    arms = {k: arm(k, pipe, db, n, amounts, request) for k in order}
    fingerprint = seal(arms)
    fixed = tick()
    changed = check(checker, values, n, pairs)
    office.send((key,))
    owner = office.recv()
    return dict(rep=rep, n=n, state=state, role=role, owner=owner, values=values,
                origin=origin, raw=raw, stamps=stamps, amounts=amounts, key=key,
                adds=adds, approval=approval, available=available, order=order,
                arms=arms, seal=fingerprint, fixed=fixed, changed=changed, end=tick())


def capture(probe=False):
    before = pins()
    require(before == json.loads(LOCK.read_bytes()))
    db, checker = make_db(), make_db()
    ctx = get_context('spawn')
    main, peer = ctx.Pipe()
    office, desk = ctx.Pipe()
    holder = ctx.Process(target=permissions, args=(desk,))
    holder.start()
    desk.close()
    worker = ctx.Process(target=serve, args=(peer,))
    worker.start()
    peer.close()
    try:
        require(main.recv() is True and office.recv() is True)
        rng = random.Random(245001)
        groups, rows = {}, []
        for item in design(probe):
            block = (*item[:4], item[-1])
            group = groups.setdefault(block, rng.getrandbits(96))
            key = (rng.randrange(10, 2**30), rng.randrange(10, 2**30), 17, 211, 3)
            rows.append(run(item, key, group, office, main, db, checker))
        main.send(None)
        office.send(None)
    finally:
        db.close()
        checker.close()
        main.close()
        office.close()
        worker.join()
        holder.join()
    require(worker.exitcode == holder.exitcode == 0 and before == pins())
    return dict(pins=before, rows=rows, sqlite=sqlite3.sqlite_version,
                python=list(sys.version_info[:3]))


if __name__ == '__main__':
    require(sys.argv[1:] in (['--pin'], ['--probe'], ['--write']))
    if sys.argv[1] == '--pin':
        with LOCK.open('xb') as f:
            f.write(pack(pins()))
        print('SHA-256', digest(LOCK))
    elif sys.argv[1] == '--probe':
        import score245b
        print('Проба', score245b.score(json.loads(pack(capture(True))), True)['n'])
    else:
        require(not DEST.exists())
        blob = b64encode(zlib.compress(pack(capture()), 9)) + b'\n'
        with DEST.open('xb') as f:
            f.write(blob)
        print('SHA-256', digest(DEST))
