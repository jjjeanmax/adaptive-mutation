"""Recorder-side inventory. No policy, role, assignment or target in generation."""
from itertools import product
from random import SystemRandom
from uuid import uuid4

SQL = """
CREATE TABLE positions (
    box TEXT PRIMARY KEY, ref TEXT NOT NULL, threshold INTEGER NOT NULL,
    visible INTEGER NOT NULL, balance INTEGER NOT NULL DEFAULT 0);
CREATE TABLE movements (
    box TEXT REFERENCES positions(box), ordinal INTEGER, delta INTEGER NOT NULL,
    PRIMARY KEY (box,ordinal));
CREATE TRIGGER post AFTER INSERT ON movements BEGIN
    UPDATE positions SET balance = balance + NEW.delta WHERE box=NEW.box;
END;
"""


def create(db, layout):
    rng = SystemRandom()
    n = len(layout.CASES)
    groups = [None]*(n*len(layout.BLOCKS))
    db.executescript(SQL)
    with db:
        for i, case in product(range(len(layout.KINDS)), range(n)):
            links = ['aligned', 'aligned', 'rerouted', 'missing']
            rng.shuffle(links)
            for k, link in enumerate(links):
                threshold = rng.randint(8, 24)
                # Same starting stock and transactions within each ten-execution block.
                base = rng.randint(25, 45)
                inbound = rng.randint(1, 10)
                sent = [base+inbound-threshold+rng.randint(1, 6),
                        base+inbound-threshold-rng.randint(0, 4)]
                pairs = []
                for _ in range(2*len(layout.ARMS)):
                    ref = uuid4().hex
                    for debit in rng.sample(sent, 2):
                        box = uuid4().hex
                        db.execute('INSERT INTO positions(box,ref,threshold,visible) VALUES(?,?,?,?)',
                                   (box, ref, threshold, int(link != 'missing')))
                        db.executemany('INSERT INTO movements VALUES(?,?,?)',
                                       [(box, j, delta) for j,delta in enumerate((base,inbound,-debit))])
                    a,b = db.execute('SELECT box,balance FROM positions WHERE ref=? ORDER BY balance',
                                     (ref,)).fetchall()
                    if not a[1] < threshold <= b[1]:
                        raise ValueError('bad inventory')
                    pairs.append([a[0], b[0]])
                groups[(4*i+k)*n+case] = dict(pairs=pairs, link=link)
    return groups


def read(db, box):
    ref, visible = db.execute('SELECT ref,visible FROM positions WHERE box=?', (box,)).fetchone()
    if not visible:
        return None
    return [list(row) for row in db.execute(
        'SELECT box,threshold,ordinal,delta FROM positions JOIN movements USING(box) '
        'WHERE ref=? ORDER BY box,ordinal', (ref,))]
