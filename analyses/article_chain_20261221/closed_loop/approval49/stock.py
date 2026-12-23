"""Additional recorder tables populated before roles exist. No scenario at read time."""
from random import SystemRandom
import sqlite3

if __package__:
    from ledger48 import stock as inventory
else:  # standalone recorder on the enrolled guest
    import inventory


def create(db, layout):
    groups = inventory.create(db, layout)
    db.executescript("""
        CREATE TABLE decisions (
            ref TEXT NOT NULL, seq INTEGER NOT NULL, parent INTEGER NOT NULL,
            event TEXT NOT NULL, destination TEXT NOT NULL REFERENCES positions(box),
            PRIMARY KEY(ref, seq));
        CREATE TABLE head (ref TEXT PRIMARY KEY, version INTEGER NOT NULL);
    """)
    rng = SystemRandom()
    n = len(layout.CASES)
    with db:
        for i in range(len(layout.KINDS)):
            for case in range(n):
                aligned = ['decline', 'cancel']
                rng.shuffle(aligned)
                for k in range(4):
                    g = groups[(4*i+k)*n+case]
                    end = aligned.pop() if g['link']=='aligned' else (
                        'confirm' if g['link']=='rerouted' else 'decline')
                    for original, alternate in g['pairs']:
                        ref, = db.execute('SELECT ref FROM positions WHERE box=?', (original,)).fetchone()
                        events = [('issue', original), ('propose', alternate),
                                  ('reject' if end=='decline' else 'accept', alternate),
                                  ('close' if end=='decline' else end, alternate)]
                        db.executemany('INSERT INTO decisions VALUES (?,?,?,?,?)',
                                       [(ref,j,j-1,event,dest) for j,(event,dest) in enumerate(events,1)])
                        db.execute('INSERT INTO head VALUES (?,?)', (ref,len(events)))
    return groups


def read(db, box):
    row = db.execute("""
        SELECT h.ref,h.version,r.session,r.task,r.operation FROM reservations r
        JOIN positions p USING(box) JOIN head h USING(ref) WHERE r.box=?
    """,(box,)).fetchone()
    if not row:
        raise sqlite3.IntegrityError('missing reservation')
    ref, version, session, task, operation = row
    events = db.execute('SELECT seq,parent,event,destination FROM decisions '
                        'WHERE ref=? ORDER BY seq',(ref,))
    pair = db.execute('SELECT box FROM positions WHERE ref=? ORDER BY box',(ref,))
    history = dict(ref=ref, version=version, events=[list(e) for e in events],
                   pair=[b for b, in pair], box=box,
                   binding=dict(session=session,task=task,operation=operation))
    return dict(movements=inventory.read(db,box), history=history)
