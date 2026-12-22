"""Synthetic SQLite projection with a row identifier for each operand."""
from pathlib import Path
import sys
from uuid import uuid4

if __package__:
    from . import eve_dependency_peer as base
else:
    # Each pinned guest loads both byte-checked scripts in one private directory.
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    import eve_dependency_peer as base

POLICIES = ('open','visible','strict','origin')


def new_ids():
    return [uuid4().hex,uuid4().hex]


def database(db):
    base.database(db)
    with db:
        db.execute('CREATE TABLE inputs(op TEXT, id TEXT UNIQUE, k INTEGER, val INTEGER, PRIMARY KEY(op,id))')
        db.execute('ALTER TABLE activity ADD COLUMN key_origin TEXT')
        db.execute('ALTER TABLE activity ADD COLUMN value_origin TEXT')


def perform(db,item,rows,a,b):
    ids = item['row_ids']
    base.check(type(ids) is list and len(ids)==2 and ids[0]!=ids[1] and
               all(base.ID.fullmatch(x) for x in ids))
    op = item['operation']
    with db:
        db.executemany('INSERT INTO inputs VALUES(?,?,?,?)',
                       [(op,r,*row) for r,row in zip(ids,rows)])
        # References come from the same two tuples as their corresponding fields.
        # Neither the role nor a generated dependency mask is written here.
        inserted = db.execute(
            'INSERT INTO activity SELECT l.op,?,?,?,l.k,r.val,d.hit,r.val,l.id,r.id '
            'FROM inputs l JOIN inputs r ON l.op=r.op JOIN directory d ON d.k=l.k '
            'WHERE l.op=? AND l.id=? AND r.id=?',
            (item['session'],item['task'],item['version'],op,ids[a],ids[b]))
        base.check(inserted.rowcount==1)
    return base.read(db,item)


def read_origins(db,item):
    row = db.execute(
        'SELECT key,value,hit,stored,key_origin,value_origin FROM activity '
        'WHERE op=? AND session=? AND task=? AND version=?',
        tuple(item[k] for k in ('operation','session','task','version'))).fetchone()
    base.check(row is not None)
    return dict(zip(('key','value','hit','stored','key_origin','value_origin'),row))


if __name__=='__main__':
    base.check(sys.argv[1] in ('source','worker','audit','sink'))
    base.serve(sys.argv[1],recorder=sys.modules[__name__])
